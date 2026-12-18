mod account;
mod backup;
mod hello;
mod mcp_setup;
mod phone;
mod transfer;
mod update;
mod userjobs;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_clipboard_manager::ClipboardExt;
use vault_core::{Action, ActionInfo, ActionKind, Kind, KeyringKey, Secret, SecretInfo, Vault};
use vault_ipc::{approval_message, Auth, Client};

const CLEAR_AFTER: Duration = Duration::from_secs(30);
const SESSION_TTL: Duration = Duration::from_secs(5 * 60);
const NOT_RUNNING: &str = "Plexar Vault service isn't running";
/// The only op the service accepts a session for (SPEC §8.7); all others, removals included, sign every time.
const SESSION_OPS: [&str; 1] = ["add_secret"];

/// One request/response exchange with the service (SPEC §8.2). A trait so tests can use a fake.
pub trait Backend: Send {
    fn call(&mut self, op: &str, args: Value, auth: Option<Auth>) -> Result<Value, String>;
}

/// The real pipe; reconnects once when the service restarted under us.
#[derive(Default)]
pub struct PipeBackend(Option<Client>);

impl Backend for PipeBackend {
    fn call(&mut self, op: &str, args: Value, auth: Option<Auth>) -> Result<Value, String> {
        for retry in [true, false] {
            if self.0.is_none() {
                self.0 = Some(Client::connect(&vault_ipc::pipe_name()).map_err(|_| NOT_RUNNING.to_string())?);
            }
            match self.0.as_mut().unwrap().call(op, args.clone(), auth.clone()) {
                Err(e) if e.starts_with("pipe ") => {
                    self.0 = None;
                    if !retry {
                        return Err(NOT_RUNNING.into());
                    }
                }
                r => return r,
            }
        }
        unreachable!()
    }
}

pub type Sign = Box<dyn Fn(&str) -> Result<String, String> + Send>;

/// Pipe + Hello approvals. The session token lives here only; it never reaches the webview.
pub struct Broker {
    backend: Box<dyn Backend>,
    sign: Sign,
    session: Option<(String, Instant)>,
}

impl Broker {
    pub fn new(backend: Box<dyn Backend>, sign: Sign) -> Broker {
        Broker { backend, sign, session: None }
    }

    pub fn open(&mut self, op: &str, args: Value) -> Result<Value, String> {
        self.backend.call(op, args, None)
    }

    /// Session ops: cached session if still valid, else challenge -> Hello signature (a rejected session re-signs once).
    /// Other ops always sign and never touch the session.
    /// When the service says the phone approves, send `{"phone":true}` instead and never ask Hello (no session).
    pub fn privileged(&mut self, op: &str, args: Value) -> Result<Value, String> {
        if self.backend.call("status", json!({}), None)?.get("approver").and_then(Value::as_str) == Some("phone") {
            let v = self.backend.call(op, args, Some(Auth::Phone { phone: true }))?;
            return Ok(self.unwrap_ok(v, false));
        }
        let session_op = SESSION_OPS.contains(&op);
        if let (true, Some((s, at))) = (session_op, self.session.clone()) {
            if at.elapsed() < SESSION_TTL {
                match self.backend.call(op, args.clone(), Some(Auth::Session { session: s })) {
                    Err(e) if e.contains("session") => self.session = None,
                    r => return r.map(|v| self.unwrap_ok(v, true)),
                }
            }
        }
        let ch = self.backend.call("challenge", json!({}), None)?;
        let nonce = ch.get("nonce").and_then(Value::as_str).ok_or("malformed challenge")?.to_string();
        let signature = (self.sign)(&approval_message(&nonce, op, &args))?;
        let v = self.backend.call(op, args, Some(Auth::Signed { nonce, signature }))?;
        Ok(self.unwrap_ok(v, session_op))
    }

    /// `{"result": v, "session": s}` -> v, caching s for session ops (the clock starts when a new session appears).
    fn unwrap_ok(&mut self, mut v: Value, keep: bool) -> Value {
        if let (true, Some(Value::String(s))) = (keep, v.get("session")) {
            if self.session.as_ref().map(|(old, _)| old != s).unwrap_or(true) {
                self.session = Some((s.clone(), Instant::now()));
            }
        }
        v.get_mut("result").map(Value::take).unwrap_or(Value::Null)
    }

    /// For Copy only: the value goes to the clipboard, never to the webview or a log.
    pub fn reveal(&mut self, name: &str) -> Result<String, String> {
        match self.privileged("reveal", json!({ "name": name }))? {
            Value::String(s) => Ok(s),
            _ => Err("malformed reveal response".into()),
        }
    }
}

/// Webview shape of an action: flat, with a precomputed summary. Secret names only (I1).
#[derive(Serialize, Debug, PartialEq)]
pub struct ActionRow {
    name: String,
    description: String,
    kind: &'static str,
    summary: String,
    secrets: Vec<String>,
    ask_phone: bool,
    run_as_user: bool,
    /// Full definition for the Edit form (secret names only, I1).
    def: ActionKind,
}

/// Webview -> vault shape: `kind` is externally tagged ({"Command":{..}} | {"Http":{..}}).
#[derive(Deserialize)]
pub struct ActionIn {
    name: String,
    description: String,
    kind: KindIn,
    #[serde(default)]
    ask_phone: bool,
    #[serde(default)]
    run_as_user: bool,
}

#[derive(Deserialize)]
pub enum KindIn {
    Command {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        cwd: Option<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        input_file: Option<String>,
    },
    Http {
        method: String,
        base_url: String,
        header: String,
        template: String,
        secret: String,
        #[serde(default)]
        allow_body: bool,
        #[serde(default)]
        return_fields: Vec<String>,
    },
}

impl From<ActionIn> for Action {
    fn from(a: ActionIn) -> Action {
        let kind = match a.kind {
            KindIn::Command { program, args, cwd, env, input_file } => ActionKind::Command { program, args, cwd, env, input_file },
            KindIn::Http { method, base_url, header, template, secret, allow_body, return_fields } => {
                ActionKind::Http { method, base_url, header, template, secret, allow_body, return_fields }
            }
        };
        Action { name: a.name, description: a.description, kind, ask_phone: a.ask_phone, run_as_user: a.run_as_user }
    }
}

impl From<ActionInfo> for ActionRow {
    fn from(a: ActionInfo) -> ActionRow {
        let def = a.kind.clone();
        let (kind, summary, secrets) = match a.kind {
            ActionKind::Command { program, args, env, .. } => {
                let summary = std::iter::once(program).chain(args).collect::<Vec<_>>().join(" ");
                ("command", summary, env.into_values().collect())
            }
            ActionKind::Http { method, base_url, secret, return_fields, .. } => {
                let mut summary = format!("{method} {}/*", base_url.trim_end_matches('/'));
                if !return_fields.is_empty() {
                    summary += &format!(" returns {}", return_fields.join(", "));
                }
                ("http", summary, vec![secret])
            }
        };
        ActionRow { name: a.name, description: a.description, kind, summary, secrets, ask_phone: a.ask_phone, run_as_user: a.run_as_user, def }
    }
}

fn from<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, String> {
    serde_json::from_value(v).map_err(|_| "malformed response from the service".to_string())
}

type Shared = Mutex<Broker>;

fn lock<'a>(st: &'a State<Shared>) -> Result<std::sync::MutexGuard<'a, Broker>, String> {
    st.lock().map_err(|_| "vault busy".to_string())
}

#[tauri::command(async)]
fn list_secrets(st: State<Shared>) -> Result<Vec<SecretInfo>, String> {
    from(lock(&st)?.open("list_secrets", json!({}))?)
}

/// SPEC 9.10: one-shot ephemeral key the webview seals a value to; the clear value never crosses the IPC.
const SEAL_TTL: Duration = Duration::from_secs(60);
type SealState = Mutex<Option<(p256::ecdh::EphemeralSecret, Instant)>>;

fn begin_seal(seal: &SealState) -> Result<String, String> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let key = p256::ecdh::EphemeralSecret::random(&mut aes_gcm::aead::OsRng);
    let public = p256::EncodedPoint::from(key.public_key());
    *seal.lock().map_err(|_| "vault busy")? = Some((key, Instant::now()));
    Ok(B64.encode(public.as_bytes()))
}

#[tauri::command]
fn seal_begin(seal: State<SealState>) -> Result<String, String> {
    begin_seal(&seal)
}

#[derive(Deserialize)]
struct Sealed {
    #[serde(rename = "pub")]
    public: String,
    iv: String,
    ct: String,
}

/// Takes the private key out of `seal` (so a second use fails), derives the key and decrypts. Errors carry no detail.
fn unseal(seal: &SealState, s: &Sealed) -> Result<zeroize::Zeroizing<String>, String> {
    use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    const BAD: &str = "could not read the value; try again";
    let (key, at) = seal.lock().map_err(|_| BAD)?.take().ok_or(BAD)?;
    if at.elapsed() > SEAL_TTL {
        return Err(BAD.into());
    }
    let peer = B64.decode(&s.public).ok().and_then(|b| p256::PublicKey::from_sec1_bytes(&b).ok()).ok_or(BAD)?;
    let shared = key.diffie_hellman(&peer);
    let mut k = zeroize::Zeroizing::new([0u8; 32]);
    shared.extract::<sha2::Sha256>(None).expand(b"pvault-seal-v1", &mut *k).map_err(|_| BAD)?;
    let iv = B64.decode(&s.iv).ok().filter(|v| v.len() == 12).ok_or(BAD)?;
    let ct = B64.decode(&s.ct).map_err(|_| BAD)?;
    let plain = zeroize::Zeroizing::new(
        Aes256Gcm::new_from_slice(&*k).map_err(|_| BAD)?.decrypt(Nonce::from_slice(&iv), ct.as_slice()).map_err(|_| BAD)?,
    );
    String::from_utf8(plain.to_vec()).map(zeroize::Zeroizing::new).map_err(|_| BAD.into())
}

#[tauri::command(async)]
fn add_secret(
    st: State<Shared>,
    seal: State<SealState>,
    name: String,
    kind: Kind,
    sealed: Sealed,
    username: Option<String>,
    url: Option<String>,
    note: Option<String>,
) -> Result<(), String> {
    let value = unseal(&seal, &sealed)?;
    let secret = serde_json::to_value(Secret { name, kind, value: value.to_string(), username, url, note }).map_err(|_| "encode failed")?;
    lock(&st)?.privileged("add_secret", json!({ "secret": secret })).map(|_| ())
}

#[tauri::command(async)]
#[allow(clippy::too_many_arguments)]
fn edit_secret(
    st: State<Shared>,
    seal: State<SealState>,
    old: String,
    name: String,
    kind: Kind,
    sealed: Option<Sealed>,
    username: Option<String>,
    url: Option<String>,
    note: Option<String>,
) -> Result<(), String> {
    // no new value: the service keeps the old one
    let value = match &sealed { Some(x) => unseal(&seal, x)?.to_string(), None => String::new() };
    let secret = serde_json::to_value(Secret { name, kind, value, username, url, note }).map_err(|_| "encode failed")?;
    lock(&st)?.privileged("edit_secret", json!({ "name": old, "secret": secret })).map(|_| ())
}

#[tauri::command(async)]
fn remove_secret(st: State<Shared>, name: String) -> Result<(), String> {
    lock(&st)?.privileged("remove_secret", json!({ "name": name })).map(|_| ())
}

#[tauri::command(async)]
fn list_actions(st: State<Shared>) -> Result<Vec<ActionRow>, String> {
    let infos: Vec<ActionInfo> = from(lock(&st)?.open("list_actions", json!({}))?)?;
    Ok(infos.into_iter().map(Into::into).collect())
}

#[tauri::command(async)]
fn add_action(st: State<Shared>, action: ActionIn) -> Result<(), String> {
    let action = serde_json::to_value(Action::from(action)).map_err(|_| "encode failed")?;
    lock(&st)?.privileged("add_action", json!({ "action": action })).map(|_| ())
}

#[tauri::command(async)]
fn remove_action(st: State<Shared>, name: String) -> Result<(), String> {
    lock(&st)?.privileged("remove_action", json!({ "name": name })).map(|_| ())
}

/// SPEC 7.6: actions an agent proposed, waiting for the user. Open ops: nothing changes until add_action is approved.
#[tauri::command(async)]
fn action_proposals(st: State<Shared>) -> Result<Value, String> {
    lock(&st)?.open("action_proposals", json!({}))
}

#[tauri::command(async)]
fn action_proposal_dismiss(st: State<Shared>, id: String) -> Result<(), String> {
    lock(&st)?.open("action_proposal_dismiss", json!({ "id": id })).map(|_| ())
}

/// SPEC 7.8: the local request history (newest first), read-only.
#[tauri::command(async)]
fn history(st: State<Shared>) -> Result<Value, String> {
    lock(&st)?.open("history", json!({ "limit": 200 }))
}

/// SPEC 7.7: imports an agent proposed (file + names, never values).
#[tauri::command(async)]
fn import_proposals(st: State<Shared>) -> Result<Value, String> {
    lock(&st)?.open("import_proposals", json!({}))
}

#[tauri::command(async)]
fn import_deny(st: State<Shared>, id: String) -> Result<(), String> {
    lock(&st)?.open("import_proposal_finish", json!({ "id": id, "imported": null })).map(|_| ())
}

/// Reads the proposed file as the user and sends one approved `import` with exactly the listed names.
#[tauri::command(async)]
fn import_approve(st: State<Shared>, id: String) -> Result<usize, String> {
    let mut b = lock(&st)?;
    let list = b.open("import_proposals", json!({}))?;
    let p = list.as_array().into_iter().flatten().find(|p| p["id"] == id.as_str()).ok_or("this request is gone")?.clone();
    let file = p["file"].as_str().ok_or("bad request")?;
    if std::fs::metadata(file).map_err(|_| format!("cannot open {file}"))?.len() > 1 << 20 {
        return Err("the file is larger than 1 MB".into());
    }
    let bytes = std::fs::read(file).map_err(|_| format!("cannot open {file}"))?;
    let items = p["items"].as_array().ok_or("bad request")?;
    let values = pick_values(&bytes, items).map_err(|e| e.replace("{file}", file))?;
    let secrets: Vec<Value> = items.iter().zip(values.iter()).map(|(i, v)| json!({
        "name": i["to"], "kind": i["kind"], "value": v.as_str(),
        "username": null, "url": null, "note": format!("imported from {file}"),
    })).collect();
    let n = secrets.len();
    b.privileged("import", json!({ "secrets": secrets }))?;
    b.open("import_proposal_finish", json!({ "id": id, "imported": n }))?;
    Ok(n)
}

/// SPEC 7.7: one value per item, by the form of `from`: `*` the whole file (trimmed, at most 64 KB, the only item),
/// `/...` a JSON Pointer to a non-empty string, else a KEY=value variable. One form per request; any missing one fails all.
/// `{file}` in an error stands for the file's path.
fn pick_values(bytes: &[u8], items: &[Value]) -> Result<Vec<zeroize::Zeroizing<String>>, String> {
    let text = std::str::from_utf8(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)).map_err(|_| "cannot read {file} as text")?;
    let from: Vec<&str> = items.iter().map(|i| i["from"].as_str().ok_or("bad request")).collect::<Result<_, _>>()?;
    let form = |f: &str| if f == "*" { 0 } else if f.starts_with('/') { 1 } else { 2 };
    if from.is_empty() || from.iter().any(|f| form(f) != form(from[0])) {
        return Err("bad request".into());
    }
    let found: Vec<Option<String>> = match form(from[0]) {
        0 => {
            if from.len() != 1 || bytes.len() > 64 << 10 {
                return Err(if from.len() != 1 { "bad request" } else { "the file is larger than 64 KB" }.into());
            }
            vec![Some(text.trim()).filter(|t| !t.is_empty()).map(str::to_string)]
        }
        1 => {
            let doc: Value = serde_json::from_str(text).map_err(|_| "{file} is not JSON")?;
            from.iter().map(|f| doc.pointer(f).and_then(Value::as_str).filter(|v| !v.is_empty()).map(str::to_string)).collect()
        }
        _ => {
            let vars = parse_env(text);
            from.iter().map(|f| vars.get(*f).cloned()).collect()
        }
    };
    let missing: Vec<&str> = from.iter().zip(&found).filter(|(_, v)| v.is_none()).map(|(f, _)| if *f == "*" { "the whole file" } else { *f }).collect();
    if !missing.is_empty() {
        return Err(format!("not found in the file: {}", missing.join(", ")));
    }
    Ok(found.into_iter().flatten().map(zeroize::Zeroizing::new).collect())
}

/// KEY=value lines; `#` comments, `export `, and one pair of surrounding quotes are handled.
fn parse_env(text: &str) -> std::collections::HashMap<String, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.strip_prefix("export ").unwrap_or(l).split_once('='))
        .map(|(k, v)| {
            let v = v.trim();
            let v = [('"', '"'), ('\'', '\'')].iter().find_map(|&(a, z)| v.strip_prefix(a).and_then(|x| x.strip_suffix(z))).unwrap_or(v);
            (k.trim().to_string(), v.to_string())
        })
        .collect()
}

#[tauri::command(async)]
fn mint_signing_key(st: State<Shared>, name: String) -> Result<Value, String> {
    lock(&st)?.privileged("mint_signing_key", json!({ "name": name, "kind": "tauri-updater" }))
}

#[tauri::command(async)]
fn get_public_key(st: State<Shared>, name: String) -> Result<Value, String> {
    lock(&st)?.open("get_public_key", json!({ "name": name }))
}

#[tauri::command(async)]
fn service_status(st: State<Shared>) -> Result<Value, String> {
    lock(&st)?.open("status", json!({}))
}

/// Privileged: shows a QR the phone scans (SPEC 9.11). The code is single use and valid 5 minutes.
#[tauri::command(async)]
fn phone_add(st: State<Shared>, relay: State<Arc<phone::Relay>>) -> Result<Value, String> {
    let r = lock(&st)?.privileged("phone_enroll_begin", json!({}))?;
    let code = r.get("code").and_then(Value::as_str).ok_or("malformed response from the service")?;
    let qr = r.get("qr").and_then(Value::as_str).ok_or("malformed response from the service")?;
    // SPEC 9.13: a fresh relay room per pairing; its secret rides only in this QR.
    let qr = relay.add(qr)?;
    let svg = qrcode::QrCode::new(qr.as_bytes())
        .map_err(|_| "could not draw the QR code")?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(240, 240)
        .build();
    Ok(json!({ "qr_svg": svg, "code": code }))
}

#[tauri::command(async)]
fn phone_list(st: State<Shared>) -> Result<Value, String> {
    lock(&st)?.open("phone_list", json!({}))
}

#[tauri::command(async)]
fn from_phone_list(st: State<Shared>) -> Result<Value, String> {
    lock(&st)?.open("from_phone_list", json!({}))
}

#[tauri::command(async)]
fn from_phone_dismiss(st: State<Shared>, name: String) -> Result<(), String> {
    lock(&st)?.open("from_phone_dismiss", json!({ "name": name })).map(|_| ())
}

#[tauri::command(async)]
fn phone_confirm(st: State<Shared>, id: String) -> Result<(), String> {
    lock(&st)?.privileged("phone_enroll_confirm", json!({ "id": id })).map(|_| ())
}

#[tauri::command(async)]
fn phone_remove(st: State<Shared>, id: String) -> Result<(), String> {
    lock(&st)?.privileged("phone_remove", json!({ "id": id })).map(|_| ())
}

#[tauri::command(async)]
fn phone_rename(st: State<Shared>, id: String, name: String) -> Result<(), String> {
    lock(&st)?.privileged("phone_rename", json!({ "id": id, "name": name })).map(|_| ())
}

#[tauri::command(async)]
fn sync_enable(st: State<Shared>, id: String, on: bool) -> Result<(), String> {
    lock(&st)?.privileged("sync_enable", json!({ "id": id, "on": on })).map(|_| ())
}

#[tauri::command(async)]
fn set_approver(st: State<Shared>, approver: String) -> Result<(), String> {
    lock(&st)?.privileged("set_approver", json!({ "approver": approver })).map(|_| ())
}

#[tauri::command(async)]
fn hello_setup() -> Result<String, String> {
    hello::create_key()
}

/// Opens an admin PowerShell that runs `pvault-service enroll` (it asks for "yes" after the fingerprint check).
#[tauri::command(async)]
fn hello_enroll() -> Result<(), String> {
    let exe = std::path::PathBuf::from(std::env::var_os("ProgramFiles").ok_or("no ProgramFiles")?).join(r"PlexarVault\pvault-service.exe");
    let cmd = enroll_cmd(&exe.to_string_lossy(), &hello::pub_path()?.to_string_lossy());
    let ok = std::process::Command::new("powershell.exe").args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &cmd])
        .status().map_err(|e| e.to_string())?.success();
    if ok { Ok(()) } else { Err("The administrator window was cancelled.".into()) }
}

/// PowerShell text: start an elevated, staying-open PowerShell running `& 'exe' enroll 'pub'`.
fn enroll_cmd(exe: &str, pubfile: &str) -> String {
    let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let inner = format!("& {} enroll {}", q(exe), q(pubfile));
    format!("Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoExit','-Command',{}", q(&inner))
}

/// Pre-service vault (SPEC §1.1 location).
fn old_vault_dir() -> Option<PathBuf> {
    std::env::var_os("PVAULT_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("plexar-vault")))
}

#[tauri::command(async)]
fn has_old_vault() -> bool {
    old_vault_dir().is_some_and(|d| d.join("vault.bin").is_file())
}

/// Reads every secret from the old vault in-process and sends one Hello-approved `import`.
pub fn migrate_impl(b: &mut Broker, old: &Vault) -> Result<usize, String> {
    let secrets: Vec<&Secret> = old.list().iter().filter_map(|i| old.get(&i.name)).collect();
    let n = secrets.len();
    let args = json!({ "secrets": serde_json::to_value(&secrets).map_err(|_| "encode failed")? });
    b.privileged("import", args)?;
    Ok(n)
}

#[tauri::command(async)]
fn migrate_old_vault(st: State<Shared>) -> Result<usize, String> {
    let dir = old_vault_dir().ok_or("no old vault")?;
    let old = Vault::open_at(&dir, &KeyringKey).map_err(|e| e.to_string())?; // vault_core errors carry no values (I4)
    migrate_impl(&mut *lock(&st)?, &old)
}

#[tauri::command(async)]
fn delete_old_vault() -> Result<(), String> {
    let dir = old_vault_dir().ok_or("no old vault")?;
    match std::fs::remove_file(dir.join("vault.bin")) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("could not delete the old vault file: {e}")),
    }
    let service = std::env::var("PVAULT_KEYRING_SERVICE").unwrap_or_else(|_| "plexar-vault".into());
    for user in ["master", "generation"] {
        match keyring::Entry::new(&service, user).and_then(|e| e.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => {}
            Err(_) => return Err("could not delete the old keychain entry".into()),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn write_clipboard(_app: &AppHandle, value: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::*;
    use windows_sys::Win32::System::Memory::*;
    const CF_UNICODETEXT: u32 = 13;

    unsafe fn put(fmt: u32, bytes: &[u8]) -> bool {
        let h = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
        if h.is_null() {
            return false;
        }
        let p = GlobalLock(h) as *mut u8;
        if p.is_null() {
            GlobalFree(h);
            return false;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
        GlobalUnlock(h);
        if SetClipboardData(fmt, h as _).is_null() {
            GlobalFree(h); // the clipboard owns the handle only on success
            return false;
        }
        true
    }
    let reg = |n: &str| -> u32 {
        let w: Vec<u16> = n.encode_utf16().chain(Some(0)).collect();
        unsafe { RegisterClipboardFormatW(w.as_ptr()) }
    };
    let mut text: Vec<u8> = value.encode_utf16().chain(Some(0)).flat_map(|c| c.to_le_bytes()).collect();
    let (exclude, history, cloud) = (
        reg("ExcludeClipboardContentFromMonitorProcessing"),
        reg("CanIncludeInClipboardHistory"),
        reg("CanUploadToCloudClipboard"),
    );
    let res = unsafe {
        let mut opened = false;
        for _ in 0..10 {
            if OpenClipboard(std::ptr::null_mut()) != 0 {
                opened = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if !opened || EmptyClipboard() == 0 {
            if opened {
                CloseClipboard();
            }
            Err("clipboard write failed".to_string())
        } else {
            // Flags first, text last: a failure never leaves the secret without them.
            let ok = put(exclude, &[0u8; 1]) && put(history, &[0u8; 4]) && put(cloud, &[0u8; 4]) && put(CF_UNICODETEXT, &text);
            if !ok {
                EmptyClipboard();
            }
            CloseClipboard();
            if ok { Ok(()) } else { Err("clipboard write failed".to_string()) }
        }
    };
    for b in text.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    res
}

#[cfg(not(windows))]
fn write_clipboard(app: &AppHandle, value: &str) -> Result<(), String> {
    app.clipboard().write_text(value.to_string()).map_err(|_| "clipboard write failed".into())
}

fn wipe(s: &mut String) {
    // SAFETY: zero bytes keep the String valid UTF-8.
    for b in unsafe { s.as_bytes_mut() } {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

#[tauri::command(async)]
fn copy_secret(app: AppHandle, st: State<Shared>, name: String) -> Result<(), String> {
    let mut value = lock(&st)?.reveal(&name)?;
    let res = write_clipboard(&app, &value);
    // Keep only a keyed hash for the 30 s check, so the value itself is wiped now.
    let hasher = RandomState::new();
    let digest = hasher.hash_one(value.as_str());
    wipe(&mut value);
    res?;
    std::thread::spawn(move || {
        std::thread::sleep(CLEAR_AFTER);
        if let Ok(mut now) = app.clipboard().read_text() {
            if hasher.hash_one(now.as_str()) == digest {
                let _ = app.clipboard().clear();
            }
            wipe(&mut now);
        }
    });
    Ok(())
}

#[tauri::command(async)]
fn mcp_clients() -> Value {
    json!({ "server_present": std::path::Path::new(mcp_setup::SERVER).is_file(), "server": mcp_setup::SERVER, "clients": mcp_setup::list() })
}

#[tauri::command(async)]
fn mcp_connect(id: String, on: bool) -> Result<String, String> { mcp_setup::set(&id, on) }

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .setup(|app| {
            app.manage(phone::start(phone::default_path()));
            app.manage(Mutex::new(Broker::new(Box::new(PipeBackend::default()), Box::new(hello::sign))));
            app.manage(SealState::default());
            let acct = Arc::new(account::Account::new());
            app.manage(backup::start());
            app.manage(acct);
            app.manage(Arc::new(transfer::Transfer::default()));
            userjobs::start();
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_secrets, seal_begin, add_secret, edit_secret, remove_secret, copy_secret, list_actions, add_action, remove_action, action_proposals, action_proposal_dismiss, history, import_proposals, import_approve, import_deny, mint_signing_key, get_public_key,
            service_status, phone_add, phone_list, from_phone_list, from_phone_dismiss, phone_confirm, phone_remove, phone_rename, sync_enable, set_approver, hello_setup, hello_enroll, has_old_vault, migrate_old_vault, delete_old_vault, mcp_clients, mcp_connect, update::update_check, update::update_install,
            backup::recovery_create, backup::recovery_confirm, backup::backup_state, backup::backup_choose_folder, backup::backup_now, backup::backup_choose_file, backup::backup_check, backup::backup_restore,
            account::account_state, account::account_sign_in, account::account_sign_in_cancel, account::account_sign_out, account::account_remove_device, account::account_unlink, account::account_delete,
            transfer::transfer_start, transfer::transfer_cancel, transfer::transfer_requests, transfer::transfer_approve, transfer::transfer_decline
        ])
        .run(tauri::generate_context!())
        .expect("error while running Plexar Vault");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex as M};
    use vault_core::StaticKey;

    #[test]
    fn parse_env_lines() {
        let m = parse_env("# c\nexport A=\"x y\"\n B = 'z' \nC=a=b\n\nD\nE=\n");
        assert_eq!((m["A"].as_str(), m["B"].as_str(), m["C"].as_str(), m["E"].as_str()), ("x y", "z", "a=b", ""));
        assert!(!m.contains_key("D") && m.len() == 4);
    }

    #[test]
    fn pick_values_by_form() {
        let it = |f: &str| json!({"from": f, "to": "P_A", "kind": "api_key"});
        let v = |b: &[u8], i: &[Value]| pick_values(b, i).map(|v| v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(v(b"A=1\nB=2", &[it("B"), it("A")]).unwrap(), ["2", "1"]);
        let j = b"\xEF\xBB\xBF{\"g\":{\"s\":\"x\",\"e\":\"\",\"n\":3}}";
        assert_eq!(v(j, &[it("/g/s")]).unwrap(), ["x"]);
        for bad in ["/g/e", "/g/n", "/g", "/nope"] {
            assert!(v(j, &[it(bad)]).unwrap_err().contains(bad), "{bad}");
        }
        assert_eq!(v(b"\xEF\xBB\xBF  -----KEY-----\nabc\n\n", &[it("*")]).unwrap(), ["-----KEY-----\nabc"]);
        assert!(v(b"  \n", &[it("*")]).unwrap_err().contains("the whole file"));
        assert!(v(&vec![b'a'; (64 << 10) + 1], &[it("*")]).is_err());
        assert!(v(b"x", &[it("*"), it("*")]).is_err());
        assert!(v(b"A=1", &[it("A"), it("/a")]).is_err(), "one form per request");
        assert!(v(b"\xff", &[it("A")]).is_err());
        assert_eq!(v(b"A=1", &[it("A"), it("B")]).unwrap_err(), "not found in the file: B");
    }

    #[test]
    fn enroll_cmd_quotes_apostrophes() {
        assert_eq!(
            enroll_cmd(r"C:\Program Files\PlexarVault\pvault-service.exe", r"C:\Users\o'neil\AppData\Local\PlexarVault\hello.pub"),
            r"Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoExit','-Command','& ''C:\Program Files\PlexarVault\pvault-service.exe'' enroll ''C:\Users\o''''neil\AppData\Local\PlexarVault\hello.pub'''"
        );
    }

    /// Software-side seal, written separately from `unseal`: what the webview does.
    fn seal_to(public_b64: &str, value: &str) -> Sealed {
        use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        let peer = p256::PublicKey::from_sec1_bytes(&B64.decode(public_b64).unwrap()).unwrap();
        let mine = p256::ecdh::EphemeralSecret::random(&mut aes_gcm::aead::OsRng);
        let shared = mine.diffie_hellman(&peer);
        let mut k = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(Some(&[]), shared.raw_secret_bytes()).expand(b"pvault-seal-v1", &mut k).unwrap();
        let iv = [7u8; 12];
        let ct = Aes256Gcm::new_from_slice(&k).unwrap().encrypt(Nonce::from_slice(&iv), value.as_bytes()).unwrap();
        Sealed { public: B64.encode(p256::EncodedPoint::from(mine.public_key()).as_bytes()), iv: B64.encode(iv), ct: B64.encode(ct) }
    }

    fn begin(seal: &SealState) -> String {
        begin_seal(seal).unwrap()
    }

    #[test]
    fn sealed_value_opens_once_and_only_untampered() {
        let seal = SealState::default();
        let s = seal_to(&begin(&seal), "sealed-sentinel-1");
        assert_eq!(unseal(&seal, &s).unwrap().as_str(), "sealed-sentinel-1");
        assert!(unseal(&seal, &s).is_err(), "single use");

        let mut t = seal_to(&begin(&seal), "sealed-sentinel-2");
        let mut ct = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &t.ct).unwrap();
        ct[0] ^= 1;
        t.ct = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, ct);
        assert!(unseal(&seal, &t).is_err(), "tampered");

        let old = seal_to(&begin(&seal), "sealed-sentinel-3");
        seal.lock().unwrap().as_mut().unwrap().1 = Instant::now() - SEAL_TTL - Duration::from_secs(1);
        assert!(unseal(&seal, &old).is_err(), "expired");
    }

    type Log = Arc<M<Vec<(String, String, Option<Auth>)>>>;
    type Signed = Arc<M<Vec<String>>>;

    /// Fake service: one session token; `expire` makes it reject that session once.
    struct Fake {
        log: Log,
        expire: Arc<M<bool>>,
        n: u32,
        approver: &'static str,
    }

    impl Backend for Fake {
        fn call(&mut self, op: &str, args: Value, auth: Option<Auth>) -> Result<Value, String> {
            if op == "status" {
                return Ok(json!({ "approver": self.approver })); // not logged: the tests list the approval traffic
            }
            self.log.lock().unwrap().push((op.into(), args.to_string(), auth.clone()));
            if op == "challenge" {
                self.n += 1;
                return Ok(json!({ "nonce": format!("n{}", self.n), "expires_s": 60 }));
            }
            let result = if op == "reveal" { json!("val-sentinel-9") } else { Value::Null };
            match auth {
                None => Err("auth required".into()),
                Some(Auth::Signed { nonce, signature }) => {
                    assert_eq!(signature, format!("sig({})", approval_message(&nonce, op, &args)));
                    let session = SESSION_OPS.contains(&op).then(|| format!("s-{nonce}"));
                    Ok(json!({ "result": result, "session": session }))
                }
                Some(Auth::Phone { .. }) => Ok(json!({ "result": result })),
                Some(Auth::Session { session }) => {
                    if std::mem::take(&mut *self.expire.lock().unwrap()) {
                        return Err("session expired".into());
                    }
                    Ok(json!({ "result": result, "session": session }))
                }
            }
        }
    }

    fn broker_msgs() -> (Broker, Log, Arc<M<bool>>, Signed) {
        let (log, expire, msgs) = (Log::default(), Arc::new(M::new(false)), Signed::default());
        let m2 = msgs.clone();
        let sign: Sign = Box::new(move |m: &str| {
            m2.lock().unwrap().push(m.into());
            Ok(format!("sig({m})"))
        });
        let b = Broker::new(Box::new(Fake { log: log.clone(), expire: expire.clone(), n: 0, approver: "either" }), sign);
        (b, log, expire, msgs)
    }

    fn broker() -> (Broker, Log, Arc<M<bool>>, impl Fn() -> usize) {
        let (b, log, expire, msgs) = broker_msgs();
        (b, log, expire, move || msgs.lock().unwrap().len())
    }

    fn ops(log: &Log) -> Vec<String> {
        log.lock().unwrap().iter().map(|(o, _, _)| o.clone()).collect()
    }

    #[test]
    fn challenge_sign_then_session_reuse_then_resign_once() {
        let (mut b, log, expire, signs) = broker();
        b.privileged("add_secret", json!({"n": 1})).unwrap();
        assert_eq!(ops(&log), ["challenge", "add_secret"]);
        assert_eq!(b.session.as_ref().unwrap().0, "s-n1");

        b.privileged("add_secret", json!({"n": 2})).unwrap();
        assert_eq!(signs(), 1, "second add reuses the session");
        assert_eq!(log.lock().unwrap()[2].2, Some(Auth::Session { session: "s-n1".into() }));

        *expire.lock().unwrap() = true;
        b.privileged("add_secret", json!({"n": 3})).unwrap();
        assert_eq!(signs(), 2, "session error re-signs exactly once");
        assert_eq!(&ops(&log)[3..], ["add_secret", "challenge", "add_secret"]);
        assert_eq!(b.session.as_ref().unwrap().0, "s-n2");
    }

    #[test]
    fn phone_approver_sends_phone_auth_and_never_signs() {
        let (log, msgs) = (Log::default(), Signed::default());
        let m2 = msgs.clone();
        let sign: Sign = Box::new(move |m: &str| {
            m2.lock().unwrap().push(m.into());
            Ok(m.into())
        });
        let mut b = Broker::new(Box::new(Fake { log: log.clone(), expire: Arc::new(M::new(false)), n: 0, approver: "phone" }), sign);
        b.privileged("add_secret", json!({})).unwrap();
        b.privileged("remove_secret", json!({"name": "X"})).unwrap();
        assert_eq!(ops(&log), ["add_secret", "remove_secret"]);
        assert!(log.lock().unwrap().iter().all(|(_, _, a)| *a == Some(Auth::Phone { phone: true })));
        assert!(msgs.lock().unwrap().is_empty(), "the signer is never called");
        assert!(b.session.is_none(), "a phone approval opens no session");
    }

    #[test]
    fn expired_local_session_is_not_sent() {
        let (mut b, log, _, signs) = broker();
        b.session = Some(("old".into(), Instant::now() - SESSION_TTL));
        b.privileged("add_secret", json!({})).unwrap();
        assert_eq!(ops(&log), ["challenge", "add_secret"]);
        assert_eq!(signs(), 1);
    }

    #[test]
    fn signed_message_binds_args() {
        let (mut b, _, _, msgs) = broker_msgs();
        b.privileged("add_action", json!({"name": "A"})).unwrap();
        b.privileged("add_action", json!({"name": "B"})).unwrap();
        let m = msgs.lock().unwrap();
        assert_eq!(m[0], approval_message("n1", "add_action", &json!({"name": "A"})));
        let (h1, h2) = (m[0].rsplit(':').next().unwrap(), m[1].rsplit(':').next().unwrap());
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, h2, "changing args changes the message");
    }

    #[test]
    fn only_session_ops_use_a_session() {
        let (mut b, log, _, signs) = broker();
        b.privileged("add_secret", json!({})).unwrap();
        b.reveal("GH").unwrap();
        b.reveal("GH").unwrap();
        b.privileged("import", json!({"secrets": []})).unwrap();
        b.privileged("add_action", json!({})).unwrap();
        assert_eq!(signs(), 5, "reveal/import/add_action never reuse a session");
        assert!(log.lock().unwrap().iter().filter(|(o, _, _)| o != "add_secret" && o != "challenge").all(|(_, _, a)| matches!(a, Some(Auth::Signed { .. }))));
        b.privileged("remove_secret", json!({"name": "X"})).unwrap();
        b.privileged("remove_action", json!({"name": "A"})).unwrap();
        assert_eq!(signs(), 7, "removals never reuse the add_secret session");
        assert_eq!(&ops(&log)[ops(&log).len() - 4..], ["challenge", "remove_secret", "challenge", "remove_action"]);
        assert_eq!(b.session.as_ref().unwrap().0, "s-n1", "removals neither use nor replace the session");
    }

    #[test]
    fn reveal_value_is_returned_not_logged() {
        let (mut b, log, _, _) = broker();
        assert_eq!(b.reveal("GH").unwrap(), "val-sentinel-9");
        assert!(!format!("{:?}", log.lock().unwrap()).contains("val-sentinel-9"));
        assert!(!format!("{:?}", b.session).contains("val-sentinel-9"));
        let mut v = String::from("val-sentinel-9");
        wipe(&mut v);
        assert!(v.bytes().all(|c| c == 0));
    }

    #[test]
    fn migrate_sends_full_secrets_in_one_import() {
        let dir = std::env::temp_dir().join(format!("pvd-mig-{}", std::process::id()));
        let mut old = Vault::open_at(&dir, &StaticKey([7; 32])).unwrap();
        old.put(Secret { name: "A".into(), kind: Kind::ApiKey, value: "v-a".into(), username: None, url: None, note: None }).unwrap();
        old.put(Secret { name: "B".into(), kind: Kind::Login, value: "v-b".into(), username: Some("me".into()), url: None, note: None }).unwrap();
        let (mut b, log, _, _) = broker();
        assert_eq!(migrate_impl(&mut b, &old).unwrap(), 2);
        let l = log.lock().unwrap();
        assert_eq!(l[1].0, "import");
        let args: Value = serde_json::from_str(&l[1].1).unwrap();
        assert_eq!(args["secrets"][1]["value"], "v-b");
        assert_eq!(args["secrets"][1]["username"], "me");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn actions_map_both_ways() {
        let http: ActionIn = serde_json::from_str(
            r#"{"name":"gh","description":"d","kind":{"Http":{"method":"GET","base_url":"https://api.example.com/v1/","header":"Authorization","template":"Bearer {secret}","secret":"TOKEN","allow_body":false,"return_fields":["/login","/id"]}}}"#,
        )
        .unwrap();
        let cmd: ActionIn = serde_json::from_str(
            r#"{"name":"c","description":"","kind":{"Command":{"program":"echo","args":["a","b"],"cwd":"C:/","env":{"X":"TOKEN"}}}}"#,
        )
        .unwrap();
        let rows: Vec<ActionRow> = [Action::from(http), Action::from(cmd)]
            .into_iter()
            .map(|a| ActionInfo { name: a.name, description: a.description, kind: a.kind, ask_phone: a.ask_phone, run_as_user: a.run_as_user }.into())
            .collect();
        assert_eq!((rows[0].kind, rows[0].summary.as_str()), ("http", "GET https://api.example.com/v1/* returns /login, /id"));
        assert_eq!((rows[1].kind, rows[1].summary.as_str(), rows[1].secrets.as_slice()), ("command", "echo a b", ["TOKEN".to_string()].as_slice()));
    }
}

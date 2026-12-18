//! Phone approver (SPEC §9.3, §9.4, §9.8, §9.11, §9.12): `service-sign` key, `phones.json`, relay inbox/outbox,
//! phone approvals. Frames carry names and labels only, never values; inbox errors are generic.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use p256::{PublicKey, SecretKey};
use rsa::rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use vault_core::key::dpapi;
use zeroize::Zeroizing;

const CODE_TTL: Duration = Duration::from_secs(300);
const WAIT: Duration = Duration::from_secs(60);
const SKEW: u64 = 120;
const MAX_PHONES: usize = 5;
const MAX_QUEUE: usize = 64;
const MAX_WAIT_S: u64 = 25;
const GRANT: Duration = Duration::from_secs(3600);
const MAX_DETAIL: usize = 200;
// body budget per sync_page: 55 000 (SPEC 9.14) less room for t/to/ts/snapshot_id/generation/page/last
const PAGE_SECRETS: usize = 55_000 - 512;
const MAX_ENVELOPE: usize = 50_000;
const MAX_REQUESTER: usize = 160;
const ASKS_PER_MIN: usize = 10;
const PING_EVERY: Duration = Duration::from_secs(30);
const PUSH_EVERY: Duration = Duration::from_secs(5);
const MAX_PROPOSALS: usize = 200;
pub const NO_PHONE: &str = "no phone is paired";
pub const DENIED: &str = "denied on the phone";
pub const NO_ANSWER: &str = "no answer from the phone";

#[derive(Clone, Serialize, Deserialize)]
struct Phone {
    id: String,
    name: String,
    state: String,
    sign_pub: String,
    wrap_pub: String,
    peer: String,
    added: u64,
    #[serde(default)]
    sync: bool,
}

/// A verified sync_pull or an admitted sync_ping: the server copies the secrets and calls `Hub::sync_send`.
/// A ping is answered only when `have` differs from the current generation.
pub struct Pull {
    pub phone_id: String,
    pub have: u64,
    pub ping: bool,
}

/// A verified sync_propose (SPEC 9.15); `secret` is None when it failed to decrypt or validate.
pub struct Propose {
    pub proposal_id: String,
    pub name: String,
    pub peer: String,
    pub phone_name: String,
    pub secret: Option<vault_core::Secret>,
}

pub enum Inbound {
    Pull(Pull),
    Propose(Propose),
}

/// A secret added from a phone, shown on the PC until dismissed. Names only.
#[derive(Clone, Serialize, Deserialize)]
struct FromPhone {
    name: String,
    phone_name: String,
    at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct PhonesFile {
    approver: String,
    phones: Vec<Phone>,
    #[serde(default)]
    from_phone: Vec<FromPhone>,
}

struct Pending {
    nonce: String,
    op: String,
    args_hash: String,
    phones: Vec<String>,
    expires: Instant,
    decision: Option<bool>,
    grant: bool,
    /// run_action of an input-file action: no 1 h grant, each file's hash is approved (SPEC 7.4)
    input_file: bool,
}

/// A grant is valid on run_action only, and never for an input-file action.
fn grant_ok(p: &Pending, grant: &str) -> bool {
    grant.is_empty() || (grant == "1h" && p.op == "run_action" && !p.input_file)
}

struct Inner {
    home: PathBuf,
    file: PhonesFile,
    key: Option<SigningKey>,
    wrap: Option<SecretKey>,
    code: Option<(String, Instant)>,
    queue: VecDeque<(Option<Instant>, Value)>,
    pending: HashMap<String, Pending>,
    /// (requester exe full path, action name) -> granted at; memory only (SPEC 9.12)
    grants: HashMap<(String, String), Instant>,
    limit: Limiter,
    /// phone id -> last answered ping / last push (SPEC 9.15); separate limits
    pinged: HashMap<String, Instant>,
    pushed: HashMap<String, Instant>,
    push_later: HashSet<String>,
    /// last MAX_PROPOSALS (proposal_id, reply fields)
    proposals: VecDeque<(String, Value)>,
}

/// Phone approval rate limit (SPEC 9.12): one waiting approval per requester exe path,
/// 10 unanswered or denied asks a minute in total (an approved ask is refunded).
#[derive(Default)]
struct Limiter {
    waiting: HashSet<String>,
    recent: VecDeque<Instant>,
}

impl Limiter {
    fn admit(&mut self, path: &str, now: Instant) -> Result<(), String> {
        if self.waiting.contains(path) {
            return Err("an approval is already waiting on your phone".into());
        }
        while self.recent.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60)) {
            self.recent.pop_front();
        }
        if self.recent.len() >= ASKS_PER_MIN {
            return Err("too many approval requests; try again in a minute".into());
        }
        self.recent.push_back(now);
        self.waiting.insert(path.into());
        Ok(())
    }

    /// An approved ask does not count against the minute cap.
    fn refund(&mut self, at: Instant) {
        if let Some(i) = self.recent.iter().position(|t| *t == at) {
            self.recent.remove(i);
        }
    }
}

/// One lock for all phone state; waiters sleep on `cv`, which releases it (no lock is held across a wait).
pub struct Hub {
    m: Mutex<Inner>,
    cv: Condvar,
}

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn rand_hex() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    hex(&b)
}

/// SPEC 8.6 format: lowercase hex SHA-256 of the DER, groups of 4.
fn fingerprint(b64: &str) -> String {
    let h = hex(&Sha256::digest(B64.decode(b64).unwrap_or_default()));
    h.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ")
}

/// Uncompressed P-256 SPKI (91 bytes) only.
fn parse_spki(b64: &str) -> Option<VerifyingKey> {
    let der = B64.decode(b64).ok().filter(|d| d.len() == 91)?;
    VerifyingKey::from_public_key_der(&der).ok()
}

/// DER only; high-S accepted (SPEC 9.11).
fn verify(key: &VerifyingKey, msg: &[u8], sig_b64: &str) -> bool {
    let Some(sig) = B64.decode(sig_b64).ok().and_then(|d| Signature::from_der(&d).ok()) else { return false };
    let sig = sig.normalize_s().unwrap_or(sig);
    key.verify(msg, &sig).is_ok()
}

pub(crate) fn label(op: &str) -> &'static str {
    match op {
        "reveal" => "Copy value",
        "add_secret" => "Add secret",
        "edit_secret" => "Edit secret",
        "remove_secret" => "Remove secret",
        "add_action" => "Add action",
        "remove_action" => "Remove action",
        "import" => "Import secrets",
        "run_action" => "Run action",
        "mint_signing_key" => "Create signing key",
        "recovery_create" => "Create recovery kit",
        "restore" => "Restore from backup",
        "phone_enroll_confirm" | "phone_enroll_begin" => "Add phone",
        "phone_remove" => "Remove phone",
        "set_approver" => "Change who approves",
        "sync_enable" => "Send secrets to this phone",
        "phone_rename" => "Rename phone",
        "transfer_send" => "Send secrets to a new computer",
        "transfer_finish" => "Add secrets from another computer",
        _ => "Unknown",
    }
}

/// Full executable path of `pid`, "" when it cannot be read.
pub(crate) fn exe_path(pid: u32) -> String {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: the handle is checked and closed; buf/len describe a live buffer.
    let ok = unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            false
        } else {
            let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) != 0;
            CloseHandle(h);
            ok
        }
    };
    if ok { String::from_utf16_lossy(&buf[..len as usize]) } else { image_name(pid).map(|p| win32_path(&p)).unwrap_or_default() }
}

#[repr(C)]
struct UnicodeString {
    len: u16,
    max: u16,
    buf: *mut u16,
}
#[repr(C)]
struct ProcessIdInfo {
    pid: usize,
    name: UnicodeString,
}
#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(class: u32, info: *mut core::ffi::c_void, len: u32, ret: *mut u32) -> i32;
}

/// The kernel's image name for `pid` (`\Device\HarddiskVolumeN\...`) without opening the process:
/// the service runs as NT SERVICE\PlexarVault, which may not open the user's processes.
fn image_name(pid: u32) -> Option<String> {
    let mut buf = vec![0u16; 32767];
    let mut info = ProcessIdInfo { pid: pid as usize, name: UnicodeString { len: 0, max: (buf.len() * 2) as u16, buf: buf.as_mut_ptr() } };
    // SAFETY: SystemProcessIdInformation (88) writes at most `max` bytes into `buf`, which outlives the call.
    let st = unsafe { NtQuerySystemInformation(88, &mut info as *mut _ as *mut _, std::mem::size_of::<ProcessIdInfo>() as u32, std::ptr::null_mut()) };
    (st == 0 && info.name.len > 0).then(|| String::from_utf16_lossy(&buf[..info.name.len as usize / 2]))
}

/// `\Device\HarddiskVolumeN\x` -> `C:\x` through the drive letters' device names; unchanged when none matches.
fn win32_path(native: &str) -> String {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    for l in b'A'..=b'Z' {
        let drive = [l as u16, b':' as u16, 0];
        let mut t = [0u16; 512];
        // SAFETY: drive is NUL-terminated and t/len describe a live buffer.
        let n = unsafe { QueryDosDeviceW(drive.as_ptr(), t.as_mut_ptr(), t.len() as u32) } as usize;
        if n == 0 {
            continue;
        }
        let dev = String::from_utf16_lossy(&t[..t.iter().position(|&c| c == 0).unwrap_or(n)]);
        if let Some(rest) = native.strip_prefix(dev.as_str()).filter(|r| r.starts_with('\\')) {
            return format!("{}:{rest}", l as char);
        }
    }
    native.to_string()
}

#[cfg(test)]
mod exe_path_tests {
    #[test]
    fn kernel_name_matches_win32_path() {
        let me = std::process::id();
        let want = std::env::current_exe().unwrap().to_string_lossy().to_string();
        let got = super::win32_path(&super::image_name(me).unwrap());
        assert!(got.eq_ignore_ascii_case(&want), "{got} vs {want}");
    }
}

/// Install roots, read from the service's own environment (never the client's).
pub(crate) fn trusted_roots() -> Vec<String> {
    ["ProgramFiles", "ProgramFiles(x86)", "SystemRoot"].iter().filter_map(|k| std::env::var(k).ok()).filter(|v| !v.is_empty()).collect()
}

/// Full executable path + " (pid N)", clipped from the front to 160 chars, and whether the path is outside every trusted root.
pub(crate) fn requester(path: &str, pid: u32, roots: &[String]) -> (String, bool) {
    let p = if path.is_empty() { "unknown program" } else { path };
    let full = format!("{p} (pid {pid})");
    let n = full.chars().count();
    let shown = if n > MAX_REQUESTER { format!("…{}", full.chars().skip(n - MAX_REQUESTER + 1).collect::<String>()) } else { full };
    let lower = path.to_lowercase();
    let trusted = !path.is_empty()
        && roots.iter().any(|r| lower.starts_with(&format!("{}\\", r.trim_end_matches('\\').to_lowercase())));
    (shown, !trusted)
}

fn save(home: &Path, f: &PhonesFile) -> Result<(), String> {
    let path = home.join("phones.json");
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(f).map_err(|_| "encode failed".to_string())?;
    std::fs::write(&tmp, data).and_then(|_| std::fs::rename(&tmp, &path)).map_err(|_| "could not save phones".to_string())
}

/// `pvault-service reset-approver`: approver back to "either"; keeps the phones when they still parse.
pub fn reset_approver(home: &Path) -> Result<PathBuf, String> {
    let phones = std::fs::read(home.join("phones.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| serde_json::from_value::<Vec<Phone>>(v["phones"].clone()).ok())
        .unwrap_or_default();
    save(home, &PhonesFile { approver: "either".into(), phones, from_phone: vec![] })?;
    Ok(home.join("phones.json"))
}

/// Names only, never values; at most MAX_DETAIL chars.
fn clip(d: &str) -> String {
    if d.chars().count() <= MAX_DETAIL {
        return d.into();
    }
    d.chars().take(MAX_DETAIL - 1).chain(Some('…')).collect()
}

/// A DPAPI-protected P-256 scalar beside key.dpapi, created on first need; never logged.
fn load_key(path: &Path) -> Result<SecretKey, String> {
    let bad = || "service key unreadable".to_string();
    match dpapi::read(path).map_err(|_| bad())? {
        Some(s) => B64.decode(s.trim()).ok().and_then(|b| SecretKey::from_slice(&Zeroizing::new(b)).ok()).ok_or_else(bad),
        None => {
            let k = SecretKey::random(&mut OsRng);
            dpapi::write(path, &Zeroizing::new(B64.encode(k.to_bytes()))).map_err(|_| "service key write failed".to_string())?;
            Ok(k)
        }
    }
}

impl Inner {
    fn key(&mut self) -> Result<&SigningKey, String> {
        if self.key.is_none() {
            self.key = Some(SigningKey::from(load_key(&self.home.join("service-sign.dpapi"))?));
        }
        Ok(self.key.as_ref().expect("set above"))
    }

    /// `service-wrap` (SPEC 9.15): ECDH key the phone seals proposals to.
    fn wrap(&mut self) -> Result<&SecretKey, String> {
        if self.wrap.is_none() {
            self.wrap = Some(load_key(&self.home.join("service-wrap.dpapi"))?);
        }
        Ok(self.wrap.as_ref().expect("set above"))
    }

    /// Signs the serialised body once and queues exactly those bytes.
    fn send(&mut self, peer: &str, body: Value, expires: Option<Instant>) -> Result<(), String> {
        let raw = body.to_string();
        let sig: Signature = self.key()?.sign(raw.as_bytes());
        let env = json!({"v": 1, "body": raw, "sig": B64.encode(sig.to_der().as_bytes())}).to_string();
        self.queue.push_back((expires, json!({"peer": peer, "body": env})));
        if self.queue.len() > MAX_QUEUE {
            self.queue.pop_front();
        }
        Ok(())
    }

    /// Atomic save, then adopt: memory never runs ahead of disk.
    fn commit(&mut self, f: PhonesFile) -> Result<(), String> {
        save(&self.home, &f)?;
        self.file = f;
        Ok(())
    }

    fn target(&self, op: &str, a: &Value) -> String {
        let s = |v: &Value| v.as_str().unwrap_or("").to_string();
        match op {
            "import" => format!("{} secrets", a["secrets"].as_array().map_or(0, |l| l.len())),
            "set_approver" => s(&a["approver"]),
            "recovery_create" => "24 recovery words".into(),
            "restore" => "from a backup file".into(),
            "transfer_send" => s(&a["to_name"]),
            "transfer_finish" => "secrets from another computer".into(),
            "phone_enroll_confirm" | "phone_remove" | "sync_enable" | "phone_rename" => self.file.phones.iter().find(|p| a["id"] == p.id.as_str()).map(|p| p.name.clone()).unwrap_or_default(),
            _ => [&a["name"], &a["secret"]["name"], &a["action"]["name"], &a["id"]].into_iter().find(|v| v.is_string()).map(s).unwrap_or_default(),
        }
    }
}

impl Hub {
    pub fn new(home: PathBuf) -> Result<Hub, String> {
        let file = match std::fs::read(home.join("phones.json")) {
            Ok(b) => serde_json::from_slice(&b).map_err(|_| "phones.json is corrupt".to_string())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PhonesFile { approver: "either".into(), phones: vec![], from_phone: vec![] },
            Err(_) => return Err("phones.json unreadable".into()),
        };
        let inner = Inner {
            home, file, key: None, wrap: None, code: None, queue: VecDeque::new(), pending: HashMap::new(), grants: HashMap::new(), limit: Limiter::default(),
            pinged: HashMap::new(), pushed: HashMap::new(), push_later: HashSet::new(), proposals: VecDeque::new(),
        };
        Ok(Hub { m: Mutex::new(inner), cv: Condvar::new() })
    }

    /// display.target (SPEC 9.12), also the history target.
    pub fn target(&self, op: &str, a: &Value) -> String {
        self.m.lock().unwrap().target(op, a)
    }

    pub fn approver(&self) -> String {
        self.m.lock().unwrap().file.approver.clone()
    }

    pub fn active_count(&self) -> usize {
        self.m.lock().unwrap().file.phones.iter().filter(|p| p.state == "active").count()
    }

    /// A live 1 h grant for this requester exe + action (SPEC 9.12).
    pub fn granted(&self, pid: u32, action: &str) -> bool {
        let path = exe_path(pid);
        let mut g = self.m.lock().unwrap();
        g.grants.retain(|_, t| t.elapsed() < GRANT);
        !path.is_empty() && g.grants.contains_key(&(path, action.to_string()))
    }

    pub fn list(&self) -> Value {
        let g = self.m.lock().unwrap();
        let rows: Vec<Value> = g
            .file
            .phones
            .iter()
            .map(|p| json!({"id": p.id, "name": p.name, "state": p.state, "sign_fp": fingerprint(&p.sign_pub), "wrap_fp": fingerprint(&p.wrap_pub), "added": p.added, "sync": p.sync}))
            .collect();
        json!(rows)
    }

    /// The privileged phone ops; the caller has already approved the request.
    pub fn op(&self, op: &str, a: &Value) -> Result<Value, String> {
        let mut g = self.m.lock().unwrap();
        let id = a["id"].as_str().unwrap_or("");
        let out = match op {
            "phone_enroll_begin" => {
                let der = g.key()?.verifying_key().to_public_key_der().map_err(|_| "encode failed".to_string())?;
                let (code, service_pub) = (rand_hex(), B64.encode(der.as_bytes()));
                g.code = Some((code.clone(), Instant::now()));
                let qr = json!({"v": 1, "code": code, "service_pub": service_pub}).to_string();
                json!({"code": code, "service_pub": service_pub, "qr": qr})
            }
            "phone_enroll_confirm" => {
                let mut f = g.file.clone();
                let p = f.phones.iter_mut().find(|p| p.id == id && p.state == "pending").ok_or("unknown or not pending phone")?;
                p.state = "active".into();
                let peer = p.peer.clone();
                g.commit(f)?;
                let _ = g.send(&peer, json!({"t": "phone_enrolled", "to": peer, "ts": now_s(), "id": id}), None);
                json!({})
            }
            "phone_remove" => {
                let mut f = g.file.clone();
                let i = f.phones.iter().position(|p| p.id == id).ok_or("unknown phone")?;
                let active = f.phones.iter().filter(|p| p.state == "active").count();
                if f.approver == "phone" && f.phones[i].state == "active" && active == 1 {
                    return Err("change who approves first".into());
                }
                let peer = f.phones.remove(i).peer;
                g.commit(f)?;
                g.grants.clear();
                let _ = g.send(&peer, json!({"t": "phone_removed", "to": peer, "ts": now_s(), "id": id}), None);
                json!({})
            }
            "set_approver" => {
                let v = a["approver"].as_str().filter(|v| ["hello", "phone", "either"].contains(v)).ok_or("approver must be hello, phone or either")?;
                if v == "phone" && !g.file.phones.iter().any(|p| p.state == "active") {
                    return Err("pair and confirm a phone first".into());
                }
                let mut f = g.file.clone();
                f.approver = v.into();
                g.commit(f)?;
                g.grants.clear();
                json!({})
            }
            "sync_enable" | "phone_rename" => {
                let mut f = g.file.clone();
                let p = f.phones.iter_mut().find(|p| p.id == id).ok_or("unknown phone")?;
                if op == "sync_enable" {
                    p.sync = a["on"].as_bool().ok_or("on must be true or false")?;
                } else {
                    let name = a["name"].as_str().map(str::trim).filter(|n| (1..=40).contains(&n.chars().count())).ok_or("name must be 1-40 characters")?;
                    p.name = name.into();
                }
                g.commit(f)?;
                json!({})
            }
            _ => return Err("unknown op".into()),
        };
        self.cv.notify_all();
        Ok(out)
    }

    /// Blocks until a frame is queued or `wait_s` (max 25) passes; returns and removes all queued frames.
    pub fn outbox(&self, wait_s: u64) -> Value {
        let end = Instant::now() + Duration::from_secs(wait_s.min(MAX_WAIT_S));
        let mut g = self.m.lock().unwrap();
        loop {
            let now = Instant::now();
            g.queue.retain(|(e, _)| e.is_none_or(|e| e > now));
            let left = end.saturating_duration_since(now);
            if !g.queue.is_empty() || left.is_zero() {
                let frames: Vec<Value> = g.queue.drain(..).map(|(_, f)| f).collect();
                return json!({"frames": frames});
            }
            g = self.cv.wait_timeout(g, left).unwrap().0;
        }
    }

    /// Ok(Some(..)) for a pull/ping the caller answers with `sync_send`, or a proposal it finishes with `propose_done`.
    pub fn inbox(&self, peer: &str, raw: &str) -> Result<Option<Inbound>, String> {
        let r = self.handle(peer, raw);
        self.cv.notify_all();
        r.ok_or_else(|| "refused".to_string())
    }

    fn handle(&self, peer: &str, raw: &str) -> Option<Option<Inbound>> {
        #[derive(Deserialize)]
        struct Envelope {
            v: u64,
            body: String,
            sig: String,
        }
        if peer.len() != 32 || !peer.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let env: Envelope = serde_json::from_str(raw).ok().filter(|e: &Envelope| e.v == 1)?;
        let b: Value = serde_json::from_str(&env.body).ok()?;
        if b["to"] != "service" || now_s().abs_diff(b["ts"].as_u64()?) > SKEW {
            return None;
        }
        let s = |k: &str| b[k].as_str();
        let mut g = self.m.lock().unwrap();
        match s("t")? {
            "phone_enroll" => {
                let sign = parse_spki(s("sign_pub")?)?;
                if !verify(&sign, env.body.as_bytes(), &env.sig) {
                    return None;
                }
                let mut reply = json!({"t": "phone_enroll_reply", "to": peer, "ts": now_s()});
                let code = s("code").unwrap_or("");
                let live = g.code.as_ref().is_some_and(|(c, t)| t.elapsed() < CODE_TTL && bool::from(c.as_bytes().ct_eq(code.as_bytes())));
                // a wrong code consumes nothing; the right one is consumed whatever happens next
                let name = s("name").map(str::trim).unwrap_or("");
                let wrap = s("wrap_pub").unwrap_or("");
                let problem = if !live {
                    Some("pairing code is wrong or expired")
                } else {
                    g.code = None;
                    if !(1..=40).contains(&name.chars().count()) {
                        Some("name must be 1-40 characters")
                    } else if parse_spki(wrap).is_none() {
                        Some("bad key")
                    } else if g.file.phones.len() >= MAX_PHONES {
                        Some("too many phones")
                    } else {
                        None
                    }
                };
                if let Some(e) = problem {
                    reply["err"] = json!(e);
                    let _ = g.send(peer, reply, None);
                    return None;
                }
                let id = rand_hex();
                let mut f = g.file.clone();
                let phone = Phone { id: id.clone(), name: name.into(), state: "pending".into(), sign_pub: s("sign_pub")?.into(), wrap_pub: wrap.into(), peer: peer.into(), added: now_s(), sync: false };
                f.phones.push(phone);
                if g.commit(f).is_err() {
                    reply["err"] = json!("could not save");
                    let _ = g.send(peer, reply, None);
                    return None;
                }
                reply["id"] = json!(id);
                g.send(peer, reply, None).ok().map(|_| None)
            }
            "approve_answer" => {
                let (id, phone_id) = (s("id")?, s("phone_id")?);
                let p = g.pending.get(id)?;
                if p.decision.is_some() || p.expires <= Instant::now() || !p.phones.iter().any(|x| x == phone_id) {
                    return None;
                }
                // an answer with a grant where none is allowed is invalid
                let grant = s("grant").unwrap_or("");
                if !grant_ok(p, grant) {
                    return None;
                }
                let decision = match s("decision")? {
                    "deny" => false,
                    "approve" => {
                        let phone = g.file.phones.iter().find(|x| x.id == phone_id && x.state == "active")?;
                        let msg = format!("pvault-approve:{}:{}:{}:{}", p.nonce, p.op, p.args_hash, grant);
                        if !verify(&parse_spki(&phone.sign_pub)?, msg.as_bytes(), s("signature")?) {
                            return None;
                        }
                        true
                    }
                    _ => return None,
                };
                let p = g.pending.get_mut(id)?;
                p.decision = Some(decision);
                p.grant = decision && grant == "1h";
                Some(None)
            }
            "sync_pull" => {
                let phone_id = s("phone_id")?;
                let phone = g.file.phones.iter().find(|p| p.id == phone_id && p.state == "active" && p.sync)?;
                if !verify(&parse_spki(&phone.sign_pub)?, env.body.as_bytes(), &env.sig) {
                    return None;
                }
                Some(Some(Inbound::Pull(Pull { phone_id: phone_id.into(), have: b["have"].as_u64()?, ping: false })))
            }
            // unsigned (SPEC 9.15): the answer goes only to the stored peer, signed and sealed to vault-wrap
            "sync_ping" => {
                let phone_id = s("phone_id")?;
                g.file.phones.iter().find(|p| p.id == phone_id && p.state == "active" && p.sync)?;
                let have = b["have"].as_u64()?;
                if g.pinged.get(phone_id).is_some_and(|t| t.elapsed() < PING_EVERY) {
                    return Some(None);
                }
                Some(Some(Inbound::Pull(Pull { phone_id: phone_id.into(), have, ping: true })))
            }
            "sync_propose" => {
                let phone_id = s("phone_id")?;
                let phone = g.file.phones.iter().find(|p| p.id == phone_id && p.state == "active" && p.sync)?;
                if !verify(&parse_spki(&phone.sign_pub)?, env.body.as_bytes(), &env.sig) {
                    return None;
                }
                let (peer, phone_name) = (phone.peer.clone(), phone.name.clone());
                let proposal_id = s("proposal_id").filter(|i| i.len() == 32 && i.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))?.to_string();
                if let Some(r) = g.proposals.iter().find(|(i, _)| *i == proposal_id).map(|(_, r)| r.clone()) {
                    let _ = g.send(&peer, propose_reply(&peer, &proposal_id, r), None);
                    return Some(None);
                }
                let name = s("name").unwrap_or("").to_string();
                let secret = g.wrap().ok().and_then(|k| open_propose(k, &b, &name));
                Some(Some(Inbound::Propose(Propose { proposal_id, name, peer, phone_name, secret })))
            }
            _ => None,
        }
    }

    /// sync_hint {generation} to every active sync-on phone, after a change to secrets.
    pub fn hint(&self, generation: u64) {
        let mut g = self.m.lock().unwrap();
        let peers: Vec<String> = g.file.phones.iter().filter(|p| p.state == "active" && p.sync).map(|p| p.peer.clone()).collect();
        for peer in peers {
            let _ = g.send(&peer, json!({"t": "sync_hint", "to": peer, "ts": now_s(), "generation": generation}), None);
        }
        drop(g);
        self.cv.notify_all();
    }

    /// Answers a verified pull with a snapshot (`items` = (name, Secret JSON), empty when up to date).
    /// Encrypts with no lock held. The outbox holds MAX_QUEUE frames and never drops a page of this
    /// snapshot: only the pages that fit now are queued, and `last` is true only on the snapshot's real
    /// final page, so a cut-short snapshot ends without `last` and the phone keeps its old set and pulls again.
    pub fn sync_send(&self, pull: &Pull, generation: u64, items: &[(String, Zeroizing<String>)]) {
        let Some((wrap, peer)) = self.m.lock().unwrap().file.phones.iter().find(|p| p.id == pull.phone_id && p.state == "active" && p.sync).map(|p| (p.wrap_pub.clone(), p.peer.clone())) else { return };
        let Some(wrap) = B64.decode(&wrap).ok().and_then(|d| PublicKey::from_public_key_der(&d).ok()) else { return };
        let mut pages: Vec<Vec<Value>> = vec![vec![]];
        let mut size = 0;
        if pull.have != generation {
            for (name, plain) in items {
                let mut nonce = [0u8; 24];
                OsRng.fill_bytes(&mut nonce);
                let mut e = seal(name, plain.as_bytes(), &wrap, &SecretKey::random(&mut OsRng), &nonce).unwrap_or_else(|| json!({"name": name, "too_large": true}));
                if e.to_string().len() > MAX_ENVELOPE {
                    e = json!({"name": name, "too_large": true});
                }
                let n = e.to_string().len() + 1;
                if size + n > PAGE_SECRETS && !pages.last().is_some_and(Vec::is_empty) {
                    pages.push(vec![]);
                    size = 0;
                }
                size += n;
                pages.last_mut().expect("non-empty").push(e);
            }
        }
        let snapshot_id = rand_hex();
        let total = pages.len();
        let mut g = self.m.lock().unwrap();
        let Some(service_wrap) = g.wrap().ok().and_then(|k| k.public_key().to_public_key_der().ok()).map(|d| B64.encode(d.as_bytes())) else { return };
        if pull.ping {
            g.pinged.insert(pull.phone_id.clone(), Instant::now());
        }
        let room = MAX_QUEUE.saturating_sub(g.queue.len());
        for (i, secrets) in pages.into_iter().take(room).enumerate() {
            let body = json!({"t": "sync_page", "to": peer, "ts": now_s(), "snapshot_id": snapshot_id, "generation": generation,
                "page": i, "last": i + 1 == total, "secrets": secrets, "service_wrap": service_wrap});
            let _ = g.send(&peer, body, None);
        }
        drop(g);
        self.cv.notify_all();
    }

    /// Coalesced push after a change (SPEC 9.15): at most one per phone per 5 s. Returns the phones to push to
    /// now and, for phones pushed to recently, the delay before one deferred push (call `push_fired` then).
    pub fn push_plan(&self) -> (Vec<String>, Vec<(String, Duration)>) {
        let mut g = self.m.lock().unwrap();
        let now = Instant::now();
        let ids: Vec<String> = g.file.phones.iter().filter(|p| p.state == "active" && p.sync).map(|p| p.id.clone()).collect();
        let (mut at_once, mut later) = (vec![], vec![]);
        for id in ids {
            match g.pushed.get(&id).map(|t| now.duration_since(*t)) {
                Some(e) if e < PUSH_EVERY => {
                    if g.push_later.insert(id.clone()) {
                        later.push((id, PUSH_EVERY - e));
                    }
                }
                _ => {
                    g.pushed.insert(id.clone(), now);
                    at_once.push(id);
                }
            }
        }
        (at_once, later)
    }

    pub fn push_fired(&self, id: &str) {
        let mut g = self.m.lock().unwrap();
        g.push_later.remove(id);
        g.pushed.insert(id.into(), Instant::now());
    }

    /// Remembers the result for retries, records an added name for the PC, and replies to the stored peer.
    pub fn propose_done(&self, p: &Propose, err: Option<&str>) {
        let mut g = self.m.lock().unwrap();
        let r = match err {
            None => json!({"ok": true}),
            Some(e) => json!({"err": e}),
        };
        g.proposals.push_back((p.proposal_id.clone(), r.clone()));
        if g.proposals.len() > MAX_PROPOSALS {
            g.proposals.pop_front();
        }
        if err.is_none() {
            let mut f = g.file.clone();
            f.from_phone.retain(|x| x.name != p.name);
            f.from_phone.push(FromPhone { name: p.name.clone(), phone_name: p.phone_name.clone(), at: now_s() });
            let _ = g.commit(f);
        }
        let _ = g.send(&p.peer, propose_reply(&p.peer, &p.proposal_id, r), None);
        drop(g);
        self.cv.notify_all();
    }

    pub fn from_phone_list(&self) -> Value {
        json!(self.m.lock().unwrap().file.from_phone)
    }

    pub fn from_phone_dismiss(&self, name: &str) -> Result<Value, String> {
        let mut g = self.m.lock().unwrap();
        let mut f = g.file.clone();
        f.from_phone.retain(|x| x.name != name);
        g.commit(f)?;
        Ok(json!({}))
    }

    /// Sends one signed approve_request per active phone and waits up to 60 s for the first valid answer.
    /// Holds no vault or auth lock; the phones lock is released while waiting.
    /// An approved run_action with grant "1h" records a grant for this exe path + action.
    /// `machine` and `session` are shown only (SPEC 7.8), never used for a decision.
    #[allow(clippy::too_many_arguments)]
    pub fn ask(&self, op: &str, args: &Value, pid: u32, no_phone: &str, detail: Option<String>, input_file: bool, machine: &str, session: Option<&str>) -> Result<(), String> {
        let path = exe_path(pid);
        let (requester, untrusted) = requester(&path, pid, &trusted_roots());
        let mut g = self.m.lock().unwrap();
        if g.file.approver == "hello" {
            return Err("phone approval is off".into());
        }
        let active: Vec<(String, String)> = g.file.phones.iter().filter(|p| p.state == "active").map(|p| (p.id.clone(), p.peer.clone())).collect();
        if active.is_empty() {
            return Err(no_phone.into());
        }
        let asked = Instant::now();
        g.limit.admit(&path, asked)?;
        let (id, nonce, args_hash) = (rand_hex(), rand_hex(), vault_ipc::args_hash(args));
        let expires = Instant::now() + WAIT;
        let mut display = json!({"op_label": label(op), "target": g.target(op, args), "requester": requester, "at": now_s()});
        if let Some(d) = detail {
            display["detail"] = json!(clip(&d));
        }
        if untrusted {
            display["untrusted_location"] = json!(true);
        }
        if !machine.is_empty() {
            display["machine"] = json!(machine);
        }
        if let Some(s) = session {
            display["session"] = json!(s);
        }
        for (_, peer) in &active {
            let body = json!({"t": "approve_request", "to": peer, "ts": now_s(), "id": id, "nonce": nonce, "op": op,
                "args_hash": args_hash, "display": display, "expires_s": WAIT.as_secs()});
            if let Err(e) = g.send(peer, body, Some(expires)) {
                g.limit.waiting.remove(&path);
                return Err(e);
            }
        }
        let phones = active.into_iter().map(|(i, _)| i).collect();
        g.pending.insert(id.clone(), Pending { nonce, op: op.into(), args_hash, phones, expires, decision: None, grant: false, input_file });
        self.cv.notify_all();
        loop {
            let decision = g.pending.get(&id).and_then(|p| p.decision);
            let left = expires.saturating_duration_since(Instant::now());
            if decision.is_some() || left.is_zero() {
                let grant = g.pending.remove(&id).is_some_and(|p| p.grant);
                g.limit.waiting.remove(&path);
                if decision == Some(true) {
                    g.limit.refund(asked);
                }
                if grant && op == "run_action" && !path.is_empty() {
                    let action = args["name"].as_str().unwrap_or("").to_string();
                    g.grants.insert((path.clone(), action), Instant::now());
                }
                return match decision {
                    Some(true) => Ok(()),
                    Some(false) => Err(DENIED.into()),
                    None => Err(NO_ANSWER.into()),
                };
            }
            g = self.cv.wait_timeout(g, left).unwrap().0;
        }
    }
}

/// Per-secret envelope (SPEC 9.14): ECDH(eph, wrap) x -> HKDF-SHA256(info "pvault-sync-v1" || name) -> XChaCha20-Poly1305, AAD = name.
fn seal(name: &str, plain: &[u8], wrap: &PublicKey, eph: &SecretKey, nonce: &[u8; 24]) -> Option<Value> {
    let key = kdf(b"pvault-sync-v1", name, eph, wrap)?;
    let ct = XChaCha20Poly1305::new(key.as_ref().into()).encrypt(XNonce::from_slice(nonce), Payload { msg: plain, aad: name.as_bytes() }).ok()?;
    let eph_pub = eph.public_key().to_public_key_der().ok()?;
    Some(json!({"name": name, "eph_pub": B64.encode(eph_pub.as_bytes()), "nonce": B64.encode(nonce), "ct": B64.encode(ct)}))
}

/// ECDH x-coordinate -> HKDF-SHA256(salt empty, info || UTF-8 name), 32 bytes.
fn kdf(info: &[u8], name: &str, sk: &SecretKey, pk: &PublicKey) -> Option<Zeroizing<[u8; 32]>> {
    let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    let mut key = Zeroizing::new([0u8; 32]);
    shared.extract::<Sha256>(None).expand(&[info, name.as_bytes()].concat(), key.as_mut()).ok()?;
    Some(key)
}

/// sync_propose (SPEC 9.15): the 9.14 sealing with roles swapped, info "pvault-propose-v1"; inner name must equal `name`.
fn open_propose(wrap: &SecretKey, b: &Value, name: &str) -> Option<vault_core::Secret> {
    let plain = open_sealed(wrap, b, name)?;
    serde_json::from_slice::<vault_core::Secret>(&plain).ok().filter(|s| !name.is_empty() && s.name == name)
}

fn open_sealed(wrap: &SecretKey, b: &Value, name: &str) -> Option<Zeroizing<Vec<u8>>> {
    let field = |k: &str| b[k].as_str().and_then(|v| B64.decode(v).ok());
    let eph = field("eph_pub").filter(|d| d.len() == 91).and_then(|d| PublicKey::from_public_key_der(&d).ok())?;
    let nonce = field("nonce").filter(|n| n.len() == 24)?;
    let key = kdf(b"pvault-propose-v1", name, wrap, &eph)?;
    XChaCha20Poly1305::new(key.as_ref().into()).decrypt(XNonce::from_slice(&nonce), Payload { msg: &field("ct")?, aad: name.as_bytes() }).ok().map(Zeroizing::new)
}

fn propose_reply(peer: &str, proposal_id: &str, r: Value) -> Value {
    let mut body = json!({"t": "sync_propose_reply", "to": peer, "ts": now_s(), "proposal_id": proposal_id});
    for (k, v) in r.as_object().into_iter().flatten() {
        body[k] = v.clone();
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_format_and_spki() {
        let k = SigningKey::random(&mut OsRng);
        let der = k.verifying_key().to_public_key_der().unwrap();
        assert_eq!(der.as_bytes().len(), 91);
        let b = B64.encode(der.as_bytes());
        let fp = fingerprint(&b);
        assert_eq!(fp.len(), 64 + 15);
        assert!(parse_spki(&b).is_some());
        let sig: Signature = k.sign(b"m");
        assert!(verify(k.verifying_key(), b"m", &B64.encode(sig.to_der().as_bytes())));
        assert!(!verify(k.verifying_key(), b"x", &B64.encode(sig.to_der().as_bytes())));
        assert!(!verify(k.verifying_key(), b"m", &B64.encode(sig.to_bytes())), "raw r||s accepted");
    }

    #[test]
    fn requester_shows_full_path() {
        let roots = vec![r"C:\Program Files".to_string(), r"C:\Windows\".to_string()];
        assert_eq!(requester(r"C:\Program Files\Plexar Vault\Plexar Vault.exe", 7, &roots), (r"C:\Program Files\Plexar Vault\Plexar Vault.exe (pid 7)".into(), false));
        assert!(!requester(r"c:\windows\system32\cmd.exe", 1, &roots).1, "case-insensitive");
        let (s, u) = requester(r"C:\Users\x\Downloads\Plexar Vault.exe", 9, &roots);
        assert!(u && s == r"C:\Users\x\Downloads\Plexar Vault.exe (pid 9)");
        assert!(requester(r"C:\Program Files Evil\a.exe", 1, &roots).1, "sibling dir is not under the root");
        assert_eq!(requester("", 3, &roots), ("unknown program (pid 3)".into(), true));
        let long = format!(r"C:\Users\x\{}\Plexar Vault.exe", "d".repeat(300));
        let (s, _) = requester(&long, 42, &roots);
        assert!(s.chars().count() == 160 && s.starts_with('…') && s.ends_with(r"\Plexar Vault.exe (pid 42)"));
    }

    #[test]
    fn grant_refused_for_input_file() {
        let p = |op: &str, input_file| Pending { nonce: String::new(), op: op.into(), args_hash: String::new(), phones: vec![], expires: Instant::now(), decision: None, grant: false, input_file };
        assert!(grant_ok(&p("run_action", false), "1h"));
        assert!(!grant_ok(&p("run_action", true), "1h"), "1h grant accepted for an input-file action");
        assert!(grant_ok(&p("run_action", true), ""));
        assert!(!grant_ok(&p("reveal", false), "1h"));
        assert!(!grant_ok(&p("run_action", false), "24h"));
    }

    #[test]
    fn phone_requests_rate_limited() {
        let mut l = Limiter::default();
        let t0 = Instant::now();
        l.admit("a", t0).unwrap();
        assert_eq!(l.admit("a", t0).unwrap_err(), "an approval is already waiting on your phone");
        l.waiting.remove("a");
        for i in 1..10 {
            l.admit(&format!("p{i}"), t0).unwrap();
        }
        assert_eq!(l.admit("z", t0).unwrap_err(), "too many approval requests; try again in a minute");
        l.refund(t0);
        assert!(l.admit("z", t0).is_ok(), "an approved ask is refunded");
        assert!(l.admit("y", t0).is_err());
        assert!(l.admit("w", t0 + Duration::from_secs(60)).is_ok(), "window slides");
    }

    #[test]
    fn clip_by_chars_and_reset_approver() {
        assert_eq!(clip("abc"), "abc");
        let long = "é".repeat(300);
        let c = clip(&long);
        assert!(c.chars().count() == 200 && c.ends_with('…'));
        let home = std::env::temp_dir().join(format!("pvault-reset-{}", rand_hex()));
        std::fs::create_dir_all(&home).unwrap();
        reset_approver(&home).unwrap(); // missing file
        std::fs::write(home.join("phones.json"), r#"{"approver":"phone","phones":[{"id":"a","name":"n","state":"active","sign_pub":"","wrap_pub":"","peer":"p","added":1}]}"#).unwrap();
        reset_approver(&home).unwrap();
        let f: PhonesFile = serde_json::from_slice(&std::fs::read(home.join("phones.json")).unwrap()).unwrap();
        assert!(f.approver == "either" && f.phones.len() == 1);
        std::fs::write(home.join("phones.json"), "{corrupt").unwrap();
        reset_approver(&home).unwrap();
        let f: PhonesFile = serde_json::from_slice(&std::fs::read(home.join("phones.json")).unwrap()).unwrap();
        assert!(f.approver == "either" && f.phones.is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn sync_envelope_known_answer() {
        let eph = SecretKey::from_slice(&[0x11; 32]).unwrap();
        let wrap = SecretKey::from_slice(&[0x22; 32]).unwrap();
        let plain = r#"{"name":"K","kind":"api_key","value":"v","username":null,"url":null,"note":null}"#;
        let e = seal("K", plain.as_bytes(), &wrap.public_key(), &eph, &[0x33; 24]).unwrap();
        let ct = B64.decode(e["ct"].as_str().unwrap()).unwrap();
        println!("KAT ct hex: {}", hex(&ct));
        assert_eq!(hex(&ct), KAT_CT);
        assert_eq!(e["eph_pub"], "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAhfmF/C2RDkoJ4+WmZ5pojpPLBUr321s32bluAKC1O0ZSn3ry5dxLS3aPKhaqHZaVvRfx1hZllLyiXxlMG5XlA==");
        // phone side: ECDH(wrap, eph_pub)
        let eph_pub = PublicKey::from_public_key_der(&B64.decode(e["eph_pub"].as_str().unwrap()).unwrap()).unwrap();
        let shared = p256::ecdh::diffie_hellman(wrap.to_nonzero_scalar(), eph_pub.as_affine());
        let mut key = [0u8; 32];
        shared.extract::<Sha256>(None).expand(b"pvault-sync-v1K", &mut key).unwrap();
        assert_eq!(hex(&key), "e6c345012c043e7ec3c558aa3cd6bc3be835d58ae897d3c869fb552b8f86958c");
        let pt = XChaCha20Poly1305::new((&key).into()).decrypt(XNonce::from_slice(&[0x33; 24]), Payload { msg: &ct, aad: b"K" }).unwrap();
        assert_eq!(pt, plain.as_bytes());
        assert!(XChaCha20Poly1305::new((&key).into()).decrypt(XNonce::from_slice(&[0x33; 24]), Payload { msg: &ct, aad: b"X" }).is_err());
    }
    #[test]
    fn propose_known_answer() {
        let eph = SecretKey::from_slice(&[0x44; 32]).unwrap();
        let wrap = SecretKey::from_slice(&[0x55; 32]).unwrap();
        let plain = r#"{"name":"P","kind":"password","value":"pw","username":null,"url":null,"note":null}"#;
        // phone side seals to service_wrap
        let key = kdf(b"pvault-propose-v1", "P", &eph, &wrap.public_key()).unwrap();
        let ct = XChaCha20Poly1305::new(key.as_ref().into()).encrypt(XNonce::from_slice(&[0x66; 24]), Payload { msg: plain.as_bytes(), aad: b"P" }).unwrap();
        let spki = |k: &SecretKey| B64.encode(k.public_key().to_public_key_der().unwrap().as_bytes());
        println!("KAT propose eph_pub: {}\nKAT propose service_wrap: {}\nKAT propose ct: {}", spki(&eph), spki(&wrap), B64.encode(&ct));
        let b = json!({"eph_pub": spki(&eph), "nonce": B64.encode([0x66; 24]), "ct": B64.encode(&ct)});
        assert_eq!(B64.encode(&ct), "4dDpn+JklG032co6ktu1em5W5Wr/De/6s53fkv/DgrIyLviEqrltCwqb3pa1lpxUBFOASzVIGlkAIllUJkYlw5AS+M1WlcOMuUodp7oIE4QQJR8AdEKRC5VyWPN3tQhzmX4=");
        assert_eq!(open_sealed(&wrap, &b, "P").unwrap().as_slice(), plain.as_bytes());
        assert!(open_sealed(&wrap, &b, "Q").is_none(), "outer name is bound");
        assert!(open_sealed(&SecretKey::from_slice(&[0x56; 32]).unwrap(), &b, "P").is_none());
        // a valid kind parses; the inner name must equal the outer one
        let ok = r#"{"name":"P","kind":"login","value":"pw","username":null,"url":null,"note":null}"#;
        let ct = XChaCha20Poly1305::new(key.as_ref().into()).encrypt(XNonce::from_slice(&[0x66; 24]), Payload { msg: ok.as_bytes(), aad: b"P" }).unwrap();
        let b = json!({"eph_pub": spki(&eph), "nonce": B64.encode([0x66; 24]), "ct": B64.encode(&ct)});
        assert!(open_propose(&wrap, &b, "P").is_some_and(|s| s.name == "P"));
    }

    // reference vector shared with the phone team (ct b64 XFYOkle/...3WR6)
    const KAT_CT: &str = "5c560e9257bf8ce77cbaae6b60797a7e6182edcec3d02681c9c2a1adf32a146915c048bdd1f6b2fde20b4e551d3ace6e7f6ea933337a6214559d8215551ab492895cfb80c69e7487638b02d82a0811c2a587f7692b3c9356199e576dc4dd647a";
}

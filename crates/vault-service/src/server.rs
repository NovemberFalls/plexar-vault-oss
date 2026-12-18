//! Named-pipe broker (SPEC §8.1, §8.2, §8.6, §8.7). Errors sent to clients never carry values (I4).
use crate::auth::{Approvals, NONCE_TTL};
use crate::phone::{Hub, Inbound, Pull, DENIED, NO_ANSWER, NO_PHONE};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use vault_core::actions::run_action_with;
use vault_core::scrub::{Scrubber, StreamScrubber};
use vault_core::key::DpapiKey;
use vault_core::{Action, ActionInput, ActionKind, KeySource, Secret, StaticKey, Vault};
use vault_ipc::{read_frame, write_frame, Auth, Request, PRIVILEGED};
use zeroize::Zeroizing;
use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::IO::CancelIoEx;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

#[path = "keys.rs"]
mod keys;
#[path = "imports.rs"]
mod imports;
#[path = "proposals.rs"]
mod proposals;
#[path = "history.rs"]
mod history;
#[path = "recovery.rs"]
mod recovery;
#[path = "transfer.rs"]
mod transfer;
#[path = "userjobs.rs"]
mod userjobs;

// 0x12019b = read/write without FILE_CREATE_PIPE_INSTANCE (SPEC 8.6)
pub const SERVICE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;OW)(A;;0x12019b;;;IU)";
#[cfg(debug_assertions)]
pub const CONSOLE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;OW)";

const MAX_CONNECTIONS: usize = 64;
const MAX_PER_PID: usize = 8;
const IDLE: Duration = Duration::from_secs(60);
const WRITE_DEADLINE: Duration = Duration::from_secs(10);
const LIFETIME: Duration = Duration::from_secs(600);
const INPUT_MAX: u64 = 1 << 30;
const OUTPUT_MAX: u64 = 1 << 20;
const OUTPUTS_MAX: usize = 8;

struct State {
    home: PathBuf,
    conns: AtomicUsize,
    per_pid: Mutex<HashMap<u32, usize>>,
    vault: Mutex<Vault>,
    auth: Mutex<Approvals>,
    phones: Arc<Hub>,
    proposals: proposals::Proposals,
    imports: imports::Imports,
    history: history::History,
    recovery: recovery::Recovery,
    transfer: transfer::Pending,
    user_jobs: userjobs::Jobs,
    /// this computer's DNS host name, cleaned (SPEC 7.8)
    machine: String,
}

/// What one request leaves in the history (SPEC 7.8); filled in by dispatch, written by `handle` with no lock held.
struct Note {
    log: bool,
    op: Option<&'static str>,
    label: Option<&'static str>,
    target: String,
    requester: Option<String>,
    session: Option<String>,
    via: &'static str,
    /// approval passed: an error after this is `failed`
    approved: bool,
    outcome: Option<&'static str>,
}

impl Note {
    fn mark(&mut self, label: &'static str, target: String, via: &'static str, outcome: &'static str) {
        (self.log, self.label, self.target, self.via, self.outcome) = (true, Some(label), target, via, Some(outcome));
    }
}

fn machine_name() -> String {
    use windows_sys::Win32::System::SystemInformation::{ComputerNameDnsHostname, GetComputerNameExW};
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    // SAFETY: buf/len describe a live buffer.
    if unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut len) } == 0 {
        return String::new();
    }
    history::clean(&String::from_utf16_lossy(&buf[..len as usize]), history::MAX_SESSION)
}

fn open_vault(home: &Path) -> Result<Vault, String> {
    Vault::open_at(home, &DpapiKey { path: home.join("key.dpapi") }).map_err(|e| e.to_string())
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn create(pipe: &str, sddl: &str, first: bool) -> io::Result<File> {
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let w = wide(sddl);
    // SAFETY: w is NUL-terminated; sd is freed with LocalFree below.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
    let name = wide(pipe);
    let open = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    let mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    // SAFETY: all pointers are live for the call.
    let h = unsafe { CreateNamedPipeW(name.as_ptr(), open, mode, PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, &sa) };
    let e = io::Error::last_os_error();
    // SAFETY: sd came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(sd as _) };
    if h == INVALID_HANDLE_VALUE {
        return Err(e);
    }
    // SAFETY: h is a fresh, owned pipe handle.
    Ok(unsafe { File::from_raw_handle(h as _) })
}

pub fn serve(home: &Path, pipe: &str, sddl: &str) -> Result<(), String> {
    let state = Arc::new(State { home: home.to_path_buf(), conns: AtomicUsize::new(0), per_pid: Mutex::new(HashMap::new()), vault: Mutex::new(open_vault(home)?), auth: Mutex::new(Approvals::new(home.to_path_buf())), phones: Arc::new(Hub::new(home.to_path_buf())?), proposals: proposals::Proposals::new(home), imports: imports::Imports::new(home), history: history::History::new(home), recovery: recovery::Recovery::new(home), transfer: transfer::Pending::default(), user_jobs: userjobs::Jobs::default(), machine: machine_name() });
    let mut first = true;
    loop {
        let f = match create(pipe, sddl, first) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("create pipe: {e}; retrying");
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        first = false;
        // SAFETY: f owns a valid pipe handle.
        if unsafe { ConnectNamedPipe(f.as_raw_handle() as _, std::ptr::null_mut()) } == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            continue;
        }
        let mut pid = 0u32;
        // SAFETY: f is a connected server pipe handle.
        if unsafe { GetNamedPipeClientProcessId(f.as_raw_handle() as _, &mut pid) } == 0 {
            continue;
        }
        if state.conns.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            state.conns.fetch_sub(1, Ordering::SeqCst);
            continue; // dropping f disconnects the client
        }
        {
            let mut m = state.per_pid.lock().unwrap();
            let n = m.entry(pid).or_insert(0);
            if *n >= MAX_PER_PID {
                drop(m);
                state.conns.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            *n += 1;
        }
        let st = state.clone();
        std::thread::spawn(move || {
            connection(&st, f, pid);
            let mut m = st.per_pid.lock().unwrap();
            if let Some(n) = m.get_mut(&pid) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&pid);
                }
            }
            drop(m);
            st.conns.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

enum Io {
    Waiting(Instant),
    Busy,
    Writing(Instant),
    Closed,
}

fn connection(st: &State, mut f: File, pid: u32) {
    // Watchdog: cancel a read idle for IDLE, a write stuck for WRITE_DEADLINE, or any I/O past LIFETIME.
    // Repeated every tick until Closed, since a cancel landing between two I/O calls is lost.
    // The lock keeps it from touching a closed handle.
    let io = Arc::new(Mutex::new(Io::Waiting(Instant::now())));
    let (w, h, born) = (io.clone(), f.as_raw_handle() as usize, Instant::now());
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        let g = w.lock().unwrap();
        let cancel = match *g {
            Io::Closed => return,
            Io::Waiting(t) => t.elapsed() >= IDLE,
            Io::Writing(t) => t.elapsed() >= WRITE_DEADLINE,
            Io::Busy => false,
        };
        if cancel || born.elapsed() >= LIFETIME {
            // SAFETY: h is still open: the connection sets Closed under this lock before dropping f.
            unsafe { CancelIoEx(h as _, std::ptr::null()) };
        }
    });
    serve_frames(st, &mut f, pid, &io);
    *io.lock().unwrap() = Io::Closed;
}

fn serve_frames(st: &State, f: &mut File, pid: u32, io: &Mutex<Io>) {
    loop {
        *io.lock().unwrap() = Io::Waiting(Instant::now());
        let Ok(frame) = read_frame(f) else { return };
        *io.lock().unwrap() = Io::Busy;
        let resp = match serde_json::from_value::<Request>(frame) {
            Ok(req) => match handle(st, &req, pid) {
                Ok(v) => json!({"id": req.id, "ok": v}),
                Err(e) => json!({"id": req.id, "err": e}),
            },
            Err(_) => json!({"id": 0, "err": "malformed request"}),
        };
        *io.lock().unwrap() = Io::Writing(Instant::now());
        if write_frame(f, &resp).is_err() {
            return;
        }
    }
}

/// dispatch, then one history line when the op is logged (SPEC 7.8). `client` only ever reaches the Note.
fn handle(st: &State, req: &Request, pid: u32) -> Result<Value, String> {
    let op = req.op.as_str();
    let session = req.client.as_ref().map(|c| history::clean(&c.session, history::MAX_SESSION)).filter(|s| !s.is_empty());
    // before dispatch: phone_remove's target is the phone's name while it still exists
    let target = if PRIVILEGED.contains(&op) || op == "run_action" { st.phones.target(op, &req.args) } else { String::new() };
    let mut n = Note { log: false, op: None, label: None, target, requester: None, session, via: "none", approved: false, outcome: None };
    let r = dispatch(st, req, pid, &mut n);
    if n.log {
        let outcome = n.outcome.unwrap_or(match &r {
            Ok(_) => "done",
            Err(_) if n.approved => "failed",
            Err(e) if e == DENIED => "denied",
            Err(e) if e == NO_ANSWER => "no_answer",
            Err(_) => "refused",
        });
        let op = n.op.unwrap_or(op);
        let requester = n.requester.unwrap_or_else(|| crate::phone::requester(&crate::phone::exe_path(pid), pid, &crate::phone::trusted_roots()).0);
        st.history.record(&history::Event {
            at: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            machine: st.machine.clone(),
            op: op.to_string(),
            label: n.label.unwrap_or_else(|| crate::phone::label(op)).to_string(),
            target: history::clean(&n.target, history::MAX_TARGET),
            requester: history::clean(&requester, usize::MAX),
            session: n.session,
            via: n.via,
            outcome,
        });
    }
    r
}

// Generic message: serde errors can quote the input, which may hold a value.
fn args<T: DeserializeOwned>(v: &Value) -> Result<T, String> {
    serde_json::from_value(v.clone()).map_err(|_| "bad args".to_string())
}

fn to_json(v: impl serde::Serialize) -> Result<Value, String> {
    serde_json::to_value(v).map_err(|_| "encode failed".to_string())
}

#[derive(Deserialize)]
struct Name {
    name: String,
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

/// add_action's folder checks (SPEC 7.4); the rest is Vault::put_action.
fn check_action(home: &Path, action: &Action) -> Result<(), String> {
    if let ActionKind::Command { cwd, input_file, .. } = &action.kind {
        if cwd.as_deref().is_some_and(|c| inside(home, Path::new(c))) {
            return Err("working folder cannot be the vault's own folder".into());
        }
        if input_file.as_deref().is_some_and(|f| inside(home, Path::new(f))) {
            return Err("input file cannot be in the vault's own folder".into());
        }
    }
    Ok(())
}

/// add_action without adding (SPEC 7.6): put_action on a throwaway copy of the store, so the errors are the same.
/// StaticKey has no generation keeper, so the real vault's rollback counter is untouched.
fn dry_run(st: &State, action: Action) -> Result<(), String> {
    check_action(&st.home, &action)?;
    let key = Zeroizing::new(DpapiKey { path: st.home.join("key.dpapi") }.load_or_create().map_err(|e| e.to_string())?);
    let dir = st.home.join("staging").join(crate::phone::rand_hex());
    std::fs::create_dir_all(&dir).map_err(|_| "cannot check the action".to_string())?;
    let r = match std::fs::copy(st.home.join("vault.bin"), dir.join("vault.bin")) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err("cannot check the action".to_string()),
        _ => Vault::open_at(&dir, &StaticKey(*key)).and_then(|mut v| v.put_action(action)).map_err(|e| e.to_string()),
    };
    let _ = std::fs::remove_dir_all(&dir);
    r
}

fn dispatch(st: &State, req: &Request, pid: u32, n: &mut Note) -> Result<Value, String> {
    let op = req.op.as_str();
    if PRIVILEGED.contains(&op) {
        n.log = true;
        n.via = match req.auth {
            Some(Auth::Signed { .. }) => "hello",
            Some(Auth::Session { .. }) => "unlocked",
            Some(Auth::Phone { phone: true }) => "phone",
            _ => "none",
        };
        // before any approval is asked; debug builds (tests, dev app) run from other folders
        // transfer_send hands out everything in one approval, and transfer_finish can bring actions, like restore
        if matches!(op, "recovery_create" | "restore" | "transfer_send" | "transfer_finish") && !from_app(pid) {
            return Err("open Plexar Vault to do this".into());
        }
        // the phone wait holds no vault or auth lock; a phone-approved op never opens a session
        let session = match req.auth {
            Some(Auth::Phone { phone: true }) => {
                let detail = match op {
                    "add_action" => serde_json::from_value::<Action>(req.args["action"].clone()).ok().map(|a| {
                        let d = detail(&a.kind, &ActionInput::default(), None);
                        if a.run_as_user { format!("{d} · RUNS AS YOU: it can read everything your Windows account can") } else { d }
                    }),
                    "recovery_create" => Some("Whoever gets these words and a backup file can open all your secrets".to_string()),
                    "transfer_send" => Some("The new computer gets every secret and action.".to_string()),
                    _ => None,
                };
                st.phones.ask(op, &req.args, pid, NO_PHONE, detail, false, &st.machine, n.session.as_deref())?;
                None
            }
            _ if st.phones.approver() == "phone" => return Err("approval must come from the phone".into()),
            _ => st.auth.lock().unwrap().authorize(req.auth.as_ref(), op, &req.args, pid)?,
        };
        n.approved = true;
        let result = privileged(st, op, &req.args)?;
        if matches!(op, "add_secret" | "edit_secret" | "remove_secret" | "import" | "mint_signing_key" | "restore" | "transfer_finish") {
            changed(st);
        }
        return Ok(match session {
            Some(s) => json!({"result": result, "session": s}),
            None => json!({"result": result}),
        });
    }
    let ve = |e: vault_core::Error| e.to_string();
    match op {
        "status" => {
            // vault lock only to copy the number, and never while the auth lock is held
            let generation = st.vault.lock().unwrap().generation();
            let recovery = st.recovery.status();
            let mut a = st.auth.lock().unwrap();
            Ok(json!({"version": env!("CARGO_PKG_VERSION"), "enrolled": a.enrolled(), "session_open": a.session_open(pid),
                "approver": st.phones.approver(), "phones": st.phones.active_count(), "machine": st.machine,
                "generation": generation, "recovery": recovery}))
        }
        "transfer_begin" => {
            if !from_app(pid) {
                return Err("open Plexar Vault to do this".into());
            }
            Ok(st.transfer.begin())
        }
        // SPEC 7.9: only the installed app, which runs as the signed-in user, may take run-as-user jobs
        "user_job_wait" => {
            if !from_app(pid) {
                return Err("open Plexar Vault to do this".into());
            }
            Ok(match st.user_jobs.take(Duration::from_secs(20)) {
                Some((id, job)) => json!({"id": id, "job": job}),
                None => json!({"id": null}),
            })
        }
        "user_job_done" => {
            if !from_app(pid) {
                return Err("open Plexar Vault to do this".into());
            }
            #[derive(Deserialize)]
            struct A {
                id: u64,
                exit_code: Option<i32>,
                #[serde(default)]
                stdout: String,
                #[serde(default)]
                stderr: String,
                #[serde(default)]
                timed_out: bool,
                error: Option<String>,
            }
            let a = args::<A>(&req.args)?;
            let r = match a.error {
                Some(e) => Err(e),
                None => Ok(vault_core::run::RunOutput { exit_code: a.exit_code, stdout: a.stdout.into_bytes(), stderr: a.stderr.into_bytes(), timed_out: a.timed_out }),
            };
            st.user_jobs.done(a.id, r);
            Ok(json!({}))
        }
        "transfer_abort" => {
            if !from_app(pid) {
                return Err("open Plexar Vault to do this".into());
            }
            st.transfer.abort();
            Ok(json!({}))
        }
        "recovery_confirm" => {
            #[derive(Deserialize)]
            struct A {
                kit_id: String,
            }
            st.recovery.confirm(&args::<A>(&req.args)?.kit_id)?;
            Ok(json!({}))
        }
        "backup_export" => {
            let kit = st.recovery.current().ok_or("there is no recovery kit yet")?;
            let mut v = st.vault.lock().unwrap();
            v.reload().map_err(ve)?;
            let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let backup = vault_core::recovery::seal(&kit, &v, &st.machine, at)?;
            Ok(json!({"backup": backup, "generation": v.generation(), "kit_id": kit.id}))
        }
        "challenge" => Ok(json!({"nonce": st.auth.lock().unwrap().challenge(pid), "expires_s": NONCE_TTL.as_secs()})),
        "list_secrets" => {
            let mut v = st.vault.lock().unwrap();
            v.reload().map_err(ve)?;
            to_json(v.list())
        }
        "list_actions" => {
            let mut v = st.vault.lock().unwrap();
            v.reload().map_err(ve)?;
            to_json(v.list_actions())
        }
        "phone_list" => Ok(st.phones.list()),
        "phone_inbox" => {
            #[derive(Deserialize)]
            struct A {
                peer: String,
                body: String,
            }
            let a: A = args(&req.args).map_err(|_| "refused".to_string())?;
            match st.phones.inbox(&a.peer, &a.body)? {
                Some(Inbound::Pull(pull)) => {
                    // vault lock only while copying; encrypting and queuing happen after it is released
                    let (generation, items) = snapshot(&mut st.vault.lock().unwrap(), pull.have)?;
                    if !(pull.ping && generation == pull.have) {
                        st.phones.sync_send(&pull, generation, &items);
                    }
                }
                Some(Inbound::Propose(p)) => {
                    let r = match p.secret.clone() {
                        None => Err("invalid"),
                        Some(s) => st.vault.lock().unwrap().put_new(s).map_err(|e| if matches!(e, vault_core::Error::Exists(_)) { "exists" } else { "invalid" }),
                    };
                    st.phones.propose_done(&p, r.err());
                    if r.is_ok() {
                        changed(st);
                        n.session = None;
                        n.op = Some("add_secret");
                        n.requester = Some(format!("phone {}", p.phone_name));
                        n.mark(crate::phone::label("add_secret"), p.name.clone(), "phone", "done");
                    }
                }
                None => {}
            }
            Ok(json!({}))
        }
        "get_public_key" => Ok(json!({"pubkey": keys::public_key(&mut st.vault.lock().unwrap(), &args::<Name>(&req.args)?.name)?})),
        "action_propose" => {
            #[derive(Deserialize)]
            struct A {
                action: Action,
                #[serde(default)]
                reason: String,
            }
            let a: A = args(&req.args)?;
            dry_run(st, a.action.clone())?;
            let requester = crate::phone::requester(&crate::phone::exe_path(pid), pid, &crate::phone::trusted_roots()).0;
            let name = a.action.name.clone();
            let r = st.proposals.propose(a.action, a.reason, requester, n.session.clone())?;
            n.mark("Suggest action", name, "none", "asked");
            Ok(r)
        }
        "import_propose" => {
            #[derive(Deserialize)]
            struct A {
                file: String,
                items: Vec<imports::Item>,
                #[serde(default)]
                reason: String,
            }
            let a: A = args(&req.args)?;
            let requester = crate::phone::requester(&crate::phone::exe_path(pid), pid, &crate::phone::trusted_roots()).0;
            let target = imports::target(&a.file, a.items.len());
            let r = st.imports.propose(a.file, a.items, a.reason, requester, n.session.clone())?;
            n.mark("Suggest import", target, "none", "asked");
            Ok(r)
        }
        "import_proposals" => Ok(st.imports.list()),
        "import_proposal_finish" => {
            #[derive(Deserialize)]
            struct A {
                id: String,
                imported: Option<usize>,
            }
            let a: A = args(&req.args)?;
            let target = st.imports.finish(&a.id, a.imported)?;
            if a.imported.is_none() {
                n.mark("Suggest import", target, "app", "denied");
            }
            Ok(json!({}))
        }
        "import_proposal_status" => Ok(st.imports.status(&args::<Id>(&req.args)?.id)),
        "action_proposals" => Ok(st.proposals.list()),
        "action_proposal_dismiss" => {
            let id = args::<Id>(&req.args)?.id;
            let pending = {
                let mut v = st.vault.lock().unwrap();
                let _ = v.reload(); // only decides the history line; it must not block a Deny
                st.proposals.status(&id, &v.list_actions()) == "pending"
            };
            let name = st.proposals.dismiss(&id)?;
            if pending {
                n.mark("Suggest action", name, "app", "denied");
            }
            Ok(json!({}))
        }
        "history" => {
            #[derive(Deserialize)]
            struct A {
                #[serde(default)]
                limit: Option<usize>,
            }
            Ok(st.history.list(args::<A>(&req.args)?.limit))
        }
        "action_proposal_status" => {
            let id = args::<Id>(&req.args)?.id;
            let mut v = st.vault.lock().unwrap();
            v.reload().map_err(ve)?;
            Ok(json!({"status": st.proposals.status(&id, &v.list_actions())}))
        }
        "from_phone_list" => Ok(st.phones.from_phone_list()),
        "from_phone_dismiss" => st.phones.from_phone_dismiss(&args::<Name>(&req.args)?.name),
        "phone_outbox" => {
            #[derive(Deserialize)]
            struct A {
                #[serde(default)]
                wait_s: u64,
            }
            Ok(st.phones.outbox(args::<A>(&req.args)?.wait_s))
        }
        "run_action" => {
            n.log = true;
            #[derive(Deserialize)]
            struct A {
                name: String,
                #[serde(flatten)]
                input: ActionInput,
            }
            let a: A = args(&req.args)?;
            // own handle so a slow action (up to 120 s) does not block the shared vault
            let v = open_vault(&st.home)?;
            let x = v.list_actions().into_iter().find(|x| x.name == a.name);
            // SPEC 7.4: stage and hash BEFORE the approval, then run on that same copy
            let staged = match x.as_ref().map(|x| &x.kind) {
                Some(ActionKind::Command { input_file: Some(f), .. }) if a.input == ActionInput::default() => Some(stage(&st.home, f)?),
                _ => None,
            };
            if let Some(x) = x.filter(|x| x.ask_phone) {
                // an input-file action is approved per run: the user must see each file's hash
                if staged.is_some() || !st.phones.granted(pid, &a.name) {
                    n.via = "phone";
                    let mut d = detail(&x.kind, &a.input, staged.as_ref());
                    if x.run_as_user {
                        d.push_str(" · RUNS AS YOU");
                    }
                    st.phones.ask("run_action", &req.args, pid, "this action needs a phone approval and no phone is paired", Some(d), staged.is_some(), &st.machine, n.session.as_deref())?;
                } else {
                    n.via = "grant";
                }
            }
            n.approved = true;
            let as_user = |job| st.user_jobs.run(job).map_err(vault_core::Error::RunAsUser);
            let out = run_action_with(&v, &a.name, a.input, staged.as_ref().map(|s| s.file.as_path()), &as_user).map_err(ve)?;
            let mut out = to_json(out)?;
            if let Some(s) = &staged {
                out["input_sha256"] = json!(s.sha256);
                out["outputs"] = json!(outputs(s, &Scrubber::new(&v.values())));
            }
            Ok(out)
        }
        _ => Err("unknown op".into()),
    }
}

/// (generation, [(name, Secret JSON)]); no secrets when the phone already has this generation.
fn snapshot(v: &mut Vault, have: u64) -> Result<(u64, Vec<(String, Zeroizing<String>)>), String> {
    v.reload().map_err(|_| "refused".to_string())?;
    let items = if v.generation() == have {
        vec![]
    } else {
        v.list().iter().filter_map(|i| v.get(&i.name)).map(|s| Ok((s.name.clone(), Zeroizing::new(serde_json::to_string(s)?)))).collect::<Result<_, serde_json::Error>>().map_err(|_| "refused".to_string())?
    };
    Ok((v.generation(), items))
}

/// After a change to secrets (SPEC 9.15): sync_hint, then a fresh snapshot to each sync-on phone, at most one per
/// phone per 5 s; a change inside the window gets one deferred push. Sealing and queuing run with no vault lock.
fn changed(st: &State) {
    let generation = st.vault.lock().unwrap().generation();
    st.phones.hint(generation);
    let (now, later) = st.phones.push_plan();
    if !now.is_empty() {
        let snap = snapshot(&mut st.vault.lock().unwrap(), u64::MAX);
        if let Ok((generation, items)) = snap {
            for phone_id in now {
                st.phones.sync_send(&Pull { phone_id, have: u64::MAX, ping: false }, generation, &items);
            }
        }
    }
    for (phone_id, delay) in later {
        let (hub, home) = (st.phones.clone(), st.home.clone());
        std::thread::spawn(move || {
            std::thread::sleep(delay);
            hub.push_fired(&phone_id);
            // own handle, as run_action does, so the shared vault is not needed here
            let Ok(mut v) = open_vault(&home) else { return };
            let snap = snapshot(&mut v, u64::MAX);
            drop(v);
            if let Ok((generation, items)) = snap {
                hub.sync_send(&Pull { phone_id, have: u64::MAX, ping: false }, generation, &items);
            }
        });
    }
}

/// The service's private copy of an action's input file (SPEC 7.4); the folder goes when this drops.
struct Staged {
    dir: PathBuf,
    file: PathBuf,
    sha256: String,
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Copies `src` (no links, <= 1 GB) to `<home>/staging/<32 hex>/<name>`, hashing the bytes it writes.
fn stage(home: &Path, src: &str) -> Result<Staged, String> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT};
    let bad = || "input file cannot be used (missing, a link, a folder or over 1 GB)".to_string();
    let name = Path::new(src).file_name().ok_or_else(bad)?;
    if inside(home, Path::new(src)) {
        return Err(bad());
    }
    // no-follow: a link is opened as itself and then refused
    let mut f = std::fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(src).map_err(|_| bad())?;
    let m = f.metadata().map_err(|_| bad())?;
    if !m.is_file() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || m.len() > INPUT_MAX {
        return Err(bad());
    }
    let dir = home.join("staging").join(crate::phone::rand_hex());
    std::fs::create_dir_all(&dir).map_err(|_| "cannot stage the input file".to_string())?;
    let mut s = Staged { file: dir.join(name), dir, sha256: String::new() };
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(&s.file).map_err(|_| "cannot stage the input file".to_string())?;
    let (mut h, mut buf, mut n) = (Sha256::new(), vec![0u8; 64 * 1024], 0u64);
    loop {
        let k = f.read(&mut buf).map_err(|_| bad())?;
        if k == 0 {
            break;
        }
        n += k as u64;
        if n > INPUT_MAX {
            return Err(bad());
        }
        h.update(&buf[..k]);
        out.write_all(&buf[..k]).map_err(|_| "cannot stage the input file".to_string())?;
    }
    s.sha256 = crate::phone::hex(&h.finalize());
    Ok(s)
}

/// New regular files the command left next to the input: at most 8, each <= 1 MB, refused if they hold a secret.
fn outputs(s: &Staged, scrubber: &Scrubber) -> Vec<Value> {
    use base64::Engine;
    let mut out = Vec::new();
    for e in std::fs::read_dir(&s.dir).into_iter().flatten().flatten() {
        let p = e.path();
        let ok = std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file() && m.len() <= OUTPUT_MAX);
        if out.len() == OUTPUTS_MAX || p == s.file || !ok {
            continue;
        }
        let Ok(b) = std::fs::read(&p) else { continue };
        let name = e.file_name().to_string_lossy().into_owned();
        let mut sc = StreamScrubber::new(scrubber);
        let mut masked = sc.push(&b);
        masked.extend(sc.finish());
        out.push(if masked == b {
            json!({"name": name, "b64": base64::engine::general_purpose::STANDARD.encode(&b)})
        } else {
            json!({"name": name, "refused": "contains a secret"})
        });
    }
    out
}

/// display.detail (SPEC 9.12): secret names only, never a value; an input file shows its name and hash.
fn detail(kind: &ActionKind, input: &ActionInput, staged: Option<&Staged>) -> String {
    match kind {
        ActionKind::Http { method, base_url, secret, .. } => format!("{method} {base_url}{} · uses {secret}", input.path.as_deref().unwrap_or("")),
        ActionKind::Command { program, args, env, .. } => {
            let cmd = std::iter::once(program).chain(args).map(String::as_str).collect::<Vec<_>>().join(" ");
            let file = staged.map_or(String::new(), |s| {
                let name = s.file.file_name().map_or(String::new(), |n| n.to_string_lossy().into_owned());
                format!(" · input {name} sha256 {}…{}", &s.sha256[..16], &s.sha256[56..])
            });
            format!("{cmd}{file} · uses {}", env.values().map(String::as_str).collect::<Vec<_>>().join(","))
        }
    }
}

fn privileged(st: &State, op: &str, a: &Value) -> Result<Value, String> {
    let ve = |e: vault_core::Error| e.to_string();
    if matches!(op, "phone_enroll_begin" | "phone_enroll_confirm" | "phone_remove" | "set_approver" | "sync_enable" | "phone_rename") {
        return st.phones.op(op, a);
    }
    if op == "recovery_create" {
        return Ok(st.recovery.create());
    }
    if op == "transfer_send" {
        #[derive(Deserialize)]
        struct A {
            msg_a: String,
            code: String,
            // 32 random bytes from the app: the phone sees SHA-256 of these args, and without this an 8-digit code could be tried offline (review R10b)
            salt: String,
        }
        let a = args::<A>(a)?;
        if a.salt.len() != 64 || !a.salt.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("malformed request".into());
        }
        let plain = {
            let mut v = st.vault.lock().unwrap();
            v.reload().map_err(ve)?;
            let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            Zeroizing::new(serde_json::to_vec(&vault_core::recovery::contents(&v, &st.machine, at)).map_err(|_| "encode failed".to_string())?)
        };
        let code = Zeroizing::new(a.code);
        return transfer::seal(&a.msg_a, &code, &plain);
    }
    if op == "transfer_finish" {
        // side A is consumed by this use, whatever happens next
        let plain = st.transfer.open(a)?;
        let contents: vault_core::recovery::Contents = serde_json::from_slice(&plain).map_err(|_| transfer::BAD.to_string())?;
        // the sender's name comes from the authenticated plaintext
        let from_name = contents.machine.clone();
        let merged = st.vault.lock().unwrap().merge(contents, |x| check_action(&st.home, x).is_ok()).map_err(ve)?;
        let mut r = to_json(merged)?;
        r["from_name"] = json!(from_name);
        return Ok(r);
    }
    if op == "restore" {
        #[derive(Deserialize)]
        struct A {
            backup: Value,
            words: String,
        }
        let a = args::<A>(a)?;
        let words = Zeroizing::new(a.words);
        let contents = vault_core::recovery::open(&a.backup, &words)?;
        let merged = st.vault.lock().unwrap().merge(contents, |x| check_action(&st.home, x).is_ok()).map_err(ve)?;
        if st.recovery.current().is_none() {
            // SPEC 10.6: the same words become this service's kit, with a new id and salt
            let kit = vault_core::recovery::Kit::from_words(&crate::phone::rand_hex(), &crate::phone::rand_hex(), &words)?;
            // the secrets are already back: a kit that cannot be saved shows as "no recovery kit", not as a failed restore
            let _ = st.recovery.adopt(kit);
        }
        return to_json(merged);
    }
    let mut v = st.vault.lock().unwrap();
    match op {
        "add_secret" => {
            #[derive(Deserialize)]
            struct A {
                secret: Secret,
            }
            // SPEC 8.7: never overwrite over IPC
            v.put_new(args::<A>(a)?.secret).map_err(|e| match e {
                vault_core::Error::Exists(_) => "secret already exists; remove it first".to_string(),
                e => e.to_string(),
            })?;
            Ok(Value::Null)
        }
        "edit_secret" => {
            #[derive(Deserialize)]
            struct A {
                name: String,
                secret: Secret,
            }
            let a = args::<A>(a)?;
            v.edit(&a.name, a.secret).map_err(|e| match e {
                vault_core::Error::Exists(_) => "a secret with that name already exists".to_string(),
                e => e.to_string(),
            })?;
            Ok(Value::Null)
        }
        "remove_secret" => Ok(json!(v.remove(&args::<Name>(a)?.name).map_err(ve)?)),
        "add_action" => {
            #[derive(Deserialize)]
            struct A {
                action: Action,
            }
            let action = args::<A>(a)?.action;
            check_action(&st.home, &action)?;
            v.put_action(action).map_err(ve)?;
            Ok(Value::Null)
        }
        "mint_signing_key" => {
            #[derive(Deserialize)]
            struct A {
                name: String,
                kind: String,
            }
            let a = args::<A>(a)?;
            Ok(json!({"pubkey": keys::mint(&mut v, &a.name, &a.kind)?}))
        }
        "remove_action" => Ok(json!(v.remove_action(&args::<Name>(a)?.name).map_err(ve)?)),
        "reveal" => {
            let name = args::<Name>(a)?.name;
            v.reload().map_err(ve)?;
            let s = v.get(&name).ok_or_else(|| ve(vault_core::Error::UnknownSecret(name)))?;
            Ok(json!(s.value))
        }
        "import" => {
            #[derive(Deserialize)]
            struct A {
                secrets: Vec<Secret>,
            }
            let list = args::<A>(a)?.secrets;
            let n = list.len();
            for s in list {
                v.put(s).map_err(ve)?;
            }
            Ok(json!(n))
        }
        _ => Err("unknown op".into()),
    }
}

/// SPEC 10.6/10.8: only the installed app; debug builds (tests, dev app) run from other folders.
fn from_app(pid: u32) -> bool {
    cfg!(debug_assertions) || std::env::current_exe().is_ok_and(|me| recovery::is_app(&crate::phone::exe_path(pid), &me))
}

/// Case-insensitive, after resolving what exists (`..`, links); a missing folder is compared as written.
fn inside(home: &Path, p: &Path) -> bool {
    let norm = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()).to_string_lossy().trim_start_matches(r"\\?\").to_lowercase();
    let (h, p) = (norm(home), norm(p));
    p == h || p.starts_with(&format!("{}\\", h.trim_end_matches('\\')))
}

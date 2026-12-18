//! SPEC 10.7 desktop side: Google/GitHub sign-in over a loopback listener, the account API.
//! The token, code and verifier never reach the webview, an error string or a log; errors are fixed English.
use crate::{Backend, PipeBackend};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::State;
use zeroize::Zeroizing;

const BASE: &str = "https://vault-api.plexar.tech";
const TIMEOUT: Duration = Duration::from_secs(20);
const BODY_LIMIT: u64 = 2 << 20;
const LINE_LIMIT: usize = 8 << 10;
const CONN_TIMEOUT: Duration = Duration::from_secs(2);
const SIGN_IN_FOR: Duration = Duration::from_secs(5 * 60);
const ME_FRESH: Duration = Duration::from_secs(60);
const PAGE: &str = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Plexar Vault</title></head><body style=\"font-family:sans-serif;margin:3em\"><h1>Signed in</h1><p>You can close this tab and go back to Plexar Vault.</p></body></html>";

const OFFLINE: &str = "could not reach your Plexar account";
const REFUSED: &str = "your Plexar account refused the request";
const MALFORMED: &str = "unexpected answer from your Plexar account";
pub const SIGNED_OUT: &str = "you were signed out of your Plexar account";
const NOT_SIGNED_IN: &str = "sign in to your Plexar account first";
const IN_USE: &str = "that sign-in already belongs to another Plexar account";
const CANCELLED: &str = "sign-in cancelled";

enum Fail {
    Unauthorized,
    Other(&'static str),
}

/// One request; redirects off, 20 s, body capped at 2 MB. Nothing of the request or the answer goes into an error.
fn http(base: &str, token: Option<&str>, method: &str, path: &str, body: Option<&Value>) -> Result<Value, Fail> {
    let agent = ureq::AgentBuilder::new().redirects(0).timeout(TIMEOUT).build();
    let mut req = agent.request(method, &format!("{base}{path}"));
    if let Some(t) = token {
        req = req.set("Authorization", &Zeroizing::new(format!("Bearer {t}")));
    }
    let res = match body {
        Some(b) => req.set("Content-Type", "application/json").send_string(&Zeroizing::new(b.to_string())),
        None => req.call(),
    };
    let resp = match res {
        Ok(r) => r,
        Err(ureq::Error::Status(401, _)) => return Err(Fail::Unauthorized),
        Err(ureq::Error::Status(409, _)) if path == "/v1/token" => return Err(Fail::Other(IN_USE)),
        Err(ureq::Error::Status(..)) => return Err(Fail::Other(REFUSED)),
        Err(_) => return Err(Fail::Other(OFFLINE)),
    };
    if resp.status() != 200 && resp.status() != 201 && resp.status() != 204 {
        return Err(Fail::Other(REFUSED)); // a 3xx with redirects off
    }
    let mut raw = Vec::new();
    resp.into_reader().take(BODY_LIMIT + 1).read_to_end(&mut raw).map_err(|_| Fail::Other(OFFLINE))?;
    if raw.len() as u64 > BODY_LIMIT {
        return Err(Fail::Other(MALFORMED));
    }
    if raw.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&raw).map_err(|_| Fail::Other(MALFORMED))
}

pub(crate) fn valid_id(id: &str) -> Result<&str, String> {
    if !id.is_empty() && id.len() <= 128 && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
        Ok(id)
    } else {
        Err("not a valid id".into())
    }
}

/// The shape the UI relies on (SPEC 10.7), so a broken answer shows an error instead of breaking the page.
fn valid_me(me: &Value) -> bool {
    let rows = |k: &str, texts: &[&str], nums: &[&str]| {
        me[k].as_array().is_some_and(|l| l.iter().all(|r| texts.iter().all(|t| r[*t].is_string()) && nums.iter().all(|n| r[*n].is_u64())))
    };
    rows("identities", &["id", "provider"], &[])
        && rows("devices", &["id", "name"], &["created", "last_seen"])
}

fn random() -> String {
    let mut b = [0u8; 32];
    aes_gcm::aead::rand_core::RngCore::fill_bytes(&mut aes_gcm::aead::OsRng, &mut b);
    B64.encode(b)
}

struct Creds {
    token: Zeroizing<String>,
    device_id: String,
}

pub struct Account {
    /// `account.dpapi`: `{token, device_id}`
    path: PathBuf,
    base: String,
    me: Mutex<Option<(Value, Instant)>>,
    /// set by a 401, taken by the next `account_state`, so "signed out" is said once
    notice: AtomicBool,
    signin: Mutex<Option<Arc<AtomicBool>>>,
}

impl Account {
    pub fn new() -> Account {
        let base = if cfg!(debug_assertions) { std::env::var("PVAULT_ACCOUNTS_URL").unwrap_or_else(|_| BASE.into()) } else { BASE.into() };
        let path = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_default().join("plexar-vault").join("account.dpapi");
        Account::with(path, base)
    }

    fn with(path: PathBuf, base: String) -> Account {
        Account { path, base, me: Mutex::new(None), notice: AtomicBool::new(false), signin: Mutex::new(None) }
    }

    #[cfg(windows)]
    fn creds(&self) -> Option<Creds> {
        let plain = vault_core::key::dpapi::read(&self.path).ok()??;
        let v: Value = serde_json::from_str(&plain).ok()?;
        let token = Zeroizing::new(v["token"].as_str()?.to_string());
        Some(Creds { token, device_id: v["device_id"].as_str()?.to_string() })
    }

    #[cfg(not(windows))]
    fn creds(&self) -> Option<Creds> {
        None
    }

    #[cfg(windows)]
    pub(crate) fn store(&self, token: &str, device_id: &str) -> Result<(), String> {
        let bad = |_| "could not save the sign-in".to_string();
        if let Some(d) = self.path.parent() {
            std::fs::create_dir_all(d).map_err(bad)?;
        }
        let plain = Zeroizing::new(json!({ "token": token, "device_id": device_id }).to_string());
        vault_core::key::dpapi::write(&self.path, &plain).map_err(|_| "could not save the sign-in".to_string())
    }

    #[cfg(not(windows))]
    fn store(&self, _: &str, _: &str) -> Result<(), String> {
        Err("sign-in needs Windows".into())
    }

    pub fn signed_in(&self) -> bool {
        self.path.is_file()
    }

    pub(crate) fn forget(&self) {
        let _ = std::fs::remove_file(&self.path);
        *self.me.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    /// An authorised call. A 401 deletes the local token and is reported once by `state`.
    pub fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let c = self.creds().ok_or(NOT_SIGNED_IN)?;
        match http(&self.base, Some(&c.token), method, path, body) {
            Ok(v) => Ok(v),
            Err(Fail::Unauthorized) => {
                self.forget();
                self.notice.store(true, Ordering::SeqCst);
                Err(SIGNED_OUT.into())
            }
            Err(Fail::Other(m)) => Err(m.into()),
        }
    }

    pub fn state(&self, refresh: bool) -> Value {
        if !self.signed_in() {
            let error = self.notice.swap(false, Ordering::SeqCst).then_some(SIGNED_OUT);
            return json!({ "signed_in": false, "error": error, "me": null });
        }
        let cached = self.me.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let (false, Some((me, at))) = (refresh, &cached) {
            if at.elapsed() < ME_FRESH {
                return json!({ "signed_in": true, "error": null, "me": me });
            }
        }
        match self.call("GET", "/v1/me", None).and_then(|me| if valid_me(&me) { Ok(me) } else { Err(MALFORMED.into()) }) {
            Ok(me) => {
                *self.me.lock().unwrap_or_else(|p| p.into_inner()) = Some((me.clone(), Instant::now()));
                json!({ "signed_in": true, "error": null, "me": me })
            }
            Err(_) if !self.signed_in() => self.state(false),
            Err(e) => json!({ "signed_in": true, "error": e, "me": cached.map(|c| c.0) }),
        }
    }

    /// Changes something on the server; the cached `me` is dropped.
    fn change(&self, method: &str, path: &str, body: Option<&Value>) -> Result<(), String> {
        let r = self.call(method, path, body);
        *self.me.lock().unwrap_or_else(|p| p.into_inner()) = None;
        r.map(|_| ())
    }

    /// One sign-in at a time; `open` gets the https URL of the sign-in page.
    fn sign_in(&self, provider: &str, link: bool, device_name: &str, open: &dyn Fn(&str) -> Result<(), String>) -> Result<(), String> {
        if provider != "google" && provider != "github" {
            return Err("unknown sign-in provider".into());
        }
        let cancel = Arc::new(AtomicBool::new(false));
        {
            let mut g = self.signin.lock().unwrap_or_else(|p| p.into_inner());
            if g.is_some() {
                return Err("a sign-in is already running".into());
            }
            *g = Some(cancel.clone());
        }
        let r = self.sign_in_inner(provider, link, device_name, open, &cancel);
        *self.signin.lock().unwrap_or_else(|p| p.into_inner()) = None;
        r
    }

    fn sign_in_inner(&self, provider: &str, link: bool, device_name: &str, open: &dyn Fn(&str) -> Result<(), String>, cancel: &AtomicBool) -> Result<(), String> {
        let ticket = if link {
            let t = self.call("POST", "/v1/identities/link", Some(&json!({})))?;
            Some(Zeroizing::new(valid_id(t["ticket"].as_str().unwrap_or_default()).map_err(|_| MALFORMED)?.to_string()))
        } else {
            None
        };
        let verifier = Zeroizing::new(random());
        let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
        let state = random();
        let l = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| "could not start the sign-in")?;
        l.set_nonblocking(true).map_err(|_| "could not start the sign-in")?;
        let port = l.local_addr().map_err(|_| "could not start the sign-in")?.port();
        let mut url = Zeroizing::new(format!("{}/v1/signin/{provider}?challenge={challenge}&port={port}&state={state}", self.base));
        if let Some(t) = &ticket {
            url.push_str(&format!("&link={}", t.as_str()));
        }
        open(&url)?;
        let code = Zeroizing::new(wait_code(&l, &state, cancel, Instant::now() + SIGN_IN_FOR)?);
        drop(l);
        let mut body = json!({ "code": code.as_str(), "verifier": verifier.as_str(), "device_name": device_name });
        if let Some(c) = self.creds() {
            body["device_id"] = json!(c.device_id);
        }
        let r = http(&self.base, None, "POST", "/v1/token", Some(&body)).map_err(|f| match f {
            Fail::Unauthorized => REFUSED,
            Fail::Other(m) => m,
        });
        if let Some(o) = body.as_object_mut() {
            o.clear();
        }
        let r = r?;
        let (Some(token), Some(device_id)) = (r["token"].as_str(), r["device_id"].as_str()) else {
            return Err(MALFORMED.into());
        };
        self.store(token, device_id)?;
        self.notice.store(false, Ordering::SeqCst);
        *self.me.lock().unwrap_or_else(|p| p.into_inner()) = None;
        Ok(())
    }

    fn cancel(&self) {
        if let Some(c) = self.signin.lock().unwrap_or_else(|p| p.into_inner()).as_ref() {
            c.store(true, Ordering::SeqCst);
        }
    }
}

/// The request line of one connection: at most 8 KB and 2 s, so a stray or slow local client cannot hold the listener.
fn request_line(s: &mut TcpStream) -> Option<String> {
    let start = Instant::now();
    s.set_nonblocking(false).ok()?;
    let mut buf = Vec::new();
    let mut b = [0u8; 1024];
    while start.elapsed() < CONN_TIMEOUT {
        s.set_read_timeout(Some(CONN_TIMEOUT.saturating_sub(start.elapsed()).max(Duration::from_millis(10)))).ok()?;
        let n = s.read(&mut b).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&b[..n]);
        if let Some(i) = buf.windows(2).position(|w| w == b"\r\n") {
            buf.truncate(i);
            return String::from_utf8(buf).ok();
        }
        if buf.len() > LINE_LIMIT {
            return None;
        }
    }
    None
}

/// `GET /cb?code=..&state=.. HTTP/1.1` with our state -> the code.
fn parse_cb(line: &str, state: &str) -> Option<String> {
    let mut it = line.split(' ');
    let (Some("GET"), Some(target), Some(_), None) = (it.next(), it.next(), it.next(), it.next()) else { return None };
    let (mut code, mut st) = (None, None);
    for kv in target.strip_prefix("/cb?")?.split('&') {
        match kv.split_once('=') {
            Some(("code", v)) if code.is_none() => code = Some(v),
            Some(("state", v)) if st.is_none() => st = Some(v),
            _ => {}
        }
    }
    let code = code.filter(|c| !c.is_empty() && valid_id(c).is_ok())?;
    (st? == state).then(|| code.to_string())
}

/// Waits for the one valid callback; anything else is answered 400 and ignored.
fn wait_code(l: &TcpListener, state: &str, cancel: &AtomicBool, deadline: Instant) -> Result<String, String> {
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err(CANCELLED.into());
        }
        if Instant::now() >= deadline {
            return Err("sign-in took too long; try again".into());
        }
        match l.accept() {
            Ok((mut s, _)) => {
                let code = request_line(&mut s).and_then(|line| parse_cb(&line, state));
                let reply = match &code {
                    Some(_) => format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PAGE}", PAGE.len()),
                    None => "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                };
                let _ = s.write_all(reply.as_bytes());
                let _ = s.flush();
                if let Some(c) = code {
                    return Ok(c);
                }
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

#[cfg(windows)]
fn open_browser(url: &str) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    if !url.starts_with("https://") {
        return Err("could not open the browser".into());
    }
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (verb, file) = (w("open"), w(url));
    // SAFETY: both strings are NUL-terminated and live for the call.
    let h = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL) };
    if h as isize > 32 { Ok(()) } else { Err("could not open the browser".into()) }
}

#[cfg(not(windows))]
fn open_browser(_: &str) -> Result<(), String> {
    Err("could not open the browser".into())
}

#[tauri::command(async)]
pub fn account_state(acct: State<Arc<Account>>, refresh: Option<bool>) -> Value {
    acct.state(refresh.unwrap_or(false))
}

#[tauri::command(async)]
pub fn account_sign_in(acct: State<Arc<Account>>, provider: String, link: bool) -> Result<(), String> {
    let st = PipeBackend::default().call("status", json!({}), None).unwrap_or_default();
    acct.sign_in(&provider, link, st["machine"].as_str().unwrap_or("PC"), &open_browser)
}

#[tauri::command]
pub fn account_sign_in_cancel(acct: State<Arc<Account>>) {
    acct.cancel()
}

#[tauri::command(async)]
pub fn account_sign_out(acct: State<Arc<Account>>) {
    let _ = acct.call("POST", "/v1/signout", Some(&json!({})));
    acct.forget();
    acct.notice.store(false, Ordering::SeqCst);
}

#[tauri::command(async)]
pub fn account_remove_device(acct: State<Arc<Account>>, id: String) -> Result<(), String> {
    let mine = acct.creds().is_some_and(|c| c.device_id == id);
    acct.change("DELETE", &format!("/v1/devices/{}", valid_id(&id)?), None)?;
    if mine {
        acct.forget();
    }
    Ok(())
}

#[tauri::command(async)]
pub fn account_unlink(acct: State<Arc<Account>>, id: String) -> Result<(), String> {
    acct.change("DELETE", &format!("/v1/identities/{}", valid_id(&id)?), None)
}

#[tauri::command(async)]
pub fn account_delete(acct: State<Arc<Account>>) -> Result<(), String> {
    acct.change("DELETE", "/v1/account", Some(&json!({ "confirm": "DELETE" })))?;
    acct.forget();
    Ok(())
}

#[cfg(all(test, windows))]
pub mod tests {
    use super::*;
    use std::io::BufRead;

    /// A fake account service: `answer(method, path, auth, body) -> (status, body)`; every request is recorded.
    pub type Answer = Box<dyn Fn(&str, &str, &str, &str) -> (u16, String) + Send + Sync>;

    /// (method, path, authorization, body)
    pub type Log = Arc<Mutex<Vec<(String, String, String, String)>>>;

    pub fn fake(answer: Answer) -> (String, Log) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let log = Arc::new(Mutex::new(Vec::new()));
        let rec = log.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = std::io::BufReader::new(s);
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                let (mut len, mut auth) = (0usize, String::new());
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h).unwrap();
                    if h.trim().is_empty() {
                        break;
                    }
                    let (k, v) = h.split_once(':').unwrap();
                    match k.to_ascii_lowercase().as_str() {
                        "content-length" => len = v.trim().parse().unwrap(),
                        "authorization" => auth = v.trim().to_string(),
                        _ => {}
                    }
                }
                let mut body = vec![0; len];
                r.read_exact(&mut body).unwrap();
                let mut p = line.split(' ');
                let (m, path) = (p.next().unwrap().to_string(), p.next().unwrap().to_string());
                let body = String::from_utf8(body).unwrap();
                let (code, out) = answer(&m, &path, &auth, &body);
                rec.lock().unwrap().push((m, path, auth, body));
                let mut s = r.into_inner();
                let _ = write!(s, "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len());
            }
        });
        (base, log)
    }

    pub fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pvd-acct-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    pub fn signed_in(tag: &str, base: &str) -> Account {
        let a = Account::with(tmp(tag).join("account.dpapi"), base.into());
        a.store("tok-made-up", "dev1").unwrap();
        a
    }

    fn get(port: u16, line: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(line.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn callback_listener_ignores_strays_and_takes_the_valid_one() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let _silent = TcpStream::connect(("127.0.0.1", port)).unwrap(); // never sends: must not block the rest
            let r = vec![
                get(port, "GET /cb?code=abc&state=WRONG HTTP/1.1\r\n\r\n"),
                get(port, "GET /other?code=abc&state=S1 HTTP/1.1\r\n\r\n"),
                get(port, &format!("GET /cb?code={}&state=S1 HTTP/1.1\r\n\r\n", "a".repeat(9000))),
                get(port, "GET /cb?code=good_code-1&state=S1 HTTP/1.1\r\nHost: x\r\n\r\n"),
            ];
            r
        });
        let code = wait_code(&l, "S1", &AtomicBool::new(false), Instant::now() + Duration::from_secs(20)).unwrap();
        assert_eq!(code, "good_code-1");
        let r = t.join().unwrap();
        assert!(r[..3].iter().all(|x| x.starts_with("HTTP/1.1 400")), "{r:?}");
        assert!(r[3].starts_with("HTTP/1.1 200") && r[3].ends_with(PAGE));
    }

    #[test]
    fn cancel_and_deadline_stop_at_once() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let t = Instant::now();
        assert_eq!(wait_code(&l, "S", &AtomicBool::new(true), t + SIGN_IN_FOR).unwrap_err(), CANCELLED);
        assert!(wait_code(&l, "S", &AtomicBool::new(false), t).is_err());
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn full_sign_in_then_me_then_401_signs_out_once() {
        let out = Arc::new(AtomicBool::new(false));
        let o = out.clone();
        let (base, log) = fake(Box::new(move |m, p, auth, body| match (m, p) {
            ("POST", "/v1/token") => {
                let b: Value = serde_json::from_str(body).unwrap();
                assert_eq!((b["code"].as_str(), b["device_name"].as_str()), (Some("the-code"), Some("BOX")));
                (200, json!({"token": "tok-made-up", "device_id": "dev9", "account": "acc"}).to_string())
            }
            ("GET", "/v1/me") if !o.load(Ordering::SeqCst) && auth == "Bearer tok-made-up" => (200, json!({"account": "acc", "identities": [], "devices": [] }).to_string()),
            _ => (401, "{\"error\":\"unauthorized\"}".into()),
        }));
        let a = Account::with(tmp("full").join("account.dpapi"), base.clone());
        let challenge = Arc::new(Mutex::new(String::new()));
        let ch = challenge.clone();
        let open = move |url: &str| -> Result<(), String> {
            let q = url.strip_prefix(&format!("{base}/v1/signin/github?")).unwrap();
            let kv: std::collections::HashMap<&str, &str> = q.split('&').filter_map(|x| x.split_once('=')).collect();
            *ch.lock().unwrap() = kv["challenge"].to_string();
            let (port, state) = (kv["port"].parse::<u16>().unwrap(), kv["state"].to_string());
            std::thread::spawn(move || get(port, &format!("GET /cb?code=the-code&state={state} HTTP/1.1\r\n\r\n")));
            Ok(())
        };
        assert!(a.sign_in("gitlab", false, "BOX", &open).is_err());
        a.sign_in("github", false, "BOX", &open).unwrap();
        let tok = log.lock().unwrap().iter().find(|r| r.1 == "/v1/token").unwrap().3.clone();
        let v: Value = serde_json::from_str(&tok).unwrap();
        assert_eq!(B64.encode(Sha256::digest(v["verifier"].as_str().unwrap().as_bytes())), *challenge.lock().unwrap());
        assert!(std::fs::read(&a.path).unwrap().windows(11).all(|w| w != b"tok-made-up"), "token stored DPAPI-protected");

        let s = a.state(false);
        assert_eq!((s["signed_in"].as_bool(), s["me"]["account"].as_str()), (Some(true), Some("acc")));
        out.store(true, Ordering::SeqCst);
        assert_eq!(a.state(false)["me"]["account"], "acc", "cached for 60 s");
        let s = a.state(true);
        assert_eq!((s["signed_in"].as_bool(), s["error"].as_str()), (Some(false), Some(SIGNED_OUT)));
        assert!(!a.path.exists(), "401 deletes account.dpapi");
        assert!(a.state(false)["error"].is_null(), "said once");
        assert!(!serde_json::to_string(&log.lock().unwrap().iter().map(|r| &r.0).collect::<Vec<_>>()).unwrap().contains("tok"));
    }

    #[test]
    fn offline_keeps_cached_me_with_error_and_caps_the_body() {
        let (base, _) = fake(Box::new(|_, p, _, _| match p {
            "/v1/me" => (200, r#"{"account":"acc","identities":[],"devices":[]}"#.into()),
            "/v1/big" => (200, format!("\"{}\"", "x".repeat(3 << 20))),
            _ => (500, "{}".into()),
        }));
        let a = signed_in("off", &base);
        assert_eq!(a.state(true)["me"]["account"], "acc");
        let dead = Account { base: "http://127.0.0.1:1".into(), ..signed_in("off2", &base) };
        *dead.me.lock().unwrap() = a.me.lock().unwrap().clone();
        let s = dead.state(true);
        assert_eq!((s["error"].as_str(), s["me"]["account"].as_str(), s["signed_in"].as_bool()), (Some(OFFLINE), Some("acc"), Some(true)));
        assert!(dead.path.exists(), "offline is not signed out");

        assert_eq!(a.call("GET", "/v1/big", None).unwrap_err(), MALFORMED, "2 MB cap");
        assert!(valid_id("../me").is_err());
        for bad in [json!({}), json!(null), json!({"identities": [], "devices": [{"id": "x"}]})] {
            assert!(!valid_me(&bad), "{bad}");
        }
    }
}

//! Drives the update logic against a local HTTP feed signed with a test key; the vault service is a fake.
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use vault_updater::{Services, Updater, PLACEHOLDER};

#[derive(Clone)]
struct Fake {
    running: Arc<Mutex<Option<String>>>,
    /// What `status` reports after a start; None = the new service never answers.
    after_start: Option<String>,
    log: Arc<Mutex<Vec<&'static str>>>,
}

impl Services for Fake {
    fn stop(&self) -> Result<(), String> {
        self.log.lock().unwrap().push("stop");
        *self.running.lock().unwrap() = None;
        Ok(())
    }
    fn start(&self) -> Result<(), String> {
        self.log.lock().unwrap().push("start");
        *self.running.lock().unwrap() = self.after_start.clone();
        Ok(())
    }
    fn version(&self) -> Option<String> {
        self.running.lock().unwrap().clone()
    }
}

struct Case {
    version: String,
    files: Vec<(String, Vec<u8>)>,
    /// Corrupt this file's sha256 in the manifest.
    bad_hash: Option<&'static str>,
    /// Sign with a different key than the one the updater holds.
    wrong_key: bool,
}

fn case(version: &str) -> Case {
    Case {
        version: version.into(),
        files: vec![("pvault-service.exe".into(), b"new-service".to_vec()), ("Plexar Vault.exe".into(), b"new-app".to_vec())],
        bad_hash: None,
        wrong_key: false,
    }
}

struct Env {
    u: Updater<Fake>,
    dir: std::path::PathBuf,
    log: Arc<Mutex<Vec<&'static str>>>,
}
impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn setup(tag: &str, c: Case, after_start: Option<&str>) -> Env {
    let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let (base, routes) = serve();
    let mut table = routes.lock().unwrap();
    let mut files = Vec::new();
    for (name, body) in &c.files {
        let mut hex: String = Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect();
        if c.bad_hash == Some(name.as_str()) {
            hex = "0".repeat(64);
        }
        table.insert(format!("/f/{name}"), body.clone());
        files.push(json!({"name": name, "sha256": hex, "url": format!("{base}/f/{}", name.replace(' ', "%20"))}));
    }
    let m = serde_json::to_vec(&json!({"version": c.version, "date": "2026-12-14", "notes_md": "- things", "min_from": "0.1.0", "files": files})).unwrap();
    let sk = if c.wrong_key { &other.sk } else { &kp.sk };
    let sig = minisign::sign(None, sk, std::io::Cursor::new(&m), None, None).unwrap().into_string();
    table.insert("/v1/updates/latest.json".into(), m);
    table.insert("/v1/updates/latest.json.sig".into(), sig.into_bytes());
    drop(table);
    let dir = std::env::temp_dir().join(format!("pvault-upd-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let install_dir = dir.join("install");
    std::fs::create_dir_all(&install_dir).unwrap();
    std::fs::write(install_dir.join("pvault-service.exe"), b"old-service").unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let svc = Fake { running: Arc::new(Mutex::new(Some("0.1.0".into()))), after_start: after_start.map(String::from), log: log.clone() };
    let u = Updater { feed: format!("{base}/v1/updates/latest.json"), pubkey: kp.pk.to_box().unwrap().into_string(), install_dir, staging: dir.join("staging"), svc, ready_timeout: Duration::from_millis(500) };
    Env { u, dir, log }
}

/// Plain HTTP on 127.0.0.1 serving a route table (path -> body) the test fills in.
type Routes = Arc<Mutex<HashMap<String, Vec<u8>>>>;

fn serve() -> (String, Routes) {
    let table: Routes = Arc::default();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let t = table.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.split_whitespace().nth(1).unwrap_or("").replace("%20", " ");
            match t.lock().unwrap().get(&path).cloned() {
                Some(b) => {
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len());
                    let _ = s.write_all(&b);
                }
                None => {
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
            }
        }
    });
    (base, table)
}

fn read(e: &Env, name: &str) -> Option<Vec<u8>> {
    std::fs::read(e.u.install_dir.join(name)).ok()
}

#[test]
fn good_update_applies() {
    let e = setup("good", case("0.2.0"), Some("0.2.0"));
    let c = e.u.check();
    assert_eq!(c["current"], "0.1.0");
    assert_eq!(c["available"], json!({"version": "0.2.0", "date": "2026-12-14", "notes_md": "- things"}));
    assert_eq!(e.u.install("0.2.0").unwrap(), json!({"installed": "0.2.0"}));
    assert_eq!(read(&e, "pvault-service.exe").unwrap(), b"new-service");
    assert_eq!(read(&e, "pvault-service.exe.old").unwrap(), b"old-service");
    assert_eq!(read(&e, "Plexar Vault.exe").unwrap(), b"new-app");
    assert_eq!(*e.log.lock().unwrap(), ["stop", "start"]);
    assert!(!e.u.staging.exists());
}

#[test]
fn rollback_when_service_does_not_answer() {
    let e = setup("rollback", case("0.2.0"), None);
    assert!(e.u.install("0.2.0").is_err());
    assert_eq!(read(&e, "pvault-service.exe").unwrap(), b"old-service");
    assert_eq!(read(&e, "Plexar Vault.exe"), None);
    assert_eq!(*e.log.lock().unwrap(), ["stop", "start", "stop", "start"]);
}

/// The 0.2.1 field failure: `.old` from the previous update is still running (an open pvault-mcp).
#[test]
fn swap_survives_running_old_copy() {
    let e = setup("busyold", case("0.2.0"), Some("0.2.0"));
    let old = e.u.install_dir.join("pvault-service.exe.old");
    std::fs::copy(r"C:\Windows\System32\PING.EXE", &old).unwrap();
    let mut child = std::process::Command::new(&old).args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null()).spawn().unwrap();
    assert!(std::fs::remove_file(&old).is_err(), "test premise: a running exe cannot be deleted");
    let res = e.u.install("0.2.0");
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(res.unwrap(), json!({"installed": "0.2.0"}));
    assert_eq!(read(&e, "pvault-service.exe").unwrap(), b"new-service");
    assert_eq!(read(&e, "pvault-service.exe.old").unwrap(), b"old-service");
    // Next swap sweeps the moved-aside copy now that nothing holds it.
    let mut stale = std::fs::read_dir(&e.u.install_dir).unwrap().flatten()
        .filter(|f| f.file_name().to_string_lossy().starts_with("pvault-service.exe.old."));
    let stale = stale.next().expect("locked .old moved aside").path();
    // A later update, on the same install folder, sweeps it now that nothing holds it.
    let next = setup("busyold2", case("0.3.0"), Some("0.3.0"));
    let u = Updater { install_dir: e.u.install_dir.clone(), staging: next.dir.join("staging"), feed: next.u.feed.clone(), pubkey: next.u.pubkey.clone(), svc: next.u.svc.clone(), ready_timeout: Duration::from_millis(500) };
    u.install("0.3.0").unwrap();
    assert!(!stale.exists(), "stale .old copy swept");
}

/// A scanner holding the program file for a moment must not fail the update.
#[cfg(windows)]
#[test]
fn swap_waits_out_a_short_lock() {
    use std::os::windows::fs::OpenOptionsExt;
    let e = setup("scan", case("0.2.0"), Some("0.2.0"));
    let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(e.u.install_dir.join("pvault-service.exe")).unwrap();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1200));
        drop(held);
    });
    assert_eq!(e.u.install("0.2.0").unwrap(), json!({"installed": "0.2.0"}));
    t.join().unwrap();
    assert_eq!(read(&e, "pvault-service.exe").unwrap(), b"new-service");
}

fn refused(e: &Env, version: &str) {
    assert!(e.u.install(version).is_err());
    assert_eq!(read(e, "pvault-service.exe").unwrap(), b"old-service");
    assert_eq!(read(e, "Plexar Vault.exe"), None);
    assert!(e.log.lock().unwrap().is_empty(), "service must not be touched");
}

#[test]
fn bad_signature_refused() {
    let e = setup("badsig", Case { wrong_key: true, ..case("0.2.0") }, Some("0.2.0"));
    assert_eq!(e.u.check()["error"], "bad signature");
    refused(&e, "0.2.0");
}

#[test]
fn sha256_mismatch_refused() {
    let e = setup("badhash", Case { bad_hash: Some("Plexar Vault.exe"), ..case("0.2.0") }, Some("0.2.0"));
    refused(&e, "0.2.0");
}

#[test]
fn older_or_equal_version_refused() {
    for v in ["0.1.0", "0.0.9"] {
        let e = setup(&format!("old{v}"), case(v), Some(v));
        assert!(e.u.check().get("available").is_none());
        refused(&e, v);
    }
    // A newer manifest is still refused when the client asks for a different version.
    let e = setup("mismatch", case("0.2.0"), Some("0.2.0"));
    refused(&e, "0.3.0");
}

#[test]
fn unknown_file_name_refused() {
    let mut c = case("0.2.0");
    c.files.push(("evil.dll".into(), b"x".to_vec()));
    let e = setup("unknown", c, Some("0.2.0"));
    assert_eq!(e.u.check()["error"], "bad manifest");
    refused(&e, "0.2.0");
}

#[test]
fn placeholder_key_not_configured() {
    let mut e = setup("placeholder", case("0.2.0"), Some("0.2.0"));
    e.u.pubkey = format!("{PLACEHOLDER}\n");
    assert_eq!(e.u.check(), json!({"current": "0.1.0", "error": "updates not configured"}));
    refused(&e, "0.2.0");
}

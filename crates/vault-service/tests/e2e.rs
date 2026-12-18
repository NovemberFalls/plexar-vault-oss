#![cfg(windows)]
//! Drives the real binary in --console mode over a private pipe and temp home.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::EncodePublicKey;
use rsa::rand_core::OsRng;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use sha2::Sha256;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};
use vault_ipc::{approval_message, Auth, Client};

const VALUE: &str = "sk-e2e-Zq8Wv3Lp0Tn5";

struct Kill(std::process::Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn signed(c: &mut Client, key: &SigningKey<Sha256>, op: &str, args: &Value) -> Auth {
    let nonce = c.call("challenge", json!({}), None).unwrap()["nonce"].as_str().unwrap().to_string();
    let signature = B64.encode(key.sign(approval_message(&nonce, op, args).as_bytes()).to_bytes());
    Auth::Signed { nonce, signature }
}

struct Svc {
    c: Client,
    key: SigningKey<Sha256>,
    pipe: String,
    home: std::path::PathBuf,
    _child: Kill,
}
impl Drop for Svc {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// Temp home + enrolled software key + the real binary in --console mode on a private pipe.
fn start(tag: &str) -> Svc {
    // debug-build clients skip the service-identity check only when PVAULT_PIPE is set
    unsafe { std::env::set_var("PVAULT_PIPE", "e2e") };
    let home = std::env::temp_dir().join(format!("pvault-svc-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let priv_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let der = priv_key.to_public_key().to_public_key_der().unwrap();
    std::fs::write(home.join("hello.pub"), B64.encode(der.as_bytes())).unwrap();
    let key = SigningKey::<Sha256>::new(priv_key);
    let pipe = format!(r"\\.\pipe\pvault-{tag}-{}", std::process::id());
    let child = Kill(
        std::process::Command::new(env!("CARGO_BIN_EXE_pvault-service"))
            .args(["--console", "--home", home.to_str().unwrap(), "--pipe", &pipe])
            .spawn()
            .unwrap(),
    );
    let c = connect(&pipe);
    Svc { c, key, pipe, home, _child: child }
}

fn connect(pipe: &str) -> Client {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match Client::connect(pipe) {
            Ok(c) => return c,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("connect: {e}"),
        }
    }
}

/// One request with a top-level `client` (SPEC 7.8), on its own connection; same process, so pid-bound nonces hold.
fn call_as(pipe: &str, session: &str, op: &str, args: Value, auth: Option<Auth>) -> Result<Value, String> {
    let mut f = std::fs::OpenOptions::new().read(true).write(true).open(pipe).unwrap();
    let mut req = json!({"id": 1, "op": op, "args": args, "client": {"session": session}});
    if let Some(a) = auth {
        req["auth"] = serde_json::to_value(a).unwrap();
    }
    vault_ipc::write_frame(&mut f, &req).unwrap();
    let r = vault_ipc::read_frame(&mut f).unwrap();
    match r.get("err") {
        Some(e) => Err(e.as_str().unwrap().to_string()),
        None => Ok(r["ok"].clone()),
    }
}

fn history(c: &mut Client) -> Vec<Value> {
    c.call("history", json!({}), None).unwrap().as_array().unwrap().clone()
}

fn secret_args() -> Value {
    json!({"secret": {"name": "API", "kind": "api_key", "value": VALUE, "username": null, "url": null, "note": null}})
}

/// One-shot HTTP server that echoes the Authorization header back in JSON.
fn echo_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut buf = Vec::new();
        let mut b = [0u8; 1024];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut b).unwrap();
            if n == 0 { break; }
            buf.extend_from_slice(&b[..n]);
        }
        let req = String::from_utf8_lossy(&buf);
        let auth = req.lines().find_map(|l| l.strip_prefix("authorization: ").or_else(|| l.strip_prefix("Authorization: "))).unwrap_or("").to_string();
        let body = json!({"login": "bob", "auth": auth}).to_string();
        write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    });
    port
}

#[test]
fn e2e_service_flow() {
    let mut svc = start("flow");
    let (c, key, home) = (&mut svc.c, &svc.key, svc.home.clone());

    // open ops
    assert_eq!(c.call("list_secrets", json!({}), None).unwrap(), json!([]));
    assert_eq!(c.call("list_actions", json!({}), None).unwrap(), json!([]));
    assert_eq!(c.call("status", json!({}), None).unwrap()["enrolled"], json!(true));

    let secret = secret_args();
    assert!(c.call("add_secret", secret.clone(), None).is_err(), "unauthenticated add accepted");

    // signed add opens a session
    let auth = signed(c, key, "add_secret", &secret);
    let r = c.call("add_secret", secret.clone(), Some(auth.clone())).unwrap();
    let session = r["session"].as_str().unwrap().to_string();
    assert_eq!(B64.decode(&session).unwrap().len(), 32);
    assert!(c.call("add_secret", secret.clone(), Some(auth)).is_err(), "nonce reuse accepted");

    // the session covers add_secret only, and add never overwrites
    let api = json!({"name": "API"});
    let second = json!({"secret": {"name": "API2", "kind": "api_key", "value": VALUE, "username": null, "url": null, "note": null}});
    assert!(c.call("add_secret", second.clone(), Some(Auth::Session { session: "AAAA".into() })).is_err());
    c.call("add_secret", second, Some(Auth::Session { session: session.clone() })).unwrap();
    assert_eq!(c.call("status", json!({}), None).unwrap()["session_open"], json!(true));

    // reveal needs auth and its own signature
    assert!(c.call("reveal", api.clone(), None).is_err());
    let e = c.call("reveal", api.clone(), Some(Auth::Session { session: session.clone() })).unwrap_err();
    assert!(!e.contains(VALUE));
    let auth = signed(c, key, "reveal", &api);
    let r = c.call("reveal", api.clone(), Some(auth)).unwrap();
    assert_eq!(r["result"], json!(VALUE));
    assert!(r.get("session").is_none(), "reveal opened a session");

    // a Command action may not run inside the vault's own folder
    let bad = json!({"action": {"name": "c", "description": "", "kind": {"type": "command", "program": "cmd",
        "args": [], "cwd": home.to_str().unwrap(), "env": {}}}});
    let auth = signed(c, key, "add_action", &bad);
    assert_eq!(c.call("add_action", bad, Some(auth)).unwrap_err(), "working folder cannot be the vault's own folder");

    // run_action over HTTP returns status + return_fields only
    let port = echo_server();
    let action = json!({"action": {"name": "who", "description": "echo", "kind": {"type": "http", "method": "GET",
        "base_url": format!("http://127.0.0.1:{port}"), "header": "Authorization", "template": "Bearer {secret}",
        "secret": "API", "allow_body": false, "return_fields": ["/login"]}}});
    assert!(c.call("add_action", action.clone(), Some(Auth::Session { session: session.clone() })).is_err(), "session accepted for add_action");
    let auth = signed(c, key, "add_action", &action);
    c.call("add_action", action, Some(auth)).unwrap();
    let out = c.call("run_action", json!({"name": "who", "path": "/me"}), None).unwrap();
    assert_eq!(out["status"], json!(200));
    assert_eq!(serde_json::from_str::<Value>(out["stdout"].as_str().unwrap()).unwrap(), json!({"/login": "bob"}));
    assert!(!out.to_string().contains(VALUE));
    assert!(!c.call("list_secrets", json!({}), None).unwrap().to_string().contains(VALUE));

    // key and store at rest
    let raw = std::fs::read(home.join("key.dpapi")).unwrap();
    assert!(!raw.windows(VALUE.len()).any(|w| w == VALUE.as_bytes()));
    let plain_key = std::str::from_utf8(&raw).is_ok_and(|s| s.len() >= 44 && B64.decode(&s[..44]).is_ok_and(|k| k.len() == 32));
    assert!(!plain_key, "key.dpapi holds a plaintext key");
    let store = std::fs::read(home.join("vault.bin")).unwrap();
    assert!(!store.windows(VALUE.len()).any(|w| w == VALUE.as_bytes()));
}

#[test]
fn e2e_signature_bound_to_op_and_args() {
    let mut svc = start("bind");
    let (c, key) = (&mut svc.c, &svc.key);
    let secret = secret_args();
    // signed for remove_secret, sent as add_secret
    let auth = signed(c, key, "remove_secret", &secret);
    assert!(c.call("add_secret", secret.clone(), Some(auth)).is_err(), "signature for op A accepted for op B");
    // signed over other args
    let other = json!({"secret": {"name": "OTHER", "kind": "api_key", "value": VALUE, "username": null, "url": null, "note": null}});
    let auth = signed(c, key, "add_secret", &other);
    let e = c.call("add_secret", secret.clone(), Some(auth)).unwrap_err();
    assert!(!e.contains(VALUE));
    assert_eq!(c.call("list_secrets", json!({}), None).unwrap(), json!([]));
}

/// Re-invoked by other tests as a second process (mode in PVAULT_E2E_MODE); a no-op in a normal run.
#[test]
fn e2e_helper_foreign_nonce() {
    let Ok(pipe) = std::env::var("PVAULT_E2E_PIPE") else { return };
    let mut c = connect(&pipe);
    match std::env::var("PVAULT_E2E_MODE").as_deref() {
        Ok("status") => assert_eq!(c.call("status", json!({}), None).unwrap()["enrolled"], json!(true)),
        Ok("challenges") => (0..10).for_each(|_| { c.call("challenge", json!({}), None).unwrap(); }),
        _ => {
            let auth = Auth::Signed { nonce: std::env::var("PVAULT_E2E_NONCE").unwrap(), signature: std::env::var("PVAULT_E2E_SIG").unwrap() };
            assert!(c.call("add_secret", secret_args(), Some(auth)).is_err(), "foreign nonce accepted");
        }
    }
}

fn helper(pipe: &str, envs: &[(&str, &str)]) -> bool {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "e2e_helper_foreign_nonce", "--test-threads=1"])
        .env("PVAULT_E2E_PIPE", pipe)
        .envs(envs.iter().copied())
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap()
        .success()
}

#[test]
fn e2e_nonce_bound_to_pid() {
    let mut svc = start("pid");
    let secret = secret_args();
    let Auth::Signed { nonce, signature } = signed(&mut svc.c, &svc.key, "add_secret", &secret) else { unreachable!() };
    assert!(helper(&svc.pipe, &[("PVAULT_E2E_NONCE", &nonce), ("PVAULT_E2E_SIG", &signature)]), "helper process saw its foreign nonce accepted");
    assert_eq!(svc.c.call("list_secrets", json!({}), None).unwrap(), json!([]));
}

#[test]
fn e2e_nonce_cap() {
    let mut svc = start("cap");
    let (c, key) = (&mut svc.c, &svc.key);
    let secret = secret_args();
    let first = signed(c, key, "add_secret", &secret);
    for _ in 0..300 {
        c.call("challenge", json!({}), None).unwrap();
    }
    assert!(c.call("add_secret", secret.clone(), Some(first)).is_err(), "evicted nonce accepted");
    let auth = signed(c, key, "add_secret", &secret);
    c.call("add_secret", secret, Some(auth)).unwrap();
    assert_eq!(connect(&svc.pipe).call("status", json!({}), None).unwrap()["enrolled"], json!(true));
}

#[test]
fn e2e_idle_big_frame_does_not_stall() {
    let svc = start("idle");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut raw = loop {
        match std::fs::OpenOptions::new().read(true).write(true).open(&svc.pipe) {
            Ok(f) => break f,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("open: {e}"),
        }
    };
    raw.write_all(&(1u32 << 20).to_le_bytes()).unwrap();
    raw.write_all(b"{").unwrap();
    let mut c2 = connect(&svc.pipe);
    assert_eq!(c2.call("status", json!({}), None).unwrap()["enrolled"], json!(true));
    drop(raw);
}

#[test]
fn e2e_add_secret_refuses_existing() {
    let mut svc = start("exists");
    let (c, key) = (&mut svc.c, &svc.key);
    let secret = secret_args();
    let auth = signed(c, key, "add_secret", &secret);
    c.call("add_secret", secret.clone(), Some(auth)).unwrap();
    let auth = signed(c, key, "add_secret", &secret);
    let e = c.call("add_secret", secret, Some(auth)).unwrap_err();
    assert_eq!(e, "secret already exists; remove it first");
}

#[test]
fn e2e_remove_needs_own_signature() {
    let mut svc = start("remove");
    let (c, key) = (&mut svc.c, &svc.key);
    let secret = secret_args();
    let auth = signed(c, key, "add_secret", &secret);
    let session = c.call("add_secret", secret, Some(auth)).unwrap()["session"].as_str().unwrap().to_string();
    let api = json!({"name": "API"});
    assert!(c.call("remove_secret", api.clone(), Some(Auth::Session { session })).is_err(), "session accepted for remove_secret");
    let auth = signed(c, key, "remove_secret", &api);
    let r = c.call("remove_secret", api, Some(auth)).unwrap();
    assert_eq!(r["result"], json!(true));
    assert!(r.get("session").is_none(), "remove_secret opened a session");
    assert_eq!(c.call("list_secrets", json!({}), None).unwrap(), json!([]));
}

#[test]
fn e2e_per_pid_connection_cap() {
    let svc = start("perpid");
    // svc.c is the first of this pid's 8
    let mut extra: Vec<Client> = (0..7).map(|_| connect(&svc.pipe)).collect();
    extra.iter_mut().for_each(|c| assert_eq!(c.call("status", json!({}), None).unwrap()["enrolled"], json!(true)));
    let ninth = Client::connect(&svc.pipe).and_then(|mut c| c.call("status", json!({}), None).map_err(std::io::Error::other));
    assert!(ninth.is_err(), "9th connection from one pid served");
    assert!(helper(&svc.pipe, &[("PVAULT_E2E_MODE", "status")]), "other process refused");
}

#[test]
fn e2e_other_pid_challenges_keep_my_nonce() {
    let mut svc = start("pidnonce");
    let secret = secret_args();
    let auth = signed(&mut svc.c, &svc.key, "add_secret", &secret);
    assert!(helper(&svc.pipe, &[("PVAULT_E2E_MODE", "challenges")]));
    svc.c.call("add_secret", secret, Some(auth)).unwrap();
}

#[test]
fn e2e_non_reading_client_closed() {
    let svc = start("noread");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut raw = loop {
        match std::fs::OpenOptions::new().read(true).write(true).open(&svc.pipe) {
            Ok(f) => break f,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("open: {e}"),
        }
    };
    let body = json!({"id": 1, "op": "status", "args": {}}).to_string();
    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(body.as_bytes());
    let t0 = Instant::now();
    // writes block once the server is stuck writing replies; they fail when it closes the pipe
    let writer = std::thread::spawn(move || while raw.write_all(&frame).is_ok() {});
    while !writer.is_finished() {
        assert!(t0.elapsed() < Duration::from_secs(20), "non-reading client not closed");
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(t0.elapsed() < Duration::from_secs(16), "closed only after {:?}", t0.elapsed());
    assert_eq!(connect(&svc.pipe).call("status", json!({}), None).unwrap()["enrolled"], json!(true));
}

const PEER: &str = "0123456789abcdef0123456789abcdef";

fn phone_envelope(body: &Value, key: Option<&p256::ecdsa::SigningKey>) -> String {
    use p256::ecdsa::signature::Signer;
    let raw = body.to_string();
    let sig = key.map_or(String::new(), |k| B64.encode(Signer::<p256::ecdsa::Signature>::sign(k, raw.as_bytes()).to_der().as_bytes()));
    json!({"v": 1, "body": raw, "sig": sig}).to_string()
}

fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// Pulls outbox frames until one whose body.t == t arrives.
fn pull(relay: &mut Client, t: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        for f in relay.call("phone_outbox", json!({"wait_s": 2}), None).unwrap()["frames"].as_array().unwrap() {
            let env: Value = serde_json::from_str(f["body"].as_str().unwrap()).unwrap();
            let body: Value = serde_json::from_str(env["body"].as_str().unwrap()).unwrap();
            if body["t"] == t {
                return body;
            }
        }
    }
    panic!("no {t} frame");
}

#[test]
fn e2e_phone_enrol_and_approve() {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use p256::pkcs8::EncodePublicKey;
    let mut svc = start("phone");
    let (c, key, pipe) = (&mut svc.c, &svc.key, svc.pipe.clone());
    let mut relay = connect(&pipe);
    let spki = |k: &SigningKey| B64.encode(k.verifying_key().to_public_key_der().unwrap().as_bytes());
    let (sign, wrap, evil) = (SigningKey::random(&mut OsRng), SigningKey::random(&mut OsRng), SigningKey::random(&mut OsRng));

    let auth = signed(c, key, "phone_enroll_begin", &json!({}));
    let code = c.call("phone_enroll_begin", json!({}), Some(auth)).unwrap()["result"]["code"].as_str().unwrap().to_string();
    let enroll = json!({"t": "phone_enroll", "to": "service", "ts": now_s(), "code": code, "name": "Test phone", "sign_pub": spki(&sign), "wrap_pub": spki(&wrap)});
    assert!(relay.call("phone_inbox", json!({"peer": PEER, "body": phone_envelope(&enroll, Some(&evil))}), None).is_err(), "enrol signed by another key accepted");
    relay.call("phone_inbox", json!({"peer": PEER, "body": phone_envelope(&enroll, Some(&sign))}), None).unwrap();
    let id = pull(&mut relay, "phone_enroll_reply")["id"].as_str().unwrap().to_string();
    let hello = |c: &mut Client, op: &str, a: Value| {
        let auth = signed(c, key, op, &a);
        c.call(op, a, Some(auth))
    };
    // lockout: approver=phone needs an active phone
    assert_eq!(hello(c, "set_approver", json!({"approver": "phone"})).unwrap_err(), "pair and confirm a phone first");
    let args = json!({"id": id});
    let auth = signed(c, key, "phone_enroll_confirm", &args);
    c.call("phone_enroll_confirm", args, Some(auth)).unwrap();
    assert_eq!(c.call("status", json!({}), None).unwrap()["phones"], json!(1));

    let secret = secret_args();
    let auth = signed(c, key, "add_secret", &secret);
    c.call("add_secret", secret, Some(auth)).unwrap();

    // SPEC 9.14 sync: rename, sync off refuses pulls, sync on answers with a snapshot, hint after a change
    hello(c, "phone_rename", json!({"id": id, "name": " Pixel "})).unwrap();
    let row = c.call("phone_list", json!({}), None).unwrap()[0].clone();
    assert!(row["name"] == "Pixel" && row["sync"] == false);
    let sync_pull = |have: u64, k: &SigningKey| json!({"peer": PEER, "body": phone_envelope(&json!({"t": "sync_pull", "to": "service", "ts": now_s(), "phone_id": id, "have": have}), Some(k))});
    assert!(relay.call("phone_inbox", sync_pull(0, &sign), None).is_err(), "pull accepted with sync off");
    hello(c, "sync_enable", json!({"id": id, "on": true})).unwrap();
    assert!(relay.call("phone_inbox", sync_pull(0, &evil), None).is_err(), "pull signed by another key accepted");
    relay.call("phone_inbox", sync_pull(0, &sign), None).unwrap();
    let page = pull(&mut relay, "sync_page");
    assert!(page["last"] == true && page["secrets"].as_array().unwrap().len() == 1 && !page.to_string().contains(VALUE));
    relay.call("phone_inbox", sync_pull(page["generation"].as_u64().unwrap(), &sign), None).unwrap();
    let up = pull(&mut relay, "sync_page");
    assert!(up["last"] == true && up["secrets"] == json!([]), "up-to-date pull not empty");
    let extra = json!({"secret": {"name": "EXTRA", "kind": "api_key", "value": "x", "username": null, "url": null, "note": null}});
    hello(c, "add_secret", extra).unwrap();
    assert!(pull(&mut relay, "sync_hint")["generation"].as_u64().unwrap() > page["generation"].as_u64().unwrap());

    // one op (phone auth unless run_action) on its own connection, answered through phone_inbox on the relay connection
    let mut ask = |op: &'static str, a: Value, answer: &dyn Fn(&Value) -> Vec<Value>| {
        let p = pipe.clone();
        let auth = (op != "run_action").then_some(Auth::Phone { phone: true });
        let t = std::thread::spawn(move || call_as(&p, "e2e phone", op, a, auth));
        let req = pull(&mut relay, "approve_request");
        assert_eq!(req["display"]["session"], json!("e2e phone"));
        assert!(!req["display"]["machine"].as_str().unwrap().is_empty());
        assert!(!req.to_string().contains(VALUE));
        for b in answer(&req) {
            let _ = relay.call("phone_inbox", json!({"peer": PEER, "body": phone_envelope(&b, None)}), None);
        }
        (req, t.join().unwrap())
    };
    let answer = |req: &Value, decision: &str, k: &SigningKey, grant: &str| {
        let msg = format!("pvault-approve:{}:{}:{}:{grant}", req["nonce"].as_str().unwrap(), req["op"].as_str().unwrap(), req["args_hash"].as_str().unwrap());
        let sig: Signature = k.sign(msg.as_bytes());
        let mut b = json!({"t": "approve_answer", "to": "service", "ts": now_s(), "id": req["id"], "phone_id": id, "decision": decision, "signature": B64.encode(sig.to_der().as_bytes())});
        if !grant.is_empty() {
            b["grant"] = json!(grant);
        }
        b
    };
    let api = || json!({"name": "API"});
    let (req, r) = ask("reveal", api(), &|req| vec![answer(req, "approve", &sign, "")]);
    assert_eq!(req["display"]["target"], json!("API"));
    let r = r.unwrap();
    assert!(r["result"] == json!(VALUE) && r.get("session").is_none(), "phone-approved reveal failed or opened a session");
    let e = ask("reveal", api(), &|req| vec![answer(req, "deny", &sign, "")]).1.unwrap_err();
    assert_eq!(e, "denied on the phone");
    let e = ask("reveal", api(), &|req| vec![answer(req, "approve", &evil, ""), answer(req, "deny", &sign, "")]).1.unwrap_err();
    assert_eq!(e, "denied on the phone", "forged approval accepted");
    let e = ask("reveal", api(), &|req| vec![answer(req, "approve", &sign, "1h"), answer(req, "deny", &sign, "")]).1.unwrap_err();
    assert_eq!(e, "denied on the phone", "grant accepted on reveal");
    let h = history(c);
    let reveals: Vec<_> = h.iter().filter(|e| e["op"] == "reveal").collect();
    assert!(reveals.len() == 4 && reveals.iter().all(|e| e["via"] == "phone" && e["session"] == "e2e phone"));
    assert_eq!(reveals.iter().map(|e| e["outcome"].as_str().unwrap()).collect::<Vec<_>>(), ["denied", "denied", "denied", "done"]);

    // 1 h grant: the second run of the same action by the same exe asks no phone
    let action = json!({"action": {"name": "who", "description": "", "ask_phone": true, "kind": {"type": "http", "method": "GET",
        "base_url": "http://127.0.0.1:9", "header": "Authorization", "template": "Bearer {secret}", "secret": "API", "allow_body": false, "return_fields": []}}});
    hello(c, "add_action", action).unwrap();
    let run = json!({"name": "who", "path": "/x"});
    let (req, r) = ask("run_action", run.clone(), &|req| vec![answer(req, "approve", &sign, "1h")]);
    assert_eq!(req["display"]["detail"], json!("GET http://127.0.0.1:9/x · uses API"));
    assert!(!r.unwrap_err().contains("phone"), "granted run_action did not run");
    let e = c.call("run_action", run, None).unwrap_err();
    assert!(!e.contains("phone"), "run within the grant asked the phone: {e}");

    // SPEC 7.4: the phone sees the staged input's name and hash, and the run returns the same hash
    let dir = svc.home.with_extension("phonein");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("in.txt"), b"phone input").unwrap();
    hello(c, "add_action", input_action(&dir, true)).unwrap();
    let (req, r) = ask("run_action", json!({"name": "sign"}), &|req| vec![answer(req, "approve", &sign, "")]);
    let sha = r.unwrap()["input_sha256"].as_str().unwrap().to_string();
    assert_eq!(req["display"]["detail"], json!(format!("cmd /c copy {{input}} {{input}}.sig · input in.txt sha256 {}…{} · uses ", &sha[..16], &sha[56..])));
    std::fs::remove_dir_all(&dir).unwrap();

    // lockout: the last active phone cannot be removed while approver=phone
    hello(c, "set_approver", json!({"approver": "phone"})).unwrap();
    let e = ask("phone_remove", json!({"id": id}), &|req| vec![answer(req, "approve", &sign, "")]).1.unwrap_err();
    assert_eq!(e, "change who approves first");
}

fn input_action(dir: &std::path::Path, ask_phone: bool) -> Value {
    json!({"action": {"name": "sign", "description": "", "ask_phone": ask_phone, "kind": {"type": "command", "program": "cmd",
        "args": ["/c", "copy", "{input}", "{input}.sig"], "cwd": dir.to_str().unwrap(), "env": {},
        "input_file": dir.join("in.txt").to_str().unwrap()}}})
}

#[test]
fn input_file_action_stages_hashes_and_returns_outputs() {
    use sha2::Digest;
    let mut svc = start("input");
    let (c, key, home) = (&mut svc.c, &svc.key, svc.home.clone());
    let dir = home.with_extension("in");
    std::fs::create_dir_all(&dir).unwrap();
    let body = b"bytes to sign\r\n".repeat(100);
    std::fs::write(dir.join("in.txt"), &body).unwrap();
    let hello = |c: &mut Client, op: &str, a: Value| {
        let auth = signed(c, key, op, &a);
        c.call(op, a, Some(auth))
    };
    // add-time checks: the input file may not be in the vault's folder, and {input} must be used
    let mut bad = input_action(&dir, false);
    bad["action"]["kind"]["input_file"] = json!(home.join("vault.bin").to_str().unwrap());
    assert_eq!(hello(c, "add_action", bad).unwrap_err(), "input file cannot be in the vault's own folder");
    let mut bad = input_action(&dir, false);
    bad["action"]["kind"]["args"] = json!(["/c", "echo"]);
    assert!(hello(c, "add_action", bad).is_err(), "action without {{input}} accepted");
    hello(c, "add_action", input_action(&dir, false)).unwrap();

    let out = c.call("run_action", json!({"name": "sign"}), None).unwrap();
    assert_eq!(out["exit_code"], json!(0), "{out}");
    let sha: String = sha2::Sha256::digest(&body).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(out["input_sha256"], json!(sha));
    let outs = out["outputs"].as_array().unwrap();
    assert_eq!(outs.len(), 1, "{out}");
    assert!(outs[0]["name"].as_str().unwrap().ends_with(".sig"));
    assert_eq!(B64.decode(outs[0]["b64"].as_str().unwrap()).unwrap(), body);
    assert!(std::fs::read_dir(home.join("staging")).unwrap().next().is_none(), "staging dir left behind");

    // a caller cannot pass a path: input is refused, and the stored file stays the only one used
    assert!(c.call("run_action", json!({"name": "sign", "path": "C:/Windows/win.ini"}), None).is_err());
    assert!(std::fs::read_dir(home.join("staging")).unwrap().next().is_none());
    // a missing input file is refused without running
    std::fs::remove_file(dir.join("in.txt")).unwrap();
    assert!(c.call("run_action", json!({"name": "sign"}), None).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn mint_signing_key_tauri_updater() {
    let mut svc = start("mint");
    let (c, key) = (&mut svc.c, &svc.key);
    let a = json!({"name": "UPD", "kind": "tauri-updater"});
    assert!(c.call("mint_signing_key", a.clone(), None).is_err(), "unauthenticated mint accepted");
    let auth = signed(c, key, "mint_signing_key", &a);
    let r = c.call("mint_signing_key", a.clone(), Some(auth)).unwrap();
    assert_eq!(r["result"].as_object().unwrap().len(), 1, "mint returned more than the pubkey");
    let pubkey = r["result"]["pubkey"].as_str().unwrap().to_string();
    let names: Vec<_> = c.call("list_secrets", json!({}), None).unwrap().as_array().unwrap().iter().map(|x| x["name"].as_str().unwrap().to_string()).collect();
    assert_eq!(names, ["UPD", "UPD_PASSWORD"]);
    assert_eq!(c.call("get_public_key", json!({"name": "UPD"}), None).unwrap()["pubkey"], json!(pubkey));
    let pk_text = String::from_utf8(B64.decode(&pubkey).unwrap()).unwrap();
    assert!(pk_text.starts_with("untrusted comment:"));
    let auth = signed(c, key, "mint_signing_key", &a);
    assert!(c.call("mint_signing_key", a, Some(auth)).is_err(), "second mint with the same name accepted");
    assert!(c.call("get_public_key", json!({"name": "NOPE"}), None).is_err());

    // a signature by the minted secret + password verifies under the pubkey (values read only inside the test)
    let reveal = |c: &mut Client, n: &str| {
        let a = json!({"name": n});
        let auth = signed(c, key, "reveal", &a);
        c.call("reveal", a, Some(auth)).unwrap()["result"].as_str().unwrap().to_string()
    };
    let (sk, pw) = (reveal(c, "UPD"), reveal(c, "UPD_PASSWORD"));
    assert!(pw.len() == 32 && pw.bytes().all(|b| b.is_ascii_alphanumeric()));
    let sk = minisign::SecretKeyBox::from_string(&String::from_utf8(B64.decode(&sk).unwrap()).unwrap()).unwrap().into_secret_key(Some(pw)).unwrap();
    let pk = minisign::PublicKeyBox::from_string(&pk_text).unwrap().into_public_key().unwrap();
    let data = b"release bytes";
    let sig = minisign::sign(None, &sk, &data[..], None, None).unwrap();
    minisign::verify(&pk, &sig, std::io::Cursor::new(&data[..]), true, false, false).unwrap();
    assert!(minisign::verify(&pk, &sig, std::io::Cursor::new(&b"other"[..]), true, false, false).is_err());
}

#[test]
fn import_proposal_lifecycle() {
    let mut svc = start("importprop");
    let c = &mut svc.c;
    let item = |to: &str| json!({"from": "OPENAI_API_KEY", "to": to, "kind": "api_key"});
    let ask = |items: Value, file: &str| json!({"file": file, "items": items, "reason": "move Studio keys"});
    // convention, duplicates, relative path, no items, unknown kind: refused, nothing stored
    for bad in [ask(json!([item("openai_key")]), r"C:\x\.env"), ask(json!([item("STUDIO_KEY"), item("STUDIO_KEY")]), r"C:\x\.env"),
                ask(json!([item("STUDIO_KEY")]), r"x\.env"), ask(json!([]), r"C:\x\.env"),
                ask(json!([{"from": "A", "to": "STUDIO_A", "kind": "nope"}]), r"C:\x\.env")] {
        assert!(c.call("import_propose", bad, None).is_err());
    }
    assert_eq!(c.call("import_proposals", json!({}), None).unwrap(), json!([]));
    // no secret values travel in a proposal: an extra field is not stored
    let mut with_value = item("STUDIO_OPENAI_API_KEY");
    with_value["value"] = json!("sk-should-not-be-kept");
    let r = c.call("import_propose", ask(json!([with_value]), r"C:\x\.env"), None).unwrap();
    let id = r["id"].as_str().unwrap().to_string();
    let l = c.call("import_proposals", json!({}), None).unwrap();
    assert_eq!(l[0]["items"], json!([item("STUDIO_OPENAI_API_KEY")]));
    assert_eq!(c.call("import_proposal_status", json!({"id": id}), None).unwrap(), json!({"status": "pending"}));
    c.call("import_proposal_finish", json!({"id": id, "imported": 1}), None).unwrap();
    assert_eq!(c.call("import_proposal_status", json!({"id": id}), None).unwrap(), json!({"status": "imported", "count": 1}));
    assert_eq!(c.call("import_proposals", json!({}), None).unwrap(), json!([]));
    // proposing never adds a secret: that is the app's approved `import`
    assert!(c.call("list_secrets", json!({}), None).unwrap().as_array().unwrap().is_empty());
    let r = c.call("import_propose", ask(json!([item("STUDIO_X")]), r"C:\x\.env"), None).unwrap();
    c.call("import_proposal_finish", json!({"id": r["id"], "imported": null}), None).unwrap();
    assert_eq!(c.call("import_proposal_status", json!({"id": r["id"]}), None).unwrap(), json!({"status": "denied"}));
    // SPEC 7.7 other file shapes: JSON Pointers, or `*` alone; one form per request
    let it = |from: &str, to: &str| json!({"from": from, "to": to, "kind": "api_key"});
    for ok in [json!([it("/google_oauth/client_secret", "STUDIO_G"), it("/a/0", "STUDIO_H")]), json!([it("*", "STUDIO_WHOLE")])] {
        c.call("import_propose", ask(ok, r"C:\x\creds.json"), None).unwrap();
    }
    for bad in [json!([it("*", "STUDIO_A"), it("*", "STUDIO_B")]), json!([it("OPENAI_API_KEY", "STUDIO_A"), it("/x", "STUDIO_B")]),
                json!([it("/x", "STUDIO_A"), it("*", "STUDIO_B")]), json!([it("/a\u{7}", "STUDIO_A")])] {
        assert!(c.call("import_propose", ask(bad, r"C:\x\creds.json"), None).is_err());
    }
}

#[test]
fn recovery_backup_and_restore() {
    let mut a = start("recovA");
    let mut b = start("recovB");
    let add = |s: &mut Svc, name: &str, value: &str| {
        let args = json!({"secret": {"name": name, "kind": "api_key", "value": value, "username": null, "url": null, "note": null}});
        let auth = signed(&mut s.c, &s.key, "add_secret", &args);
        s.c.call("add_secret", args, Some(auth)).unwrap();
    };
    let call = |s: &mut Svc, op: &str, args: Value| {
        let auth = signed(&mut s.c, &s.key, op, &args);
        s.c.call(op, args, Some(auth)).map(|r| r["result"].clone())
    };
    add(&mut a, "API", VALUE);
    add(&mut a, "SHARED", "value-from-a-1234");
    add(&mut b, "SHARED", "value-on-b-5678");

    assert!(a.c.call("recovery_create", json!({}), None).is_err(), "unsigned recovery_create accepted");
    let kit = call(&mut a, "recovery_create", json!({})).unwrap();
    let words = kit["words"].as_str().unwrap().to_string();
    assert_eq!(words.split(' ').count(), 24);
    assert!(a.c.call("backup_export", json!({}), None).is_err(), "export before confirm");
    assert!(a.c.call("recovery_confirm", json!({"kit_id": "00"}), None).is_err());
    a.c.call("recovery_confirm", json!({"kit_id": kit["kit_id"]}), None).unwrap();
    let st = a.c.call("status", json!({}), None).unwrap();
    assert_eq!(st["recovery"]["kit_id"], kit["kit_id"]);
    assert!(st["generation"].as_u64().unwrap() >= 2);
    let exp = a.c.call("backup_export", json!({}), None).unwrap();
    assert_eq!(exp["kit_id"], kit["kit_id"]);
    let backup1 = exp["backup"].clone();
    for (what, text) in [("export", exp.to_string().into_bytes()), ("history", std::fs::read(a.home.join("history.jsonl")).unwrap()),
                         ("recovery.dpapi", std::fs::read(a.home.join("recovery.dpapi")).unwrap())] {
        for needle in [VALUE, words.as_str()] {
            assert!(!text.windows(needle.len()).any(|w| w == needle.as_bytes()), "{what} leaks");
        }
    }

    // a fresh service restores (signed), never overwriting, and adopts the words
    assert!(b.c.call("restore", json!({"backup": backup1, "words": words}), None).is_err(), "unsigned restore accepted");
    let r = call(&mut b, "restore", json!({"backup": backup1, "words": words})).unwrap();
    assert_eq!(r, json!({"added_secrets": 1, "added_actions": 0, "skipped": ["SHARED"]}));
    assert_eq!(call(&mut b, "reveal", json!({"name": "API"})).unwrap(), json!(VALUE));
    assert_eq!(call(&mut b, "reveal", json!({"name": "SHARED"})).unwrap(), json!("value-on-b-5678"));
    assert!(!b.c.call("status", json!({}), None).unwrap()["recovery"].is_null());
    let backup_b = b.c.call("backup_export", json!({}), None).unwrap()["backup"].clone();
    assert_ne!(backup_b["kit_id"], backup1["kit_id"]);
    let r = call(&mut a, "restore", json!({"backup": backup_b, "words": words})).unwrap();
    assert_eq!(r["added_secrets"], json!(0));
    let wrong = call(&mut a, "restore", json!({"backup": backup_b, "words": "abandon ".repeat(24)})).unwrap_err();
    assert!(!wrong.contains(VALUE));

    // a new kit: its backups do not open with the old words; the old file still does
    let kit2 = call(&mut a, "recovery_create", json!({})).unwrap();
    a.c.call("recovery_confirm", json!({"kit_id": kit2["kit_id"]}), None).unwrap();
    let backup2 = a.c.call("backup_export", json!({}), None).unwrap()["backup"].clone();
    assert_eq!(call(&mut b, "restore", json!({"backup": backup2, "words": words})).unwrap_err(), "these words do not open this backup");
    call(&mut b, "restore", json!({"backup": backup1, "words": words})).unwrap();
    call(&mut b, "restore", json!({"backup": backup2, "words": kit2["words"]})).unwrap();
}

#[test]
fn action_proposal_lifecycle() {
    let mut svc = start("propose");
    let (c, key, home) = (&mut svc.c, &svc.key, svc.home.clone());
    let auth = signed(c, key, "add_secret", &secret_args());
    c.call("add_secret", secret_args(), Some(auth)).unwrap();
    let def = |base: &str| json!({"name": "who", "description": "echo", "ask_phone": false, "run_as_user": false, "kind": {"type": "http", "method": "GET",
        "base_url": base, "header": "Authorization", "template": "Bearer {secret}", "secret": "API", "allow_body": false, "return_fields": ["/login"]}});

    // invalid -> the same error add_action gives, and nothing stored
    for bad in [def("http://example.com"), json!({"name": "c", "description": "", "kind": {"type": "command", "program": "cmd", "args": [], "cwd": home.to_str().unwrap(), "env": {}}})] {
        let a = json!({"action": bad});
        let auth = signed(c, key, "add_action", &a);
        let want = c.call("add_action", a, Some(auth)).unwrap_err();
        assert_eq!(c.call("action_propose", json!({"action": bad, "reason": "r"}), None).unwrap_err(), want);
    }
    assert_eq!(c.call("action_proposals", json!({}), None).unwrap(), json!([]));
    assert!(c.call("action_propose", json!({"action": def("https://a.example"), "reason": "x".repeat(301)}), None).is_err());

    // valid -> pending, never added; the same name replaces the older proposal
    let old = c.call("action_propose", json!({"action": def("https://old.example"), "reason": "first"}), None).unwrap();
    let r = c.call("action_propose", json!({"action": def("https://api.example"), "reason": "need the login"}), None).unwrap();
    assert_eq!(r["status"], json!("pending"));
    let id = r["id"].as_str().unwrap().to_string();
    assert_eq!(id.len(), 32);
    assert_eq!(c.call("list_actions", json!({}), None).unwrap(), json!([]));
    let list = c.call("action_proposals", json!({}), None).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["action"], def("https://api.example"));
    assert!(list[0]["requester"].as_str().unwrap().contains("(pid "));
    assert!(!list.to_string().contains(VALUE) && !std::fs::read_to_string(home.join("proposals.json")).unwrap().contains(VALUE));
    assert_eq!(c.call("action_proposal_status", json!({"id": old["id"]}), None).unwrap()["status"], json!("expired"));
    assert_eq!(c.call("action_proposal_status", json!({"id": id}), None).unwrap()["status"], json!("pending"));

    // Hello-signed add_action of the identical definition -> added, also after the app dismisses it
    let a = json!({"action": def("https://api.example")});
    let auth = signed(c, key, "add_action", &a);
    c.call("add_action", a, Some(auth)).unwrap();
    assert_eq!(c.call("action_proposal_status", json!({"id": id}), None).unwrap()["status"], json!("added"));
    c.call("action_proposal_dismiss", json!({"id": id}), None).unwrap();
    assert_eq!(c.call("action_proposal_status", json!({"id": id}), None).unwrap()["status"], json!("added"));

    // dismissed without adding -> denied
    let r = c.call("action_propose", json!({"action": def("https://other.example"), "reason": "r"}), None).unwrap();
    c.call("action_proposal_dismiss", json!({"id": r["id"]}), None).unwrap();
    assert_eq!(c.call("action_proposal_status", json!({"id": r["id"]}), None).unwrap()["status"], json!("denied"));
    assert_eq!(c.call("action_proposals", json!({}), None).unwrap(), json!([]));
    assert!(!home.join("staging").read_dir().map_or(false, |mut d| d.next().is_some()), "dry-run copy left behind");
}

#[test]
fn request_context_and_history() {
    let mut svc = start("history");
    let (c, key, pipe, home) = (&mut svc.c, &svc.key, svc.pipe.clone(), svc.home.clone());
    let machine = c.call("status", json!({}), None).unwrap()["machine"].as_str().unwrap().to_string();
    assert!(!machine.is_empty());

    // args_hash independence: signed without `client`, sent with it
    let auth = signed(c, key, "add_secret", &secret_args());
    call_as(&pipe, "Fix login bug", "add_secret", secret_args(), Some(auth)).unwrap();
    let e = &history(c)[0];
    assert!(e["op"] == "add_secret" && e["via"] == "hello" && e["outcome"] == "done" && e["target"] == "API" && e["machine"] == machine.as_str());
    assert!(e["session"] == "Fix login bug" && e["label"] == "Add secret" && e["requester"].as_str().unwrap().contains("(pid "));

    // a stored proposal: session in the list, one `asked` line
    let action = json!({"name": "who", "description": "", "ask_phone": false, "kind": {"type": "http", "method": "GET",
        "base_url": "http://127.0.0.1:9", "header": "Authorization", "template": "Bearer {secret}", "secret": "API", "allow_body": false, "return_fields": []}});
    call_as(&pipe, "Fix login bug", "action_propose", json!({"action": action, "reason": "r"}), None).unwrap();
    let l = c.call("action_proposals", json!({}), None).unwrap();
    assert!(l[0]["session"] == "Fix login bug" && l[0]["at"].is_u64());
    let asked: Vec<_> = history(c).into_iter().filter(|e| e["outcome"] == "asked").collect();
    assert!(asked.len() == 1 && asked[0]["label"] == "Suggest action" && asked[0]["target"] == "who" && asked[0]["via"] == "none");

    // unsigned remove -> refused/none; control characters cleaned, 200 chars clipped to 80
    let long = format!("\u{202E}a\tb\u{200B}{}", "x".repeat(200));
    assert!(call_as(&pipe, &long, "remove_secret", json!({"name": "API"}), None).is_err());
    let e = &history(c)[0];
    assert!(e["op"] == "remove_secret" && e["outcome"] == "refused" && e["via"] == "none");
    assert_eq!(e["session"], json!(format!("ab{}", "x".repeat(78))));

    // run_action is logged, without its path
    let a = json!({"action": action});
    let auth = signed(c, key, "add_action", &a);
    c.call("add_action", a, Some(auth)).unwrap();
    let _ = c.call("run_action", json!({"name": "who", "path": "/secret-path"}), None);
    let e = &history(c)[0];
    assert!(e["op"] == "run_action" && e["target"] == "who" && e["via"] == "none" && e.get("session").is_none());

    // newest first and limit
    let l = c.call("history", json!({"limit": 2}), None).unwrap();
    assert_eq!(l.as_array().unwrap().len(), 2);
    assert!(l[0]["op"] == "run_action" && l[1]["op"] == "add_action");
    let text = std::fs::read_to_string(home.join("history.jsonl")).unwrap();
    assert!(!text.contains(VALUE) && !text.contains("secret-path"));
}

#[test]
fn transfer_to_a_new_computer() {
    let mut a = start("xferA");
    let mut b = start("xferB");
    let call = |s: &mut Svc, op: &str, args: Value| {
        let auth = signed(&mut s.c, &s.key, op, &args);
        s.c.call(op, args, Some(auth)).map(|r| r["result"].clone())
    };
    let add = |s: &mut Svc, name: &str, value: &str| {
        call(s, "add_secret", json!({"secret": {"name": name, "kind": "api_key", "value": value, "username": null, "url": null, "note": null}})).unwrap();
    };
    add(&mut a, "API", VALUE);
    add(&mut a, "SHARED", "value-from-a-1234");
    add(&mut b, "SHARED", "value-on-b-5678");

    let begin = b.c.call("transfer_begin", json!({}), None).unwrap();
    let (code, msg_a) = (begin["code"].as_str().unwrap().to_string(), begin["msg_a"].clone());
    assert!(code.len() == 9 && code.as_bytes()[4] == b' ');
    let send = json!({"msg_a": msg_a, "code": code, "to_name": "NEW-PC", "salt": "ab".repeat(32)});
    assert!(a.c.call("transfer_send", send.clone(), None).is_err(), "unsigned transfer_send accepted");
    let sealed = call(&mut a, "transfer_send", send.clone()).unwrap();
    assert!(!sealed.to_string().contains(VALUE));
    assert!(b.c.call("transfer_finish", sealed.clone(), None).is_err(), "unsigned transfer_finish accepted");
    let r = call(&mut b, "transfer_finish", sealed.clone()).unwrap();
    let machine = a.c.call("status", json!({}), None).unwrap()["machine"].clone();
    assert_eq!(r, json!({"added_secrets": 1, "added_actions": 0, "skipped": ["SHARED"], "from_name": machine}));
    assert_eq!(call(&mut b, "reveal", json!({"name": "API"})).unwrap(), json!(VALUE));
    assert_eq!(call(&mut b, "reveal", json!({"name": "SHARED"})).unwrap(), json!("value-on-b-5678"));
    // single use
    assert!(call(&mut b, "transfer_finish", sealed).unwrap_err().contains("expired"));
    let h = std::fs::read(b.home.join("history.jsonl")).unwrap();
    assert!(!h.windows(VALUE.len()).any(|w| w == VALUE.as_bytes()));

    // a wrong code fails and uses up the attempt
    let begin = b.c.call("transfer_begin", json!({}), None).unwrap();
    let right = begin["code"].as_str().unwrap().replace(' ', "");
    let wrong = format!("{:08}", (right.parse::<u32>().unwrap() + 1) % 100_000_000);
    let bad = call(&mut a, "transfer_send", json!({"msg_a": begin["msg_a"], "code": wrong, "to_name": "NEW-PC", "salt": "ab".repeat(32)})).unwrap();
    assert_eq!(call(&mut b, "transfer_finish", bad).unwrap_err(), "The code did not match, or the copy was damaged. Start again.");
    let late = call(&mut a, "transfer_send", json!({"msg_a": begin["msg_a"], "code": right, "to_name": "NEW-PC", "salt": "ab".repeat(32)})).unwrap();
    assert!(call(&mut b, "transfer_finish", late).unwrap_err().contains("expired"));

    // abort clears the pending side
    let begin = b.c.call("transfer_begin", json!({}), None).unwrap();
    b.c.call("transfer_abort", json!({}), None).unwrap();
    let s = call(&mut a, "transfer_send", json!({"msg_a": begin["msg_a"], "code": begin["code"], "to_name": "NEW-PC", "salt": "ab".repeat(32)})).unwrap();
    assert!(call(&mut b, "transfer_finish", s).unwrap_err().contains("expired"));
}

/// SPEC 7.9: a run-as-user action is handed to the app's connection with the value, and the answer is scrubbed.
#[test]
fn run_as_user_hands_job_to_app() {
    let mut svc = start("asuser");
    let (c, key, pipe) = (&mut svc.c, &svc.key, svc.pipe.clone());
    let hello = |c: &mut Client, op: &str, a: Value| {
        let auth = signed(c, key, op, &a);
        c.call(op, a, Some(auth))
    };
    hello(c, "add_secret", secret_args()).unwrap();
    let action = json!({"action": {"name": "me", "description": "", "ask_phone": false, "run_as_user": true, "kind": {"type": "command",
        "program": "py", "args": [], "cwd": r"C:\", "env": {"K": "API"}, "input_file": null}}});
    hello(c, "add_action", action).unwrap();
    // no app waiting: refused after the pickup window, never run by the service
    assert_eq!(c.call("run_action", json!({"name": "me"}), None).unwrap_err(), "this action runs as you: open Plexar Vault and try again");
    // the app: take the job on its own connection and echo the value back
    let app = std::thread::spawn(move || {
        let mut a = connect(&pipe);
        let j = a.call("user_job_wait", json!({}), None).unwrap();
        assert_eq!(j["job"]["env"]["K"], json!(VALUE));
        a.call("user_job_done", json!({"id": j["id"], "exit_code": 0, "stdout": format!("got {VALUE}"), "stderr": ""}), None).unwrap();
    });
    let out = c.call("run_action", json!({"name": "me"}), None).unwrap();
    app.join().unwrap();
    assert_eq!(out["exit_code"], json!(0));
    let s = out["stdout"].as_str().unwrap();
    assert!(s.starts_with("got ") && !s.contains(VALUE), "{s}");
}

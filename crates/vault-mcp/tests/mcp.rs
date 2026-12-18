#![cfg(windows)]
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::EncodePublicKey;
use rsa::rand_core::OsRng;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use sha2::Sha256;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use vault_ipc::{approval_message, Auth, Client};

const VALUE: &str = "sk-e2e-Zq8Wv3Lp0Tn5";

struct Svc {
    child: std::process::Child,
    home: std::path::PathBuf,
    pipe: String,
}
impl Drop for Svc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// Starts pvault-service --console on a temp home and unique pipe, seeded with secret API and HTTP action `who`.
fn start(tag: &str) -> Svc {
    // debug-build clients skip the service-identity check only when PVAULT_PIPE is set
    unsafe { std::env::set_var("PVAULT_PIPE", "test") };
    // CARGO_BIN_EXE_* does not cross crates: build the service and use its path.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert!(Command::new(std::env::var("CARGO").unwrap_or("cargo".into())).args(["build", "-q", "-p", "vault-service"]).current_dir(&root).status().unwrap().success());
    let exe = root.join("target/debug/pvault-service.exe");
    let home = std::env::temp_dir().join(format!("pvault-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let pk = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    std::fs::write(home.join("hello.pub"), B64.encode(pk.to_public_key().to_public_key_der().unwrap().as_bytes())).unwrap();
    let key = SigningKey::<Sha256>::new(pk);
    let pipe = format!(r"\\.\pipe\pvault-{tag}-{}", std::process::id());
    let child = Command::new(exe).args(["--console", "--home", home.to_str().unwrap(), "--pipe", &pipe]).spawn().unwrap();
    let svc = Svc { child, home, pipe };
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut c = loop {
        match Client::connect(&svc.pipe) {
            Ok(c) => break c,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    let sign = |c: &mut Client, op: &str, args: &Value| {
        let nonce = c.call("challenge", json!({}), None).unwrap()["nonce"].as_str().unwrap().to_string();
        let signature = B64.encode(key.sign(approval_message(&nonce, op, args).as_bytes()).to_bytes());
        Auth::Signed { nonce, signature }
    };
    let secret = json!({"secret": {"name": "API", "kind": "api_key", "value": VALUE, "username": null, "url": null, "note": null}});
    let auth = sign(&mut c, "add_secret", &secret);
    c.call("add_secret", secret, Some(auth)).unwrap();
    let port = echo_server();
    let action = json!({"action": {"name": "who", "description": "echo", "kind": {"type": "http", "method": "GET",
        "base_url": format!("http://127.0.0.1:{port}"), "header": "Authorization", "template": "Bearer {secret}",
        "secret": "API", "allow_body": false, "return_fields": ["/login", "/auth"]}}});
    let auth = sign(&mut c, "add_action", &action);
    c.call("add_action", action, Some(auth)).unwrap();
    svc
}

/// One-shot HTTP server that reflects the Authorization header (the secret) in its JSON body.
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

fn rpc(w: &mut impl Write, r: &mut impl BufRead, msg: Value) -> String {
    writeln!(w, "{msg}").unwrap();
    w.flush().unwrap();
    let mut l = String::new();
    r.read_line(&mut l).unwrap();
    l
}

fn spawn_mcp(pipe: &str) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_pvault-mcp")).env("PVAULT_PIPE", pipe).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap()
}

fn call(w: &mut impl Write, r: &mut impl BufRead, id: u64, name: &str, args: Value) -> String {
    rpc(w, r, json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name, "arguments": args}}))
}

#[test]
fn mcp_round_trip_via_service() {
    let svc = start("mcp");
    let mut p = spawn_mcp(&svc.pipe);
    let (mut w, mut r) = (p.stdin.take().unwrap(), BufReader::new(p.stdout.take().unwrap()));
    let mut all = String::new();

    let l = rpc(&mut w, &mut r, json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}));
    assert_eq!(serde_json::from_str::<Value>(&l).unwrap()["result"]["protocolVersion"], "2025-06-18");
    all += &l;
    let l = rpc(&mut w, &mut r, json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let names: Vec<String> = serde_json::from_str::<Value>(&l).unwrap()["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().into()).collect();
    assert_eq!(names, ["list_secrets", "list_actions", "get_public_key", "run_action", "propose_action", "proposal_status", "propose_import", "import_status"]);
    all += &l;

    let l = call(&mut w, &mut r, 3, "list_secrets", json!({}));
    let v: Value = serde_json::from_str(&l).unwrap();
    assert_eq!(v["result"]["isError"], false);
    assert!(v["result"]["content"][0]["text"].as_str().unwrap().contains("\"API\""));
    all += &l;
    all += &call(&mut w, &mut r, 4, "list_actions", json!({}));

    let l = call(&mut w, &mut r, 5, "run_action", json!({"name": "who", "path": "/me"}));
    let v: Value = serde_json::from_str(&l).unwrap();
    assert_eq!(v["result"]["isError"], false);
    let out: Value = serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(out["status"], 200);
    assert!(out["stdout"].as_str().unwrap().contains("[pvault:masked]")); // reflected secret masked by the service
    all += &l;

    assert!(!all.contains(VALUE), "secret reached MCP output");
    let _ = p.kill();
}

#[test]
fn mcp_reports_service_not_running() {
    let mut p = spawn_mcp(r"\\.\pipe\pvault-mcp-absent");
    let (mut w, mut r) = (p.stdin.take().unwrap(), BufReader::new(p.stdout.take().unwrap()));
    let v: Value = serde_json::from_str(&call(&mut w, &mut r, 1, "list_secrets", json!({}))).unwrap();
    assert_eq!(v["result"]["isError"], true);
    assert_eq!(v["result"]["content"][0]["text"], "Plexar Vault service is not running");
    let _ = p.kill();
}

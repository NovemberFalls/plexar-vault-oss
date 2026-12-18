#![cfg(windows)]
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

fn pv(pipe: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pvault")).args(args).env("PVAULT_PIPE", pipe).stdin(Stdio::null()).output().unwrap()
}

fn text(o: &std::process::Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn cli_via_service() {
    let svc = start("cli");
    let o = pv(&svc.pipe, &["list"]);
    assert!(o.status.success());
    assert!(text(&o).starts_with("API\tapi_key"));
    let o = pv(&svc.pipe, &["action", "list"]);
    assert!(o.status.success() && text(&o).starts_with("who\thttp\tGET http://127.0.0.1:"));
    let o = pv(&svc.pipe, &["action", "run", "who", "--path", "/me"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("[pvault:masked]")); // reflected secret masked by the service
    assert!(!text(&o).contains(VALUE), "secret reached CLI output");
    // removed commands
    for cmd in ["add", "import"] {
        let o = pv(&svc.pipe, &[cmd, "X"]);
        assert!(!o.status.success() && text(&o).contains("unrecognized subcommand"), "{cmd}: {}", text(&o));
    }
    let help = text(&pv(&svc.pipe, &["--help"]));
    assert!(help.contains("desktop app") && !help.contains("import"));
}

#[test]
fn cli_reports_service_not_running() {
    for args in [&["list"][..], &["action", "list"], &["action", "run", "who"]] {
        let o = pv(r"\\.\pipe\pvault-cli-absent", args);
        assert_eq!(o.status.code(), Some(2));
        assert!(text(&o).contains("Plexar Vault service is not running"));
    }
}

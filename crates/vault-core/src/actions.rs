//! Pre-set actions (SPEC §6): the user fixes the code/destination; the agent supplies only `ActionInput`.
use crate::scrub::Scrubber;
use crate::{valid_name, Error, Result, Vault};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::time::Duration;
use url::Url;

pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_LIMIT: u64 = 256 * 1024;
const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum ActionKind {
    /// `env` maps VAR -> secret NAME (never a value).
    /// `input_file` (SPEC 7.4): a fixed absolute path; the service runs the command on a private copy, `{input}` in args.
    Command {
        program: String,
        args: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_file: Option<String>,
    },
    /// `secret` is a secret NAME; `template` contains `{secret}` exactly once.
    /// `return_fields`: JSON Pointers into the response; only these are returned, never the raw body (SPEC §7.1).
    Http {
        method: String,
        base_url: String,
        header: String,
        template: String,
        secret: String,
        allow_body: bool,
        #[serde(default)]
        return_fields: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    pub name: String,
    pub description: String,
    pub kind: ActionKind,
    /// run_action waits for a phone approval (SPEC 9.12); absent in older files.
    #[serde(default)]
    pub ask_phone: bool,
    /// Command only: the desktop app runs it as the signed-in user, not the service account (SPEC 7.9).
    #[serde(default)]
    pub run_as_user: bool,
}

/// A command handed to the desktop app to run as the signed-in user (SPEC 7.9). `env` holds secret values.
#[derive(Clone, Serialize, Deserialize)]
pub struct UserJob {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
}

impl std::fmt::Debug for UserJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserJob").field("program", &self.program).field("args", &self.args).field("cwd", &self.cwd).field("env", &self.env.keys().collect::<Vec<_>>()).finish()
    }
}

/// Same shape as `Action`; `ActionKind` holds secret names only, never values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionInfo {
    pub name: String,
    pub description: String,
    pub kind: ActionKind,
    /// run_action waits for a phone approval (SPEC 9.12); absent in older files.
    #[serde(default)]
    pub ask_phone: bool,
    #[serde(default)]
    pub run_as_user: bool,
}

/// The only agent-controlled data.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionInput {
    pub path: Option<String>,
    pub query: Option<String>,
    pub body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionOutput {
    pub exit_code: Option<i32>,
    pub status: Option<u16>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

fn base_ok(base: &str, debug: bool) -> bool {
    let Ok(u) = Url::parse(base) else { return false };
    let local = matches!(u.host_str(), Some("127.0.0.1" | "localhost"));
    u.username().is_empty() && u.password().is_none() && u.query().is_none() && u.fragment().is_none()
        && (u.scheme() == "https" || (u.scheme() == "http" && local && debug))
}

/// Minimum secret length an action may use.
pub const MIN_ACTION_SECRET: usize = 8;

impl Action {
    pub(crate) fn validate(&self, vault: &Vault) -> Result<()> {
        if !valid_name(&self.name) {
            return Err(Error::BadName);
        }
        // Short values cannot be masked reliably (the scrubber skips them), so they may not be used by an action.
        let known = |n: &String| match vault.get(n) {
            None => Err(Error::UnknownSecret(n.clone())),
            Some(s) if s.value.chars().count() < MIN_ACTION_SECRET => Err(Error::InvalidAction("secret is too short to protect (min 8 characters)")),
            Some(_) => Ok(()),
        };
        match (&self.kind, self.run_as_user) {
            (ActionKind::Http { .. }, true) => return Err(Error::InvalidAction("only command actions can run as you")),
            (ActionKind::Command { input_file: Some(_), .. }, true) => return Err(Error::InvalidAction("an action with an input file cannot run as you")),
            _ => {}
        }
        match &self.kind {
            ActionKind::Command { program, env, cwd, args, input_file } => {
                if program.trim().is_empty() {
                    return Err(Error::InvalidAction("program is empty"));
                }
                if let Some(f) = input_file {
                    if !std::path::Path::new(f).is_absolute() {
                        return Err(Error::InvalidAction("input file must be an absolute path"));
                    }
                    if !args.iter().any(|a| a.contains("{input}")) {
                        return Err(Error::InvalidAction("an argument must contain {input} when an input file is set"));
                    }
                }
                // Review R1 #1: without a fixed absolute folder the command runs in the agent's workspace,
                // where the agent can edit config (package.json scripts, Makefile) to exfiltrate the secret.
                if !cwd.as_deref().is_some_and(|c| std::path::Path::new(c).is_absolute()) {
                    return Err(Error::InvalidAction("working folder must be an absolute path the agent cannot edit"));
                }
                env.values().try_for_each(known)
            }
            ActionKind::Http { method, base_url, template, secret, return_fields, .. } => {
                if return_fields.len() > 16 || return_fields.iter().any(|f| !f.starts_with('/')) {
                    return Err(Error::InvalidAction("return_fields must be at most 16 JSON Pointers starting with /"));
                }
                if !METHODS.contains(&method.as_str()) {
                    return Err(Error::InvalidAction("method must be GET, POST, PUT, PATCH or DELETE"));
                }
                if !base_ok(base_url, cfg!(debug_assertions)) {
                    return Err(Error::InvalidAction("base_url must be https"));
                }
                if template.matches("{secret}").count() != 1 {
                    return Err(Error::InvalidAction("template must contain {secret} exactly once"));
                }
                known(secret)
            }
        }
    }
}

fn path_ok(p: &str) -> bool {
    let bad = |s: &str| s.contains("..") || s.contains("//") || s.contains('\\') || s.contains('@') || s.contains(':');
    let Ok(dec) = percent_decode_str(p).decode_utf8() else { return false };
    // ASCII only: rules out unicode look-alike dots/slashes; '?' and '#' would move the query/fragment.
    p.starts_with('/') && p.bytes().all(|b| b.is_ascii_graphic() && b != b'?' && b != b'#') && !bad(p) && !bad(&dec)
}

/// base_url + path + ?query, confined to base_url's origin and path prefix.
fn build_url(base: &str, path: Option<&str>, query: Option<&str>) -> Result<Url> {
    let b = Url::parse(base).map_err(|_| Error::InvalidAction("base_url"))?;
    let path = path.unwrap_or("");
    if !path.is_empty() && !path_ok(path) {
        return Err(Error::BadInput("path"));
    }
    if query.is_some_and(|q| q.contains('#')) {
        return Err(Error::BadInput("query"));
    }
    let mut s = format!("{}{}", base.trim_end_matches('/'), path);
    if let Some(q) = query {
        s.push('?');
        s.push_str(q);
    }
    let u = Url::parse(&s).map_err(|_| Error::BadInput("path"))?;
    let prefix = b.path().trim_end_matches('/');
    let under = u.path() == prefix || u.path().starts_with(&format!("{prefix}/"));
    if u.scheme() != b.scheme() || u.host() != b.host() || u.port_or_known_default() != b.port_or_known_default() || !under {
        return Err(Error::BadInput("path escapes base_url"));
    }
    Ok(u)
}

/// Decodes `&amp; &lt; &gt; &quot; &#39; &apos; &#NNN; &#xHH;` (at most 16 digits); anything else is kept as is.
fn html_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let ent = rest[1..].find(';').filter(|&j| j <= 18).map(|j| &rest[1..=j]);
        let ch = ent.and_then(|e| match e {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => {
                let n = e.strip_prefix('#')?;
                let code = match n.strip_prefix(['x', 'X']) {
                    Some(h) if h.len() <= 16 => u32::from_str_radix(h, 16).ok()?,
                    None if n.len() <= 16 => n.parse().ok()?,
                    _ => return None,
                };
                char::from_u32(code)
            }
        });
        match (ch, ent) {
            (Some(c), Some(e)) => {
                out.push(c);
                rest = &rest[e.len() + 2..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Decodes `\uXXXX` and `\xXX`; anything else is kept as is.
fn backslash_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let n = match rest.as_bytes().get(1) {
            Some(b'u') => 4,
            Some(b'x') => 2,
            _ => 0,
        };
        let c = rest.get(2..2 + n).filter(|_| n > 0).and_then(|h| u32::from_str_radix(h, 16).ok()).and_then(char::from_u32);
        match c {
            Some(c) => {
                out.push(c);
                rest = &rest[2 + n..];
            }
            None => {
                out.push('\\');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Repeatedly undoes entity, percent and backslash escapes (max 4 rounds), then lowercase ascii alphanumerics only.
fn norm(s: &str) -> String {
    let mut cur = s.to_string();
    for _ in 0..4 {
        let next = backslash_decode(&percent_decode_str(&html_decode(&cur)).decode_utf8_lossy());
        if next == cur {
            break;
        }
        cur = next;
    }
    cur.to_lowercase().chars().filter(char::is_ascii_alphanumeric).collect()
}

/// Normalised forms of a secret to look for: itself, reversed, hex, and base64 (std + url) cores at all 3 byte offsets.
fn secret_forms(secret: &str, n: &str) -> Vec<String> {
    use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine};
    let mut forms = vec![n.to_string(), n.chars().rev().collect(), secret.bytes().map(|b| format!("{b:02x}")).collect()];
    for k in 0..3usize {
        let mut buf = vec![0u8; k];
        buf.extend_from_slice(secret.as_bytes());
        for enc in [STANDARD.encode(&buf), URL_SAFE_NO_PAD.encode(&buf)] {
            // drop the first group (mixes prefix bytes) and the last (mixes whatever follows)
            let start = if k == 0 { 0 } else { 4 };
            let end = (buf.len() / 3) * 4;
            if end > start {
                forms.push(norm(&enc[start..end]));
            }
        }
    }
    forms
}

/// True if `value` leaks any secret (>= 8 chars): any 8-char window of a normalised form, or the raw secret
/// when its normalised form is shorter than 8 (punctuation-heavy secrets would otherwise match everything).
fn leaks(value: &str, secrets: &[&str]) -> bool {
    let v = norm(value);
    secrets.iter().filter(|s| s.chars().count() >= MIN_ACTION_SECRET).any(|s| {
        let n = norm(s);
        if n.len() < 8 {
            return value.contains(*s);
        }
        secret_forms(s, &n).iter().any(|f| f.as_bytes().windows(8).any(|w| v.contains(std::str::from_utf8(w).unwrap_or("\0"))))
    })
}

/// `{pointer: value}` for each pointer present in a JSON body; "" when none or not JSON. Leaking values are masked,
/// and all of them are when their concatenation leaks (a secret split across fields).
fn pick_fields(body: &[u8], fields: &[String], secrets: &[&str]) -> String {
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) else { return String::new() };
    let mut out = serde_json::Map::new();
    let mut all = String::new();
    for f in fields {
        if let Some(v) = json.pointer(f) {
            let text = v.as_str().map_or_else(|| v.to_string(), str::to_string);
            all.push_str(&text);
            out.insert(f.clone(), if leaks(&text, secrets) { "[pvault:masked]".into() } else { v.clone() });
        }
    }
    if leaks(&all, secrets) {
        out.values_mut().for_each(|v| *v = "[pvault:masked]".into());
    }
    if out.is_empty() { String::new() } else { serde_json::Value::Object(out).to_string() }
}

pub fn run_action(vault: &Vault, name: &str, input: ActionInput) -> Result<ActionOutput> {
    run_action_staged(vault, name, input, None)
}

/// `staged`: the service's private copy of the action's input_file; it replaces `{input}` in the args.
pub fn run_action_staged(vault: &Vault, name: &str, input: ActionInput, staged: Option<&std::path::Path>) -> Result<ActionOutput> {
    run_action_with(vault, name, input, staged, &|_| Err(Error::RunAsUser("this action runs as you: open Plexar Vault and try again".into())))
}

/// Like `run_action_staged`; a `run_as_user` action goes to `as_user` (the service hands it to the app) instead of
/// starting here. Its output is scrubbed again here, so a careless runner cannot leak a value.
pub fn run_action_with(vault: &Vault, name: &str, input: ActionInput, staged: Option<&std::path::Path>, as_user: &dyn Fn(UserJob) -> Result<crate::run::RunOutput>) -> Result<ActionOutput> {
    let a = vault.action(name).ok_or_else(|| Error::UnknownAction(name.into()))?;
    let scrubber = Scrubber::new(&vault.values());
    let value = |n: &str| vault.get(n).map(|s| s.value.clone()).ok_or_else(|| Error::UnknownSecret(n.into()));
    match &a.kind {
        ActionKind::Command { program, args, cwd, env, input_file } => {
            if input != ActionInput::default() {
                return Err(Error::BadInput("command actions take no input"));
            }
            let args: Vec<String> = match (input_file, staged) {
                (None, _) => args.clone(),
                (Some(_), Some(p)) => args.iter().map(|a| a.replace("{input}", &p.to_string_lossy())).collect(),
                (Some(_), None) => return Err(Error::InvalidAction("input file was not staged")),
            };
            let env = env.iter().map(|(k, n)| Ok((k.clone(), value(n)?))).collect::<Result<BTreeMap<_, _>>>()?;
            let o = if a.run_as_user {
                as_user(UserJob { program: program.clone(), args, cwd: cwd.clone(), env })?
            } else {
                crate::run::run(program, &args, cwd.as_deref(), &env, &scrubber, COMMAND_TIMEOUT)?
            };
            Ok(ActionOutput {
                exit_code: o.exit_code,
                status: None,
                stdout: scrubber.scrub_all(&String::from_utf8_lossy(&o.stdout)),
                stderr: scrubber.scrub_all(&String::from_utf8_lossy(&o.stderr)),
                truncated: false,
            })
        }
        ActionKind::Http { method, base_url, header, template, secret, allow_body, return_fields } => {
            if input.body.is_some() && !allow_body {
                return Err(Error::BadInput("this action takes no body"));
            }
            let url = build_url(base_url, input.path.as_deref(), input.query.as_deref())?;
            let agent = ureq::AgentBuilder::new().redirects(0).timeout(HTTP_TIMEOUT).build();
            let req = agent.request_url(method, &url).set(header, &template.replace("{secret}", &value(secret)?));
            let res = match input.body {
                Some(b) => req.send_string(&b),
                None => req.call(),
            };
            let resp = match res {
                Ok(r) | Err(ureq::Error::Status(_, r)) => r,
                Err(ureq::Error::Transport(t)) => return Err(Error::Http(t.kind().to_string())),
            };
            let status = resp.status();
            let mut raw = Vec::new();
            resp.into_reader().take(BODY_LIMIT + 1).read_to_end(&mut raw)?;
            let truncated = raw.len() as u64 > BODY_LIMIT;
            raw.truncate(BODY_LIMIT as usize);
            // the raw body never leaves (SPEC §7.1); a truncated body fails to parse, so yields no fields
            let fields = pick_fields(&raw, return_fields, &vault.values());
            Ok(ActionOutput { exit_code: None, status: Some(status), stdout: scrubber.scrub_all(&fields), stderr: String::new(), truncated })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::{secret, tmpdir};
    use crate::scrub::StreamScrubber;
    use crate::StaticKey;
    use std::io::Write;
    use std::net::TcpListener;

    const BASE: &str = "https://api.example.com/v1";

    #[test]
    fn url_confinement() {
        let ok = |p: &str| build_url(BASE, Some(p), None).map(|u| u.to_string());
        assert_eq!(ok("/users/1").unwrap(), "https://api.example.com/v1/users/1");
        assert_eq!(build_url(BASE, None, Some("a=1&b=2")).unwrap().as_str(), "https://api.example.com/v1?a=1&b=2");
        assert_eq!(build_url("https://API.Example.com/v1/", Some("/x"), None).unwrap().as_str(), "https://api.example.com/v1/x");
        for bad in [
            "/../x", "/a/../../x", "/%2e%2e/x", "/%2E%2E/x", "/.%2e/x", "//evil.com", "/%2f/evil.com", "/@evil.com", "/%40evil.com",
            "\\evil", "/\\evil", "/%5cevil", "http://evil", "/http://evil", "x", "/a?b", "/a#b", "/\u{2025}/x", "/\u{ff0e}\u{ff0e}/x",
            "/a b", "/.\u{2e}/x",
        ] {
            assert!(matches!(build_url(BASE, Some(bad), None), Err(Error::BadInput(_))), "{bad:?}");
        }
        assert!(build_url(BASE, None, Some("a#b")).is_err());
        // prefix must hold on a segment boundary
        assert!(build_url("https://h.com/v1", Some("/x"), None).is_ok());
        assert!(build_url("https://h.com/v", Some("1x"), None).is_err());
    }

    #[test]
    fn base_url_scheme_rules() {
        assert!(base_ok("https://h.com/p", false));
        assert!(!base_ok("http://h.com", true));
        assert!(!base_ok("ftp://h.com", true));
        assert!(!base_ok("https://u:p@h.com", true));
        assert!(base_ok("http://127.0.0.1:8080", true) && base_ok("http://localhost", true));
        assert!(!base_ok("http://127.0.0.1:8080", false) && !base_ok("http://localhost", false));
    }

    fn vault(tag: &str) -> (std::path::PathBuf, Vault) {
        let d = tmpdir(tag);
        let mut v = Vault::open_at(&d, &StaticKey([9; 32])).unwrap();
        v.put(secret("TOKEN", "tok-sentinel-98765")).unwrap();
        (d, v)
    }

    fn http(name: &str, base: &str) -> Action {
        Action {
            name: name.into(),
            description: "d".into(),
            kind: ActionKind::Http {
                method: "GET".into(),
                base_url: base.into(),
                header: "Authorization".into(),
                template: "Bearer {secret}".into(),
                secret: "TOKEN".into(),
                allow_body: false,
                return_fields: vec![],
            },
            ask_phone: false,
            run_as_user: false,
        }
    }

    /// Serves `body` (200) to one request; returns the raw request.
    fn serve_once(body: &'static str) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        (port, std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
            req
        }))
    }

    fn with_fields(name: &str, port: u16, fields: &[&str]) -> Action {
        let mut a = http(name, &format!("http://127.0.0.1:{port}"));
        if let ActionKind::Http { return_fields, .. } = &mut a.kind {
            *return_fields = fields.iter().map(|f| f.to_string()).collect();
        }
        a
    }

    #[test]
    fn return_fields_returned_or_masked() {
        let body = r#"{"login":"alice","n":7,"d":{"html":"tok&#45;sentinel&#x2d;98765","spaced":"t o k s e n t i n e l 9 8 7 6 5","upper":"TOK-SENTINEL-98765","rev":"56789-lenitnes-kot","amp":"x&amp;tok%2Dsentinel-98765"}}"#;
        let (port, server) = serve_once(body);
        let (d, mut v) = vault("actfields");
        let ptrs = ["/login", "/n", "/missing", "/d/html", "/d/spaced", "/d/upper", "/d/rev", "/d/amp"];
        v.put_action(with_fields("f", port, &ptrs)).unwrap();
        let o = run_action(&v, "f", ActionInput::default()).unwrap();
        server.join().unwrap();
        assert_eq!(o.status, Some(200));
        let got: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
        // the selected values together leak, so every field is masked (split-secret rule)
        assert!(got["/login"] == "[pvault:masked]" && got["/n"] == "[pvault:masked]", "{got}");
        assert_eq!(pick_fields(br#"{"login":"alice","n":7}"#, &["/login".into(), "/n".into()], &["tok-sentinel-98765"]), r#"{"/login":"alice","/n":7}"#);
        assert!(got.get("/missing").is_none());
        for p in ["/d/html", "/d/spaced", "/d/upper", "/d/rev", "/d/amp"] {
            assert_eq!(got[p], "[pvault:masked]", "{p}");
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn return_fields_encoded_forms_masked() {
        use base64::Engine;
        let basic = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("user:tok-sentinel-98765"));
        let hex: String = "tok-sentinel-98765".bytes().map(|b| format!("{b:02x}")).collect();
        let s = ["tok-sentinel-98765"];
        for v in [basic.as_str(), &hex, "tok&amp;#45;sentinel-98765", "tok%252Dsentinel-98765", r#"{"k":"t\u006fk-sentinel-98765"}"#, "t\\x6fk-sentinel-98765"] {
            assert!(leaks(v, &s), "{v}");
        }
        assert!(!leaks("Basic dXNlcjpvdGhlcg==", &s) && !leaks("alice", &s));
    }

    #[test]
    fn return_fields_partial_and_split_secret_masked() {
        let s = ["tok-sentinel-98765"];
        assert!(leaks("x inel-9876 y", &s)); // 8-char window
        let body = br#"{"a":"tok-sen","b":"tinel-9","c":"8765"}"#;
        let f = |p: &[&str]| pick_fields(body, &p.iter().map(|x| x.to_string()).collect::<Vec<_>>(), &s);
        let got: serde_json::Value = serde_json::from_str(&f(&["/a", "/b", "/c"])).unwrap();
        assert!(["/a", "/b", "/c"].iter().all(|p| got[p] == "[pvault:masked]"), "{got}");
        assert_eq!(f(&["/a", "/c"]), r#"{"/a":"tok-sen","/c":"8765"}"#);
    }

    #[test]
    fn return_fields_punctuation_secret_uses_raw_match() {
        let s = ["!!--@@##$$a1"];
        assert!(!leaks("a1 b2 a1", &s) && !leaks("alice", &s));
        assert!(leaks("x!!--@@##$$a1x", &s));
    }

    #[test]
    fn return_fields_non_json_body_gives_empty_stdout() {
        let (port, server) = serve_once("not json tok-sentinel-98765");
        let (d, mut v) = vault("actnonjson");
        v.put_action(with_fields("f", port, &["/a"])).unwrap();
        let o = run_action(&v, "f", ActionInput::default()).unwrap();
        server.join().unwrap();
        assert_eq!((o.status, o.stdout.as_str()), (Some(200), ""));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn return_fields_invalid_pointer_rejected() {
        let (d, mut v) = vault("actptr");
        assert!(matches!(v.put_action(with_fields("f", 1, &["login"])), Err(Error::InvalidAction(_))));
        let many: Vec<String> = (0..17).map(|i| format!("/{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(matches!(v.put_action(with_fields("f", 1, &many)), Err(Error::InvalidAction(_))));
        v.put_action(with_fields("f", 1, &many[..16])).unwrap();
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn put_action_validates_and_info_has_no_values() {
        let (d, mut v) = vault("actval");
        v.put_action(http("ok", BASE)).unwrap();
        let mut a = http("bad", "http://example.com");
        assert!(matches!(v.put_action(a.clone()), Err(Error::InvalidAction(_))));
        a = http("bad", BASE);
        if let ActionKind::Http { template, .. } = &mut a.kind {
            *template = "{secret}{secret}".into();
        }
        assert!(matches!(v.put_action(a), Err(Error::InvalidAction(_))));
        let mut a = http("bad", BASE);
        if let ActionKind::Http { secret, .. } = &mut a.kind {
            *secret = "NOPE".into();
        }
        assert!(matches!(v.put_action(a), Err(Error::UnknownSecret(n)) if n == "NOPE"));
        let c = Action { name: "c".into(), description: String::new(), kind: ActionKind::Command { program: " ".into(), args: vec![], cwd: None, env: BTreeMap::new(), input_file: None }, ask_phone: false, run_as_user: false };
        assert!(matches!(v.put_action(c), Err(Error::InvalidAction(_))));
        assert!(matches!(v.put_action(http("bad name", BASE)), Err(Error::BadName)));
        let info = format!("{:?}", Vault::open_at(&d, &StaticKey([9; 32])).unwrap().list_actions());
        assert!(info.contains("TOKEN") && !info.contains("tok-sentinel-98765"));
        assert!(v.remove_action("ok").unwrap() && !v.remove_action("ok").unwrap());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn command_injects_env_scrubs_and_rejects_input() {
        let (d, mut v) = vault("actcmd");
        let (program, args) = if cfg!(windows) { ("cmd", vec!["/C".into(), "echo %PV_T%".into()]) } else { ("sh", vec!["-c".into(), "echo $PV_T".into()]) };
        let env = BTreeMap::from([("PV_T".to_string(), "TOKEN".to_string())]);
        v.put_action(Action { name: "echo".into(), description: String::new(), kind: ActionKind::Command { program: program.into(), args, cwd: Some(d.to_string_lossy().into_owned()), env, input_file: None }, ask_phone: false, run_as_user: false }).unwrap();
        let o = run_action(&v, "echo", ActionInput::default()).unwrap();
        assert!(o.stdout.contains("[pvault:masked]") && !o.stdout.contains("tok-sentinel-98765"), "{}", o.stdout);
        assert_eq!(o.exit_code, Some(0));
        let input = ActionInput { path: Some("/x".into()), ..Default::default() };
        assert!(matches!(run_action(&v, "echo", input), Err(Error::BadInput(_))));
        assert!(matches!(run_action(&v, "nope", ActionInput::default()), Err(Error::UnknownAction(_))));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn run_as_user_goes_to_the_runner_and_is_scrubbed_again() {
        let (d, mut v) = vault("asuser");
        let env = BTreeMap::from([("PV_T".to_string(), "TOKEN".to_string())]);
        let kind = ActionKind::Command { program: "py".into(), args: vec!["x".into()], cwd: Some(d.to_string_lossy().into_owned()), env, input_file: None };
        v.put_action(Action { name: "me".into(), description: String::new(), kind, ask_phone: false, run_as_user: true }).unwrap();
        // the runner gets the resolved values; whatever it echoes back is masked here too
        let runner = |j: UserJob| {
            assert_eq!((j.program.as_str(), j.env["PV_T"].as_str()), ("py", "tok-sentinel-98765"));
            Ok(crate::run::RunOutput { exit_code: Some(0), stdout: j.env["PV_T"].clone().into_bytes(), stderr: vec![], timed_out: false })
        };
        let o = run_action_with(&v, "me", ActionInput::default(), None, &runner).unwrap();
        assert!(o.stdout.contains("[pvault:masked]") && !o.stdout.contains("tok-sentinel-98765"), "{}", o.stdout);
        // without the app it is refused, never run under the service account
        assert!(matches!(run_action(&v, "me", ActionInput::default()), Err(Error::RunAsUser(_))));
        // http actions and input-file actions cannot run as the user
        let mut h = http("h", "https://example.com");
        h.run_as_user = true;
        assert!(matches!(v.put_action(h), Err(Error::InvalidAction(_))));
        let mut f = with_input(&d, "in.txt", &["{input}"]);
        f.run_as_user = true;
        assert!(matches!(v.put_action(f), Err(Error::InvalidAction(_))));
        std::fs::remove_dir_all(d).unwrap();
    }

    fn with_input(d: &std::path::Path, file: &str, args: &[&str]) -> Action {
        let kind = ActionKind::Command {
            program: "cmd".into(),
            args: args.iter().map(|a| a.to_string()).collect(),
            cwd: Some(d.to_string_lossy().into_owned()),
            env: BTreeMap::new(),
            input_file: Some(file.into()),
        };
        Action { name: "sign".into(), description: String::new(), kind, ask_phone: false, run_as_user: false }
    }

    #[test]
    fn input_file_must_be_absolute_and_used() {
        let (d, mut v) = vault("actinput");
        let abs = d.join("in.txt").to_string_lossy().into_owned();
        assert!(matches!(v.put_action(with_input(&d, "in.txt", &["/c", "type {input}"])), Err(Error::InvalidAction(_))));
        assert!(matches!(v.put_action(with_input(&d, &abs, &["/c", "type x"])), Err(Error::InvalidAction(_))));
        v.put_action(with_input(&d, &abs, &["/c", "type {input}"])).unwrap();
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn input_file_not_staged_refused_and_old_json_loads() {
        let (d, mut v) = vault("actinput2");
        v.put_action(with_input(&d, &d.join("in.txt").to_string_lossy(), &["/c", "type {input}"])).unwrap();
        assert!(matches!(run_action(&v, "sign", ActionInput::default()), Err(Error::InvalidAction(_))));
        let old: ActionKind = serde_json::from_str(r#"{"type":"command","program":"p","args":[],"cwd":null,"env":{}}"#).unwrap();
        assert!(matches!(old, ActionKind::Command { input_file: None, .. }));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn http_redirect_not_followed_return_fields_hide_reflected_header() {
        let first = TcpListener::bind("127.0.0.1:0").unwrap();
        let second = TcpListener::bind("127.0.0.1:0").unwrap();
        second.set_nonblocking(true).unwrap();
        let (p1, p2) = (first.local_addr().unwrap().port(), second.local_addr().unwrap().port());
        let server = std::thread::spawn(move || {
            let (mut s, _) = first.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            let head = format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{p2}/stolen\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", req.len());
            s.write_all(head.as_bytes()).unwrap();
            s.write_all(&req).unwrap();
            req
        });
        let (d, mut v) = vault("acthttp");
        v.put_action(http("redir", &format!("http://127.0.0.1:{p1}/api"))).unwrap();
        let o = run_action(&v, "redir", ActionInput { path: Some("/x".into()), ..Default::default() }).unwrap();
        let req = String::from_utf8(server.join().unwrap()).unwrap();
        assert_eq!(o.status, Some(302));
        // the server reflected the raw header, but no fields were asked for: nothing comes back
        assert_eq!(o.stdout, "");
        assert!(req.contains("Bearer tok-sentinel-98765") && req.contains("GET /api/x "), "{req}");
        assert!(second.accept().is_err(), "redirect was followed");
        let body = ActionInput { body: Some("b".into()), ..Default::default() };
        assert!(matches!(run_action(&v, "redir", body), Err(Error::BadInput(_))));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn truncation_drops_partial_secret_tail() {
        let s = Scrubber::new(&["tok-sentinel-98765"]);
        let mut st = StreamScrubber::new(&s);
        let out = st.push(b"hello tok-sentin"); // cut mid-secret, finish() not called
        assert!(!String::from_utf8_lossy(&out).contains("tok-sentin"));
    }
}

//! Service broker protocol (SPEC §8.2): frames, message types, blocking pipe client.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, Read, Write};

pub mod session;

pub const DEFAULT_PIPE: &str = r"\\.\pipe\plexar-vault";
const MAX_FRAME: usize = 1 << 20;

pub const PRIVILEGED: &[&str] = &["add_secret", "edit_secret", "remove_secret", "add_action", "remove_action", "reveal", "import", "phone_enroll_begin", "phone_enroll_confirm", "phone_remove", "set_approver", "sync_enable", "phone_rename", "mint_signing_key", "recovery_create", "restore", "transfer_send", "transfer_finish"];

pub fn pipe_name() -> String {
    #[cfg(debug_assertions)]
    if let Ok(p) = std::env::var("PVAULT_PIPE") {
        return p;
    }
    DEFAULT_PIPE.to_string()
}

/// SPEC 8.6: binds the signature to the args (serde_json without preserve_order sorts keys).
pub fn approval_message(nonce: &str, op: &str, args: &Value) -> String {
    format!("pvault-approve:{nonce}:{op}:{}", args_hash(args))
}

/// Lowercase hex SHA-256 of the args JSON (SPEC 9.12 `args_hash`).
pub fn args_hash(args: &Value) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(serde_json::to_string(args).unwrap_or_default().as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn write_frame(w: &mut impl Write, v: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(v)?;
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    w.write_all(&(body.len() as u32).to_le_bytes())?;
    w.write_all(&body)?;
    w.flush()
}

pub fn read_frame(r: &mut impl Read) -> io::Result<Value> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    // Grow as bytes arrive: a 4-byte header alone must not cost 1 MiB (SPEC 8.6).
    let mut body = Vec::new();
    r.take(len as u64).read_to_end(&mut body)?;
    if body.len() != len {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short frame"));
    }
    // Generic message: serde errors can quote input, which may hold a secret (I1-I4).
    serde_json::from_slice(&body).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "malformed frame"))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Auth {
    Signed { nonce: String, signature: String },
    Session { session: String },
    /// `{"phone": true}`: wait for an enrolled phone's approval (SPEC 9.12).
    Phone { phone: bool },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    pub op: String,
    #[serde(default)]
    pub args: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<Auth>,
    /// SPEC 7.8: who is asking, as claimed by the caller. Never part of `args`, so never signed or hashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ClientInfo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientInfo {
    pub session: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub err: Option<String>,
}

pub struct Client {
    pipe: std::fs::File,
    next_id: u64,
    client: Option<ClientInfo>,
}

/// SPEC 8.6: the pipe's server pid must be the running `PlexarVault` service's pid.
#[cfg(windows)]
fn is_service_pipe(f: &std::fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows_sys::Win32::System::Services::*;
    let mut server_pid = 0u32;
    // SAFETY: the handle is a live pipe handle owned by `f`; out-pointer is valid.
    if unsafe { GetNamedPipeServerProcessId(f.as_raw_handle() as _, &mut server_pid) } == 0 {
        return false;
    }
    let name: Vec<u16> = "PlexarVault".encode_utf16().chain(Some(0)).collect();
    // SAFETY: null machine/database = local SCM; handles are closed below; buffer sized to the struct.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS);
        let mut ok = false;
        if !svc.is_null() {
            let mut st: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut needed = 0u32;
            ok = QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                &mut st as *mut _ as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            ) != 0
                && st.dwCurrentState == SERVICE_RUNNING
                && st.dwProcessId != 0
                && st.dwProcessId == server_pid;
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        ok
    }
}

impl Client {
    #[cfg(windows)]
    pub fn connect(pipe: &str) -> io::Result<Client> {
        use std::time::{Duration, Instant};
        use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
        use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
        let deadline = Instant::now() + Duration::from_secs(2);
        let wide: Vec<u16> = pipe.encode_utf16().chain(Some(0)).collect();
        loop {
            match std::fs::OpenOptions::new().read(true).write(true).open(pipe) {
                Ok(f) => {
                    #[cfg(debug_assertions)]
                    let skip = std::env::var_os("PVAULT_PIPE").is_some();
                    #[cfg(not(debug_assertions))]
                    let skip = false;
                    if !skip && !is_service_pipe(&f) {
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "not the Plexar Vault service"));
                    }
                    return Ok(Client { pipe: f, next_id: 0, client: None });
                }
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(e);
                    }
                    // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call.
                    unsafe { WaitNamedPipeW(wide.as_ptr(), left.as_millis().max(1) as u32) };
                }
                Err(e) => return Err(e),
            }
        }
    }

    #[cfg(not(windows))]
    pub fn connect(_pipe: &str) -> io::Result<Client> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "named pipes are Windows-only"))
    }

    /// SPEC 7.8: send this process's session name with every request on this connection (best effort).
    pub fn identify(mut self) -> Client {
        self.client = session::current().map(|session| ClientInfo { session });
        self
    }

    pub fn call(&mut self, op: &str, args: Value, auth: Option<Auth>) -> Result<Value, String> {
        self.next_id += 1;
        let req = Request { id: self.next_id, op: op.to_string(), args, auth, client: self.client.clone() };
        let req = serde_json::to_value(&req).map_err(|_| "encode failed".to_string())?;
        write_frame(&mut self.pipe, &req).map_err(|e| format!("pipe write: {e}"))?;
        let resp = read_frame(&mut self.pipe).map_err(|e| format!("pipe read: {e}"))?;
        let resp: Response = serde_json::from_value(resp).map_err(|_| "malformed response".to_string())?;
        if resp.id != self.next_id {
            return Err("response id mismatch".into());
        }
        match (resp.ok, resp.err) {
            (_, Some(e)) => Err(e),
            (Some(v), None) => Ok(v),
            (None, None) => Ok(Value::Null),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn frame_round_trip() {
        let v = json!({"id": 1, "op": "status", "args": {}});
        let mut buf = Vec::new();
        write_frame(&mut buf, &v).unwrap();
        assert_eq!(&buf[..4], &((buf.len() - 4) as u32).to_le_bytes());
        assert_eq!(read_frame(&mut buf.as_slice()).unwrap(), v);
    }

    #[test]
    fn oversize_rejected() {
        let mut buf = ((MAX_FRAME + 1) as u32).to_le_bytes().to_vec();
        buf.extend(vec![b' '; MAX_FRAME + 1]);
        assert_eq!(read_frame(&mut buf.as_slice()).unwrap_err().kind(), io::ErrorKind::InvalidData);
        let big = Value::String("x".repeat(MAX_FRAME));
        assert_eq!(write_frame(&mut Vec::new(), &big).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn auth_both_shapes() {
        let s: Auth = serde_json::from_value(json!({"nonce": "n", "signature": "s"})).unwrap();
        assert_eq!(s, Auth::Signed { nonce: "n".into(), signature: "s".into() });
        let t: Auth = serde_json::from_value(json!({"session": "x"})).unwrap();
        assert_eq!(t, Auth::Session { session: "x".into() });
        assert_eq!(serde_json::to_value(&t).unwrap(), json!({"session": "x"}));
        let p: Auth = serde_json::from_value(json!({"phone": true})).unwrap();
        assert_eq!(serde_json::to_value(&p).unwrap(), json!({"phone": true}));
        let r = serde_json::to_value(Request { id: 1, op: "list_secrets".into(), args: Value::Null, auth: None, client: None }).unwrap();
        assert!(r.get("auth").is_none() && r.get("client").is_none());
        // a request from 0.2.2 (no client) still parses; a wrong-typed client is an error, not a panic
        assert!(serde_json::from_value::<Request>(json!({"id": 1, "op": "x"})).unwrap().client.is_none());
        assert!(serde_json::from_value::<Request>(json!({"id": 1, "op": "x", "client": 5})).is_err());
    }

    #[test]
    fn approval_message_binds_args() {
        let a = approval_message("abc", "reveal", &json!({"name": "A"}));
        assert!(a.starts_with("pvault-approve:abc:reveal:") && a.len() == "pvault-approve:abc:reveal:".len() + 64);
        assert_ne!(a, approval_message("abc", "reveal", &json!({"name": "B"})));
        let x: Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let y: Value = serde_json::from_str(r#"{"a":2,"b":1}"#).unwrap();
        assert_eq!(approval_message("n", "import", &x), approval_message("n", "import", &y));
    }

    #[test]
    fn short_body_is_error() {
        let mut buf = 10u32.to_le_bytes().to_vec();
        buf.extend(b"{}");
        assert!(read_frame(&mut buf.as_slice()).is_err());
    }
}

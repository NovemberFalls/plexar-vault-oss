//! Client of the updater service pipe (SPEC §11): same frames as vault_ipc, no auth, no paths or URLs in requests.
use serde_json::{json, Value};
use std::io::{Read, Write};
use vault_ipc::{read_frame, write_frame};

pub const PIPE: &str = r"\\.\pipe\plexar-vault-updater";

/// One request/response exchange. Errors are the service's own generic text or a fixed phrase (I1-I4).
fn exchange(s: &mut (impl Read + Write), op: &str, args: Value) -> Result<Value, String> {
    write_frame(s, &json!({ "id": 1, "op": op, "args": args })).map_err(|_| "update service unreachable".to_string())?;
    let r = read_frame(s).map_err(|_| "update service unreachable".to_string())?;
    if r["id"] != 1 {
        return Err("response id mismatch".into());
    }
    match r["err"].as_str() {
        Some(e) => Err(e.to_string()),
        None => Ok(r["ok"].clone()),
    }
}

/// shortcut: no check that the pipe's server is the updater service, because requests carry no paths or URLs and the service verifies everything it installs; add one if the pipe ever carries more.
#[cfg(windows)]
fn call(op: &str, args: Value) -> Result<Option<Value>, String> {
    let mut tries = 0;
    let mut f = loop {
        match std::fs::OpenOptions::new().read(true).write(true).open(PIPE) {
            Ok(f) => break f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None), // pipe absent: updater not installed, show nothing
            Err(e) if e.raw_os_error() == Some(231) && tries < 10 => { // ERROR_PIPE_BUSY: another client holds the one instance
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
            Err(_) => return Err("update service unreachable".into()),
        }
    };
    match exchange(&mut f, op, args) {
        Err(e) if e.contains("not configured") => Ok(None),
        r => r.map(Some),
    }
}

#[cfg(not(windows))]
fn call(_op: &str, _args: Value) -> Result<Option<Value>, String> {
    Ok(None)
}

/// `{current, available?: {version, date, notes_md}}`, or null when updates are absent or not configured.
#[tauri::command(async)]
pub fn update_check() -> Result<Option<Value>, String> {
    call("check", json!({}))
}

#[tauri::command(async)]
pub fn update_install(app: tauri::AppHandle, version: String) -> Result<(), String> {
    call("install", json!({ "version": version }))?.ok_or("updates not configured")?;
    app.restart()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Duplex(std::io::Cursor<Vec<u8>>, Vec<u8>);
    impl Read for Duplex { fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> { self.0.read(b) } }
    impl Write for Duplex {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> { self.1.extend(b); Ok(b.len()) }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    fn reply(v: Value) -> Duplex {
        let mut b = Vec::new();
        write_frame(&mut b, &v).unwrap();
        Duplex(std::io::Cursor::new(b), Vec::new())
    }

    #[test]
    fn update_frames_request_is_length_prefixed_json() {
        let mut d = reply(json!({"id": 1, "ok": {"current": "0.1.0"}}));
        assert_eq!(exchange(&mut d, "install", json!({"version": "0.2.0"})).unwrap(), json!({"current": "0.1.0"}));
        assert_eq!(&d.1[..4], &((d.1.len() - 4) as u32).to_le_bytes());
        let sent: Value = serde_json::from_slice(&d.1[4..]).unwrap();
        assert_eq!(sent, json!({"id": 1, "op": "install", "args": {"version": "0.2.0"}}));
    }

    #[test]
    fn update_frames_errors_and_bad_replies() {
        assert_eq!(exchange(&mut reply(json!({"id": 1, "err": "updates not configured"})), "check", json!({})).unwrap_err(), "updates not configured");
        assert_eq!(exchange(&mut reply(json!({"id": 2, "ok": {}})), "check", json!({})).unwrap_err(), "response id mismatch");
        assert_eq!(exchange(&mut Duplex(std::io::Cursor::new(vec![9, 0, 0, 0, b'x']), Vec::new()), "check", json!({})).unwrap_err(), "update service unreachable");
    }
}

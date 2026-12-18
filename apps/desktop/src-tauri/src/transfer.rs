//! Copy to a new computer (SPEC 10.8), app side. The account service introduces the two computers; the user types the
//! new computer's 8-digit code on the old one (SPAKE2 in the services); the sealed copy travels through a one-off relay
//! room (9.13 framing), receiver role `phone`, sender role `pc`. The code goes to no server; room secrets and the sealed
//! copy never reach the webview; only the service can open the copy.
use crate::account::{valid_id, Account};
use crate::phone::{relay_url, set_timeout, Room, Ws};
use crate::{lock, Backend, PipeBackend, Shared};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::Zeroizing;

/// data characters per frame: the frame's JSON stays under the relay's 60 000-byte plaintext limit
const CHUNK: usize = 59_000;
/// the service caps the sealed copy near 1 MB; this bounds memory against a hostile sender
const MAX_PARTS: usize = 64;
const WHOLE: Duration = Duration::from_secs(600);
const GAP: Duration = Duration::from_secs(60);
const MALFORMED: &str = "the other computer sent something unexpected";

/// The running receive, if any: (request id, cancel flag).
#[derive(Default)]
pub struct Transfer(Mutex<Option<(String, Arc<AtomicBool>)>>);

/// Sender payload (base64 of the JSON `{msg_b, nonce, ct}`) -> `{t:"transfer", part, parts, data}` frames.
pub fn chunks(payload: &str) -> Vec<String> {
    let parts: Vec<&str> = payload.as_bytes().chunks(CHUNK).map(|c| std::str::from_utf8(c).expect("base64 is ASCII")).collect();
    let n = parts.len();
    parts.iter().enumerate().map(|(i, d)| json!({ "t": "transfer", "part": i, "parts": n, "data": d }).to_string()).collect()
}

/// Collects parts in any order; `Some(payload)` once all are in. Malformed frames, and frames whose `parts`
/// disagree with the first accepted one, are dropped: a stray sender cannot abort a copy.
#[derive(Default)]
pub struct Assembler {
    parts: Vec<Option<String>>,
}

impl Assembler {
    pub fn add(&mut self, frame: &str) -> Option<String> {
        let v: Value = serde_json::from_str(frame).ok()?;
        let (Some("transfer"), Some(part), Some(parts), Some(data)) = (v["t"].as_str(), v["part"].as_u64(), v["parts"].as_u64(), v["data"].as_str()) else {
            return None;
        };
        let (part, parts) = (part as usize, parts as usize);
        if parts == 0 || parts > MAX_PARTS || part >= parts || (!self.parts.is_empty() && self.parts.len() != parts) {
            return None;
        }
        if self.parts.is_empty() {
            self.parts = vec![None; parts];
        }
        self.parts[part] = Some(data.to_string());
        self.parts.iter().all(Option::is_some).then(|| self.parts.iter().flatten().map(String::as_str).collect())
    }
}

fn connect(room: &Room, role: &str) -> Result<Ws, String> {
    let (ws, _) = tungstenite::connect(format!("{}/v1/room/{}?role={role}", relay_url(), room.id)).map_err(|_| "could not reach the relay".to_string())?;
    set_timeout(&ws);
    Ok(ws)
}

/// Waits for every part: gives up after 10 min, or 60 s without a new part once one arrived; reconnects on drops.
fn receive(room: &Room, cancel: &AtomicBool) -> Result<String, String> {
    use tungstenite::{Error, Message};
    let start = Instant::now();
    let mut last: Option<Instant> = None;
    let mut asm = Assembler::default();
    let mut ws: Option<Ws> = None;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err("cancelled".into());
        }
        if start.elapsed() > WHOLE || last.is_some_and(|t| t.elapsed() > GAP) {
            return Err("the copy did not arrive; try again".into());
        }
        let Some(w) = ws.as_mut() else {
            ws = connect(room, "phone").ok();
            if ws.is_none() {
                std::thread::sleep(Duration::from_secs(2));
            }
            continue;
        };
        match w.read() {
            Ok(Message::Binary(b)) => {
                // frames that fail to decrypt are dropped, as in 9.13
                if let Some(text) = room.open(&b) {
                    last = Some(Instant::now());
                    if let Some(all) = asm.add(&text) {
                        let _ = w.close(None);
                        return Ok(all);
                    }
                }
            }
            Ok(_) => {}
            Err(Error::Io(e)) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => ws = None,
        }
    }
}

fn room_of(b64url: &str) -> Result<Room, String> {
    let b = Zeroizing::new(B64URL.decode(b64url).map_err(|_| MALFORMED)?);
    Ok(Room::new(b.as_slice().try_into().map_err(|_| MALFORMED)?))
}

/// Asks the service to open and add the copy (an approval); the result carries the counts and the sender's
/// `from_name`, both from the authenticated plaintext.
fn finish(app: &AppHandle, payload: &str) -> Result<Value, String> {
    let bytes = Zeroizing::new(B64.decode(payload).map_err(|_| MALFORMED)?);
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| MALFORMED)?;
    let args = json!({ "msg_b": v["msg_b"], "nonce": v["nonce"], "ct": v["ct"] });
    lock(&app.state::<Shared>())?.privileged("transfer_finish", args)
}

fn abort() {
    let _ = PipeBackend::default().call("transfer_abort", json!({}), None);
}

/// New computer: start a copy. Returns the request id and the 8-digit code to show ("1234 5678").
#[tauri::command(async)]
pub fn transfer_start(app: AppHandle, st: State<Shared>, acct: State<Arc<Account>>, tr: State<Arc<Transfer>>) -> Result<Value, String> {
    let begin = lock(&st)?.open("transfer_begin", json!({}))?;
    let (Some(code), Some(msg_a)) = (begin["code"].as_str(), begin["msg_a"].as_str()) else { return Err("malformed response from the service".into()) };
    let room = Room::random();
    let r = acct.call("POST", "/v1/transfers", Some(&json!({ "room": B64URL.encode(&*room.secret), "msg": msg_a })));
    let id = match r.and_then(|r| valid_id(r["id"].as_str().unwrap_or_default()).map(str::to_string)) {
        Ok(id) => id,
        Err(e) => {
            abort();
            return Err(e);
        }
    };
    let code = code.to_string();
    let cancel = Arc::new(AtomicBool::new(false));
    if let Some((_, old)) = tr.0.lock().map_err(|_| "busy")?.replace((id.clone(), cancel.clone())) {
        old.store(true, Ordering::SeqCst);
    }
    let (acct, tr, rid) = (acct.inner().clone(), tr.inner().clone(), id.clone());
    std::thread::spawn(move || {
        let r = receive(&room, &cancel);
        let _ = acct.call("DELETE", &format!("/v1/transfers/{rid}"), None);
        if r.is_err() {
            abort();
        }
        if cancel.load(Ordering::SeqCst) {
            return;
        }
        if let Ok(mut g) = tr.0.lock() {
            if g.as_ref().is_some_and(|(i, _)| *i == rid) {
                *g = None;
            }
        }
        match r.and_then(|p| finish(&app, &p)) {
            Ok(v) => app.emit("transfer-done", v),
            Err(e) => app.emit("transfer-failed", json!({ "error": e })),
        }
        .ok();
    });
    Ok(json!({ "id": id, "code": code }))
}

/// Stops waiting and clears the service's pending side at once.
#[tauri::command(async)]
pub fn transfer_cancel(tr: State<Arc<Transfer>>) {
    if let Some((_, c)) = tr.0.lock().ok().and_then(|mut g| g.take()) {
        c.store(true, Ordering::SeqCst);
    }
    abort();
}

/// Old computer: other computers' live requests; no room or message reaches the webview.
#[tauri::command(async)]
pub fn transfer_requests(acct: State<Arc<Account>>) -> Result<Value, String> {
    if !acct.signed_in() {
        return Ok(json!([]));
    }
    let list = acct.call("GET", "/v1/transfers", None)?;
    let rows = list.as_array().ok_or(MALFORMED)?.iter().filter_map(|r| {
        Some(json!({ "id": r["id"].as_str()?, "from_device": r["from_device"], "from_name": r["from_name"].as_str()?, "created": r["created"] }))
    });
    Ok(Value::Array(rows.collect()))
}

/// Send = the code the user typed + one approval (Hello or phone) for `transfer_send`, then the copy goes through the room.
#[tauri::command(async)]
pub fn transfer_approve(st: State<Shared>, acct: State<Arc<Account>>, id: String, code: String) -> Result<(), String> {
    let code = Zeroizing::new(code);
    let list = acct.call("GET", "/v1/transfers", None)?;
    let req = list.as_array().ok_or(MALFORMED)?.iter().find(|r| r["id"] == id.as_str()).cloned().ok_or("this request has expired")?;
    let (Some(msg_a), Some(room), Some(to_name)) = (req["msg"].as_str(), req["room"].as_str(), req["from_name"].as_str()) else { return Err(MALFORMED.into()) };
    let room = room_of(room)?;
    let sealed = lock(&st)?.privileged("transfer_send", json!({ "msg_a": msg_a, "code": code.as_str(), "to_name": to_name, "salt": salt() }))?;
    let payload = Zeroizing::new(B64.encode(json!({ "msg_b": sealed["msg_b"], "nonce": sealed["nonce"], "ct": sealed["ct"] }).to_string()));
    send(&room, &payload)?;
    let _ = acct.call("POST", &format!("/v1/transfers/{}/done", valid_id(&id)?), Some(&json!({})));
    Ok(())
}

/// Seals each chunk with the room key and sends it as the "pc" side.
fn send(room: &Room, payload: &str) -> Result<(), String> {
    use tungstenite::Message;
    let mut ws = connect(room, "pc")?;
    for f in chunks(payload) {
        let frame = room.seal(f.as_bytes()).ok_or("could not send the copy")?;
        ws.send(Message::Binary(frame.into())).map_err(|_| "could not send the copy".to_string())?;
    }
    let _ = ws.close(None);
    let _ = ws.flush();
    Ok(())
}

/// Hides the request on this account's other computers; only the asking computer can delete it.
#[tauri::command(async)]
pub fn transfer_decline(acct: State<Arc<Account>>, id: String) -> Result<(), String> {
    acct.call("POST", &format!("/v1/transfers/{}/done", valid_id(&id)?), Some(&json!({}))).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_reassemble_in_any_order() {
        let payload: String = (0..150_000).map(|i| (b'A' + (i % 26) as u8) as char).collect();
        let mut frames = chunks(&payload);
        assert_eq!(frames.len(), 3);
        assert!(frames.iter().all(|f| f.len() <= 60_000));
        frames.reverse();
        let mut a = Assembler::default();
        assert_eq!(a.add(&frames[0]), None);
        assert_eq!(a.add(&frames[1]), None);
        assert_eq!(a.add(&frames[1]), None, "a repeat is harmless");
        assert_eq!(a.add(&frames[2]).as_deref(), Some(payload.as_str()));
        assert_eq!(chunks("x").len(), 1);
    }

    #[test]
    fn bad_frames_are_dropped_not_fatal() {
        let mut a = Assembler::default();
        for bad in ["nope", r#"{"t":"x","part":0,"parts":1,"data":""}"#, r#"{"t":"transfer","part":1,"parts":1,"data":""}"#, r#"{"t":"transfer","part":0,"parts":65,"data":""}"#, r#"{"t":"transfer","part":0,"parts":0,"data":""}"#] {
            assert_eq!(a.add(bad), None, "{bad}");
        }
        assert_eq!(a.add(r#"{"t":"transfer","part":0,"parts":2,"data":"a"}"#), None);
        assert_eq!(a.add(r#"{"t":"transfer","part":0,"parts":1,"data":"x"}"#), None, "other parts count dropped");
        assert_eq!(a.add(r#"{"t":"transfer","part":1,"parts":2,"data":"b"}"#).as_deref(), Some("ab"));
    }

    /// Real relay, random bytes only: `cargo test --lib live_relay_round_trip -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_relay_round_trip() {
        let mut raw = vec![0u8; 200_000];
        aes_gcm::aead::rand_core::RngCore::fill_bytes(&mut aes_gcm::aead::OsRng, &mut raw);
        let payload = B64.encode(&raw);
        let room = Arc::new(Room::random());
        let cancel = Arc::new(AtomicBool::new(false));
        let (r2, c2) = (room.clone(), cancel.clone());
        let rx = std::thread::spawn(move || receive(&r2, &c2));
        std::thread::sleep(Duration::from_secs(3)); // let the phone side join before the pc sends
        let t = Instant::now();
        send(&room, &payload).expect("send");
        while !rx.is_finished() && t.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(100));
        }
        cancel.store(true, Ordering::SeqCst);
        let got = rx.join().unwrap().expect("receive");
        assert_eq!(B64.decode(got).unwrap(), raw);
        println!("round trip ok: {} bytes, {} frames, {:?}", raw.len(), chunks(&payload).len(), t.elapsed());
    }

    #[test]
    fn room_comes_back_from_the_request() {
        let r = Room::new([5; 32]);
        assert_eq!(room_of(&B64URL.encode(&*r.secret)).unwrap().id, r.id);
        assert!(room_of("AAAA").is_err());
    }
}

/// 32 random bytes as hex for transfer_send's `salt` (SPEC 10.8: keeps the typed code out of reach of the phone request's args hash).
fn salt() -> String {
    let mut b = [0u8; 32];
    aes_gcm::aead::rand_core::RngCore::fill_bytes(&mut aes_gcm::aead::OsRng, &mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

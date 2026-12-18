//! Relay client between the phone and the service (SPEC 9.12, 9.13). A dumb pipe: it never approves and
//! reads bodies only to see `phone_enroll_reply` / `phone_removed`. It uses its own service connections,
//! never the Broker mutex (the outbox long-poll blocks). Room secrets never leave this module except
//! inside the pairing QR.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::{Aead, KeyInit, OsRng};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use vault_ipc::Client;
use zeroize::Zeroizing;

pub const RELAY_URL: &str = "wss://vault-remote.plexar.tech";
const MAX_PLAIN: usize = 60_000;
/// A QR never scanned: its room is dropped after this long.
const UNUSED_S: u64 = 600;
const POLL: Duration = Duration::from_millis(200);

pub(crate) fn relay_url() -> String {
    #[cfg(debug_assertions)]
    if let Ok(u) = std::env::var("PVAULT_RELAY") {
        return u;
    }
    RELAY_URL.to_string()
}

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// One pairing's room. Secret and key are zeroized on drop.
pub struct Room {
    pub(crate) secret: Zeroizing<[u8; 32]>,
    key: Zeroizing<[u8; 32]>,
    pub(crate) id: String,
}

impl Room {
    pub(crate) fn new(secret: [u8; 32]) -> Room {
        let secret = Zeroizing::new(secret);
        let mut h = Sha256::new();
        h.update(b"pvault-room-v1");
        h.update(&*secret);
        let id = h.finalize()[..16].iter().map(|x| format!("{x:02x}")).collect();
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<Sha256>::new(None, &*secret).expand(b"pvault-relay-v1", &mut *key).expect("32 bytes is a valid HKDF length");
        Room { secret, key, id }
    }

    pub(crate) fn random() -> Room {
        let mut s = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *s);
        Room::new(*s)
    }

    fn seal_with(&self, nonce: &[u8; 24], plain: &[u8]) -> Option<Vec<u8>> {
        let ct = XChaCha20Poly1305::new((&*self.key).into()).encrypt(XNonce::from_slice(nonce), plain).ok()?;
        let mut f = nonce.to_vec();
        f.extend_from_slice(&ct);
        Some(f)
    }

    pub(crate) fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        if plain.len() > MAX_PLAIN {
            return None;
        }
        let mut n = [0u8; 24];
        OsRng.fill_bytes(&mut n);
        self.seal_with(&n, plain)
    }

    /// None for anything that fails to decrypt or is not a UTF-8 envelope of allowed size.
    pub(crate) fn open(&self, frame: &[u8]) -> Option<String> {
        if frame.len() < 24 {
            return None;
        }
        let p = XChaCha20Poly1305::new((&*self.key).into()).decrypt(XNonce::from_slice(&frame[..24]), &frame[24..]).ok()?;
        (p.len() <= MAX_PLAIN).then_some(())?;
        String::from_utf8(p).ok()
    }
}

/// The service's QR JSON plus `relay` and `room` (SPEC 9.13).
fn qr_payload(service_qr: &str, room: &Room) -> Option<Zeroizing<String>> {
    let mut v: Value = serde_json::from_str(service_qr).ok()?;
    let o = v.as_object_mut()?;
    o.insert("relay".into(), json!(RELAY_URL));
    o.insert("room".into(), json!(B64URL.encode(&*room.secret)));
    Some(Zeroizing::new(v.to_string()))
}

struct Saved {
    room: Arc<Room>,
    created: u64,
    enrolled: bool,
}

fn encode(rooms: &[&Saved]) -> Zeroizing<String> {
    let list: Vec<Value> = rooms.iter().map(|r| json!({ "room": B64URL.encode(&*r.room.secret), "created": r.created, "enrolled": r.enrolled })).collect();
    Zeroizing::new(Value::Array(list).to_string())
}

fn decode(text: &str) -> Vec<Saved> {
    let list: Vec<Value> = serde_json::from_str(text).unwrap_or_default();
    list.iter()
        .filter_map(|r| {
            let b = Zeroizing::new(B64URL.decode(r.get("room")?.as_str()?).ok()?);
            let s: [u8; 32] = b.as_slice().try_into().ok()?;
            Some(Saved { room: Arc::new(Room::new(s)), created: r.get("created")?.as_u64()?, enrolled: r.get("enrolled")?.as_bool()? })
        })
        .collect()
}

#[cfg(windows)]
fn load(path: &Path) -> Vec<Saved> {
    vault_core::key::dpapi::read(path).ok().flatten().map(|t| decode(&t)).unwrap_or_default()
}

#[cfg(windows)]
fn save(path: &Path, rooms: &[&Saved]) -> Result<(), String> {
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    vault_core::key::dpapi::write(path, &encode(rooms)).map_err(|_| "could not save the phone room".to_string())
}

// shortcut: no DPAPI off Windows, rooms live for the process only; add a keychain store if Linux ships.
#[cfg(not(windows))]
fn load(_: &Path) -> Vec<Saved> {
    Vec::new()
}

#[cfg(not(windows))]
fn save(_: &Path, rooms: &[&Saved]) -> Result<(), String> {
    let _ = encode(rooms);
    Ok(())
}

pub fn default_path() -> PathBuf {
    PathBuf::from(std::env::var_os("APPDATA").unwrap_or_default()).join("plexar-vault").join("rooms.dpapi")
}

struct Joined {
    saved: Saved,
    /// Frames to send; dropping it makes the room thread leave.
    tx: Sender<Vec<u8>>,
}

pub struct Relay {
    path: PathBuf,
    rooms: Mutex<HashMap<String, Joined>>,
}

impl Relay {
    fn persist(&self, rooms: &HashMap<String, Joined>) -> Result<(), String> {
        save(&self.path, &rooms.values().map(|j| &j.saved).collect::<Vec<_>>())
    }

    fn join(&self, rooms: &mut HashMap<String, Joined>, saved: Saved) {
        let (tx, rx) = channel();
        let room = saved.room.clone();
        std::thread::spawn(move || room_thread(room, rx));
        rooms.insert(saved.room.id.clone(), Joined { saved, tx });
    }

    /// Makes, saves and joins a fresh room; returns the QR text (service QR + relay + room).
    pub fn add(&self, service_qr: &str) -> Result<Zeroizing<String>, String> {
        let room = Arc::new(Room::random());
        let qr = qr_payload(service_qr, &room).ok_or("malformed response from the service")?;
        let mut rooms = self.rooms.lock().map_err(|_| "internal error")?;
        self.join(&mut rooms, Saved { room, created: now_s(), enrolled: false });
        self.persist(&rooms)?;
        Ok(qr)
    }

    /// Routes one outbox frame to its room; watches enrolment replies and removals.
    fn route(&self, peer: &str, body: &str) {
        let Ok(mut rooms) = self.rooms.lock() else { return };
        let Some(j) = rooms.get_mut(peer) else { return }; // unknown peer: drop
        if let Some(f) = j.saved.room.seal(body.as_bytes()) {
            let _ = j.tx.send(f);
        }
        let inner = serde_json::from_str::<Value>(body).ok().and_then(|e| serde_json::from_str::<Value>(e.get("body")?.as_str()?).ok());
        let t = inner.as_ref().and_then(|v| v.get("t")).and_then(Value::as_str);
        let has_id = inner.as_ref().and_then(|v| v.get("id")).is_some();
        match t {
            Some("phone_removed") => {
                rooms.remove(peer); // the queued frame is still sent, then the thread leaves
                let _ = self.persist(&rooms);
            }
            Some("phone_enroll_reply") if has_id && !j.saved.enrolled => {
                j.saved.enrolled = true;
                let _ = self.persist(&rooms);
            }
            _ => {}
        }
    }

    fn prune_unused(&self) {
        let Ok(mut rooms) = self.rooms.lock() else { return };
        let n = rooms.len();
        let now = now_s();
        rooms.retain(|_, j| j.saved.enrolled || now.saturating_sub(j.saved.created) < UNUSED_S);
        if rooms.len() != n {
            let _ = self.persist(&rooms);
        }
    }
}

fn connect_service() -> Option<Client> {
    Client::connect(&vault_ipc::pipe_name()).ok()
}

/// One decrypted envelope -> `phone_inbox`. Service refusals are generic and final.
fn to_service(svc: &mut Option<Client>, peer: &str, body: &str) {
    for retry in [true, false] {
        if svc.is_none() {
            *svc = connect_service();
        }
        let Some(c) = svc.as_mut() else { return };
        match c.call("phone_inbox", json!({ "peer": peer, "body": body }), None) {
            Err(e) if e.starts_with("pipe ") => {
                *svc = None; // idle/age close by the service: reconnect once
                if !retry {
                    return;
                }
            }
            _ => return,
        }
    }
}

pub(crate) type Ws = tungstenite::WebSocket<tungstenite::stream::MaybeTlsStream<std::net::TcpStream>>;

pub(crate) fn set_timeout(ws: &Ws) {
    use tungstenite::stream::MaybeTlsStream;
    let _ = match ws.get_ref() {
        MaybeTlsStream::Plain(s) => s.set_read_timeout(Some(POLL)),
        MaybeTlsStream::NativeTls(s) => s.get_ref().set_read_timeout(Some(POLL)),
        _ => Ok(()),
    };
}

/// Pumps one connection until it breaks (Some(())) or the room is left (None).
fn pump(ws: &mut Ws, room: &Room, rx: &Receiver<Vec<u8>>, svc: &mut Option<Client>) -> Option<()> {
    use tungstenite::{Error, Message};
    loop {
        loop {
            match rx.try_recv() {
                Ok(f) => ws.send(Message::Binary(f.into())).ok()?,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    let _ = ws.close(None);
                    let _ = ws.flush();
                    return None;
                }
            }
        }
        match ws.read() {
            Ok(Message::Binary(b)) => {
                // Frames that fail to decrypt are dropped silently.
                if let Some(body) = room.open(&b) {
                    to_service(svc, &room.id, &body);
                }
            }
            Ok(_) => {}
            Err(Error::Io(e)) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => return Some(()),
        }
    }
}

fn room_thread(room: Arc<Room>, rx: Receiver<Vec<u8>>) {
    let mut svc: Option<Client> = None;
    let mut backoff = 1u64;
    loop {
        let url = format!("{}/v1/room/{}?role=pc", relay_url(), room.id);
        if let Ok((mut ws, _)) = tungstenite::connect(url) {
            backoff = 1;
            set_timeout(&ws);
            if pump(&mut ws, &room, &rx, &mut svc).is_none() {
                return;
            }
        }
        // Wait out the backoff, leaving at once if the room was removed; frames queued meanwhile are dropped.
        let end = std::time::Instant::now() + Duration::from_secs(backoff);
        while std::time::Instant::now() < end {
            match rx.try_recv() {
                Err(TryRecvError::Disconnected) => return,
                _ => std::thread::sleep(POLL),
            }
        }
        backoff = (backoff * 2).min(30);
    }
}

/// Service -> rooms, forever.
fn outbound(relay: Arc<Relay>) {
    let mut svc: Option<Client> = None;
    loop {
        relay.prune_unused();
        if svc.is_none() {
            svc = connect_service();
        }
        let Some(c) = svc.as_mut() else {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        };
        match c.call("phone_outbox", json!({ "wait_s": 20 }), None) {
            Err(_) => {
                svc = None; // reconnect next turn; frames in flight are dropped
                std::thread::sleep(Duration::from_secs(2));
            }
            Ok(v) => {
                for f in v.get("frames").and_then(Value::as_array).into_iter().flatten() {
                    if let (Some(p), Some(b)) = (f.get("peer").and_then(Value::as_str), f.get("body").and_then(Value::as_str)) {
                        relay.route(p, b);
                    }
                }
            }
        }
    }
}

/// Joins every saved room and starts the outbox loop.
pub fn start(path: PathBuf) -> Arc<Relay> {
    let relay = Arc::new(Relay { path, rooms: Mutex::new(HashMap::new()) });
    {
        let mut rooms = relay.rooms.lock().expect("fresh mutex");
        for s in load(&relay.path) {
            relay.join(&mut rooms, s);
        }
    }
    let r = relay.clone();
    std::thread::spawn(move || outbound(r));
    relay
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn relay_vector_matches_spec() {
        let secret: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 24] = core::array::from_fn(|i| 100 + i as u8);
        let room = Room::new(secret);
        assert_eq!(room.id, "9a11b8608d33ab8e7bf94bc1b2b66afd");
        assert_eq!(hex(&*room.key), "b8ec03047f93063c40c748318a7a888139b2f052c1553ba4962548aedd66f41e");
        let f = room.seal_with(&nonce, br#"{"v":1}"#).unwrap();
        assert_eq!(hex(&f), "6465666768696a6b6c6d6e6f707172737475767778797a7b064e813704979e92a0b4ef5ba9b5682ebce00ff32411d6");
        assert_eq!(room.open(&f).as_deref(), Some(r#"{"v":1}"#));
        let mut bad = f.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(room.open(&bad).is_none());
        assert!(room.open(&f[..20]).is_none());
        assert!(Room::new([1; 32]).open(&f).is_none(), "another room's key fails");
    }

    #[test]
    fn qr_carries_relay_and_room() {
        let room = Room::new([7; 32]);
        let qr = qr_payload(r#"{"v":1,"code":"c","service_pub":"p"}"#, &room).unwrap();
        let v: Value = serde_json::from_str(&qr).unwrap();
        assert_eq!(v["code"], "c");
        assert_eq!(v["relay"], RELAY_URL);
        assert_eq!(B64URL.decode(v["room"].as_str().unwrap()).unwrap(), vec![7u8; 32]);
        assert!(!v["room"].as_str().unwrap().contains('='));
        assert!(qr_payload("not json", &room).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn rooms_file_round_trips() {
        let dir = std::env::temp_dir().join(format!("pvault-rooms-{}-{}", std::process::id(), now_s()));
        let path = dir.join("rooms.dpapi");
        let a = Saved { room: Arc::new(Room::new([3; 32])), created: 5, enrolled: true };
        let b = Saved { room: Arc::new(Room::new([4; 32])), created: 9, enrolled: false };
        save(&path, &[&a, &b]).unwrap();
        assert!(!std::fs::read(&path).unwrap().windows(5).any(|w| w == b"room\""), "file is DPAPI-protected");
        let got = load(&path);
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].room.id.as_str(), got[0].created, got[0].enrolled), (a.room.id.as_str(), 5, true));
        assert_eq!((got[1].room.id.as_str(), got[1].created, got[1].enrolled), (b.room.id.as_str(), 9, false));
        assert!(load(&dir.join("missing.dpapi")).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

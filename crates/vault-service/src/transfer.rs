//! Copy to a new computer (SPEC 10.8): SPAKE2 (Ed25519) over an 8-digit one-time code the user types on the old
//! computer. Side A (new computer) lives here, single use, 10 min; side B runs in `seal`. Neither the code nor the
//! key ever reaches a server: the account service and the relay see only msg_a, msg_b and ciphertext.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rsa::rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const TTL: Duration = Duration::from_secs(600);
const INFO: &[u8] = b"pvault-transfer-v1";
/// The sealed result must fit one pipe frame (1 MiB) with base64; same bound as a 10.6 backup.
pub const MAX_PLAIN: usize = 700 * 1024;
pub const TOO_LARGE: &str = "too many secrets to copy at once";
pub const EXPIRED: &str = "this copy has expired; start again on the new computer";
pub const BAD: &str = "The code did not match, or the copy was damaged. Start again.";
/// SPAKE2 Ed25519 messages are 33 bytes
const MSG_LEN: usize = 33;

type SideA = Spake2<Ed25519Group>;

/// The new computer's side A: one at a time, 10 minutes, consumed by its single use or by abort.
#[derive(Default)]
pub struct Pending(Mutex<Option<(SideA, Vec<u8>, Instant)>>);

fn ids() -> (Identity, Identity) {
    (Identity::new(INFO), Identity::new(INFO))
}

/// Uniform 8 digits (rejection sampling, no modulo bias).
fn new_code() -> Zeroizing<String> {
    loop {
        let n = OsRng.next_u32();
        if n < 4_200_000_000 {
            return Zeroizing::new(format!("{:08}", n % 100_000_000));
        }
    }
}

/// Spaces and any separators the user typed are ignored; exactly 8 digits.
fn norm_code(code: &str) -> Option<Zeroizing<String>> {
    let d = Zeroizing::new(code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>());
    (d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit())).then_some(d)
}

fn aead_key(k: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, k).expand(INFO, &mut *key).expect("hkdf length");
    key
}

fn aad(msg_a: &[u8], msg_b: &[u8]) -> Vec<u8> {
    [INFO, msg_a, msg_b].concat()
}

fn msg(v: &Value, k: &str) -> Option<Vec<u8>> {
    v[k].as_str().and_then(|x| B64.decode(x).ok()).filter(|m| m.len() == MSG_LEN)
}

impl Pending {
    /// A fresh code and side A replace any older ones -> {code: "1234 5678", msg_a}.
    pub fn begin(&self) -> Value {
        let code = new_code();
        let (a_id, b_id) = ids();
        let (state, msg_a) = SideA::start_a(&Password::new(code.as_bytes()), &a_id, &b_id);
        let shown = format!("{} {}", &code[..4], &code[4..]);
        *self.0.lock().unwrap() = Some((state, msg_a.clone(), Instant::now()));
        json!({"code": shown, "msg_a": B64.encode(msg_a)})
    }

    pub fn abort(&self) {
        *self.0.lock().unwrap() = None;
    }

    /// Finishes side A and opens `{msg_b, nonce, ct}`. The state is consumed whatever happens: one guess per attempt.
    pub fn open(&self, v: &Value) -> Result<Zeroizing<Vec<u8>>, String> {
        let (state, msg_a, born) = self.0.lock().unwrap().take().ok_or(EXPIRED)?;
        if born.elapsed() >= TTL {
            return Err(EXPIRED.into());
        }
        let msg_b = msg(v, "msg_b").ok_or(BAD)?;
        let nonce = v["nonce"].as_str().and_then(|x| B64.decode(x).ok()).filter(|n| n.len() == 24).ok_or(BAD)?;
        let ct = v["ct"].as_str().and_then(|x| B64.decode(x).ok()).ok_or(BAD)?;
        let k = Zeroizing::new(state.finish(&msg_b).map_err(|_| BAD.to_string())?);
        let key = aead_key(&k);
        XChaCha20Poly1305::new(key.as_ref().into())
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad: &aad(&msg_a, &msg_b) })
            .map(Zeroizing::new)
            .map_err(|_| BAD.to_string())
    }
}

/// Side B with the typed code: seals `plain` -> {msg_b, nonce, ct}.
pub fn seal(msg_a_b64: &str, code: &str, plain: &[u8]) -> Result<Value, String> {
    if plain.len() > MAX_PLAIN {
        return Err(TOO_LARGE.into());
    }
    let code = norm_code(code).ok_or("the code is 8 digits")?;
    let msg_a = msg(&json!({"m": msg_a_b64}), "m").ok_or("bad args")?;
    let (a_id, b_id) = ids();
    let (state, msg_b) = Spake2::<Ed25519Group>::start_b(&Password::new(code.as_bytes()), &a_id, &b_id);
    let k = Zeroizing::new(state.finish(&msg_a).map_err(|_| "bad args".to_string())?);
    let key = aead_key(&k);
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ct = XChaCha20Poly1305::new(key.as_ref().into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad: &aad(&msg_a, &msg_b) })
        .map_err(|_| "encrypt failed".to_string())?;
    Ok(json!({"msg_b": B64.encode(msg_b), "nonce": B64.encode(nonce), "ct": B64.encode(ct)}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn begin(p: &Pending) -> (String, String) {
        let b = p.begin();
        (b["code"].as_str().unwrap().to_string(), b["msg_a"].as_str().unwrap().to_string())
    }

    #[test]
    fn round_trip_with_the_right_code_once() {
        let p = Pending::default();
        let (code, msg_a) = begin(&p);
        assert_eq!(code.len(), 9);
        let sealed = seal(&msg_a, &code, b"{\"secrets\":[]}").unwrap();
        assert_eq!(&*p.open(&sealed).unwrap(), b"{\"secrets\":[]}");
        assert_eq!(p.open(&sealed).unwrap_err(), EXPIRED);
    }

    #[test]
    fn wrong_code_fails_and_consumes() {
        let p = Pending::default();
        let (code, msg_a) = begin(&p);
        let wrong = if code.starts_with('0') { "1".to_string() + &code[1..] } else { "0".to_string() + &code[1..] };
        let sealed = seal(&msg_a, &wrong, b"x").unwrap();
        assert_eq!(p.open(&sealed).unwrap_err(), BAD);
        assert_eq!(p.open(&seal(&msg_a, &code, b"x").unwrap()).unwrap_err(), EXPIRED);
    }

    #[test]
    fn tampered_ct_fails() {
        let p = Pending::default();
        let (code, msg_a) = begin(&p);
        let mut s = seal(&msg_a, &code, b"x").unwrap();
        let mut ct = B64.decode(s["ct"].as_str().unwrap()).unwrap();
        ct[0] ^= 1;
        s["ct"] = json!(B64.encode(ct));
        assert_eq!(p.open(&s).unwrap_err(), BAD);
    }

    #[test]
    fn abort_clears_and_limits_hold() {
        let p = Pending::default();
        let (code, msg_a) = begin(&p);
        p.abort();
        assert_eq!(p.open(&seal(&msg_a, &code, b"x").unwrap()).unwrap_err(), EXPIRED);
        assert_eq!(seal(&msg_a, &code, &vec![b' '; MAX_PLAIN + 1]).unwrap_err(), TOO_LARGE);
        assert!(seal(&msg_a, "1234", b"x").is_err());
        assert!(seal("AAAA", &code, b"x").is_err());
    }
}

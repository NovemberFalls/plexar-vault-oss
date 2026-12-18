//! Hello-key approval (SPEC §8.2, §8.6, §8.7): single-use pid-bound nonces, args-bound signatures, scoped sessions.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::rand_core::{OsRng, RngCore};
use rsa::signature::Verifier;
use rsa::RsaPublicKey;
use sha2::Sha256;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use serde_json::Value;
use vault_ipc::{approval_message, Auth};

pub const NONCE_TTL: Duration = Duration::from_secs(60);
const SESSION_TTL: Duration = Duration::from_secs(300);
pub const NOT_ENROLLED: &str = "not enrolled: run the elevated setup";
const MAX_NONCES: usize = 256;
const MAX_NONCES_PER_PID: usize = 4;
/// SPEC 8.7: only these ops open or accept a session; the rest need a fresh signature every time.
const SESSION_OPS: [&str; 1] = ["add_secret"];

/// base64 SubjectPublicKeyInfo DER -> RSA key.
pub fn parse_pub(text: &str) -> Option<RsaPublicKey> {
    RsaPublicKey::from_public_key_der(&B64.decode(text.trim()).ok()?).ok()
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

pub struct Approvals {
    home: PathBuf,
    nonces: HashMap<String, (Instant, u32)>,
    sessions: Vec<([u8; 32], u32, Instant)>,
}

impl Approvals {
    pub fn new(home: PathBuf) -> Self {
        Approvals { home, nonces: HashMap::new(), sessions: Vec::new() }
    }

    // read each time: enrollment may happen while the service runs
    fn key(&self) -> Option<RsaPublicKey> {
        parse_pub(&std::fs::read_to_string(self.home.join("hello.pub")).ok()?)
    }

    pub fn enrolled(&self) -> bool {
        self.key().is_some()
    }

    fn prune(&mut self) {
        self.nonces.retain(|_, t| t.0.elapsed() < NONCE_TTL);
        self.sessions.retain(|s| s.2.elapsed() < SESSION_TTL);
    }

    fn evict_oldest(&mut self, pick: impl Fn(u32) -> bool) {
        let oldest = self.nonces.iter().filter(|(_, t)| pick(t.1)).min_by_key(|(_, t)| t.0).map(|(k, _)| k.clone());
        oldest.map(|k| self.nonces.remove(&k));
    }

    pub fn challenge(&mut self, pid: u32) -> String {
        self.prune();
        // per-pid cap evicts only the caller's own nonces, so one client cannot flush another's
        if self.nonces.values().filter(|t| t.1 == pid).count() >= MAX_NONCES_PER_PID {
            self.evict_oldest(|p| p == pid);
        }
        if self.nonces.len() >= MAX_NONCES {
            self.evict_oldest(|_| true);
        }
        let n = B64.encode(random32());
        self.nonces.insert(n.clone(), (Instant::now(), pid));
        n
    }

    pub fn session_open(&mut self, pid: u32) -> bool {
        self.prune();
        self.sessions.iter().any(|s| s.1 == pid)
    }

    /// Ok(Some(session)) for session ops, Ok(None) otherwise, or a value-free error.
    pub fn authorize(&mut self, auth: Option<&Auth>, op: &str, args: &Value, pid: u32) -> Result<Option<String>, String> {
        let key = self.key().ok_or(NOT_ENROLLED)?;
        self.prune();
        match auth {
            None | Some(Auth::Phone { .. }) => Err("approval required".into()),
            Some(Auth::Signed { nonce, signature }) => {
                // consumed even when the signature is bad: one try per nonce
                if self.nonces.remove(nonce).is_none_or(|n| n.1 != pid) {
                    return Err("unknown or expired nonce".into());
                }
                let sig = B64.decode(signature).ok().and_then(|b| Signature::try_from(b.as_slice()).ok()).ok_or("bad signature")?;
                VerifyingKey::<Sha256>::new(key).verify(approval_message(nonce, op, args).as_bytes(), &sig).map_err(|_| "bad signature")?;
                if !SESSION_OPS.contains(&op) {
                    return Ok(None);
                }
                let s = random32();
                self.sessions.push((s, pid, Instant::now()));
                Ok(Some(B64.encode(s)))
            }
            Some(Auth::Session { .. }) if !SESSION_OPS.contains(&op) => Err("this needs a fresh approval".into()),
            Some(Auth::Session { session }) => {
                let b = B64.decode(session).map_err(|_| "invalid session")?;
                let ok = self.sessions.iter().fold(false, |acc, (s, p, _)| acc | (*p == pid && bool::from(s.as_slice().ct_eq(&b))));
                if ok { Ok(Some(session.clone())) } else { Err("invalid session".into()) }
            }
        }
    }
}

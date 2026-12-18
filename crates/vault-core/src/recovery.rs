//! Recovery kit and backup file (SPEC 10.6). No I/O here: the service stores the kit, the app writes files.
//! Words, entropy, the backup key and secret values never reach an error or Debug output.
use crate::actions::Action;
use crate::store::{valid_name, Secret, Vault};
use crate::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bip39::{Language, Mnemonic};
use chacha20poly1305::{
    aead::{rand_core::RngCore, Aead, AeadCore, OsRng, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

const INFO: &[u8] = b"pvault-backup-v1";
const FORMAT: &str = "plexar-vault-backup";
const MAX_BACKUP: usize = 900 * 1024;
pub const NOT_BACKUP: &str = "this is not a Plexar Vault backup file";
const BAD_WORDS: &str = "these are not 24 valid recovery words";

/// One recovery kit: `id` and `salt` are 32 lowercase hex characters; `key` never leaves this type except to the DPAPI blob.
#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "KitFile", into = "KitFile")]
pub struct Kit {
    pub id: String,
    pub salt: String,
    key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for Kit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kit").field("id", &self.id).field("salt", &self.salt).finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
struct KitFile {
    id: String,
    salt: String,
    key: String,
}

impl Drop for KitFile {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl From<Kit> for KitFile {
    fn from(k: Kit) -> KitFile {
        KitFile { id: k.id.clone(), salt: k.salt.clone(), key: hex(&*k.key) }
    }
}

impl TryFrom<KitFile> for Kit {
    type Error = &'static str;
    fn try_from(f: KitFile) -> std::result::Result<Kit, &'static str> {
        let mut key = Zeroizing::new([0u8; 32]);
        let k = unhex(&f.key).filter(|k| k.len() == 32).ok_or("bad kit")?;
        key.copy_from_slice(&k);
        let mut k = k;
        k.zeroize();
        if unhex(&f.id).is_none_or(|b| b.len() != 16) || unhex(&f.salt).is_none_or(|b| b.len() != 16) {
            return Err("bad kit");
        }
        Ok(Kit { id: f.id.clone(), salt: f.salt.clone(), key })
    }
}

/// What a backup holds (plaintext), all of it authenticated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contents {
    pub machine: String,
    pub at: u64,
    pub generation: u64,
    pub secrets: Vec<Secret>,
    pub actions: Vec<Action>,
}

/// Result of `Vault::merge`: counts added, and the names skipped (already there or invalid).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Merged {
    pub added_secrets: usize,
    pub added_actions: usize,
    pub skipped: Vec<String>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Lowercase hex only.
fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn rand16() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    hex(&b)
}

fn derive(entropy: &[u8; 32], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    // 32 bytes is far below HKDF-SHA256's 8160-byte limit
    hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), entropy).expand(INFO, &mut *key).expect("hkdf length");
    key
}

/// Any case, any whitespace -> the 32 entropy bytes, or a value-free error.
fn entropy_of(words: &str) -> std::result::Result<Zeroizing<[u8; 32]>, String> {
    let norm = Zeroizing::new(words.split_whitespace().map(str::to_lowercase).collect::<Vec<_>>().join(" "));
    for (i, w) in norm.split(' ').filter(|w| !w.is_empty()).enumerate() {
        if Language::English.find_word(w).is_none() {
            return Err(format!("word {} is not one of the recovery words", i + 1));
        }
    }
    let m = Mnemonic::parse_in_normalized(Language::English, &norm).map_err(|_| BAD_WORDS.to_string())?;
    let (mut full, n) = m.to_entropy_array();
    let mut e = Zeroizing::new([0u8; 32]);
    let ok = n == 32;
    if ok {
        e.copy_from_slice(&full[..32]);
    }
    full.zeroize();
    if ok { Ok(e) } else { Err(BAD_WORDS.into()) }
}

/// A fresh kit and its 24 words (space-separated).
pub fn new_kit() -> (Kit, Zeroizing<String>) {
    let mut entropy = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *entropy);
    let m = Mnemonic::from_entropy(&*entropy).expect("32 bytes is a valid entropy length");
    let words = Zeroizing::new(m.words().collect::<Vec<_>>().join(" "));
    let salt = rand16();
    let key = derive(&entropy, &unhex(&salt).expect("hex"));
    (Kit { id: rand16(), salt, key }, words)
}

impl Kit {
    /// The kit these words make with this id and salt (both 32 lowercase hex).
    pub fn from_words(kit_id: &str, salt: &str, words: &str) -> std::result::Result<Kit, String> {
        let s = unhex(salt).filter(|s| s.len() == 16).ok_or(NOT_BACKUP)?;
        if unhex(kit_id).is_none_or(|b| b.len() != 16) {
            return Err(NOT_BACKUP.into());
        }
        let entropy = entropy_of(words)?;
        Ok(Kit { id: kit_id.into(), salt: salt.into(), key: derive(&entropy, &s) })
    }

    fn aad(&self) -> String {
        format!("pvault-backup-v1|{}|{}", self.id, self.salt)
    }
}

/// What a backup (10.6) or a copy to a new computer (10.8) carries: the vault as loaded now.
pub fn contents(vault: &Vault, machine: &str, at: u64) -> Contents {
    Contents { machine: machine.into(), at, generation: vault.generation(), secrets: vault.secrets.clone(), actions: vault.actions.clone() }
}

/// The backup file object for the vault as loaded now, with a fresh nonce.
pub fn seal(kit: &Kit, vault: &Vault, machine: &str, at: u64) -> std::result::Result<Value, String> {
    let c = contents(vault, machine, at);
    let plain = Zeroizing::new(serde_json::to_vec(&c).map_err(|_| "encode failed".to_string())?);
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let aad = kit.aad();
    let ct = XChaCha20Poly1305::new((&*kit.key).into())
        .encrypt(&nonce, Payload { msg: &plain, aad: aad.as_bytes() })
        .map_err(|_| "encrypt failed".to_string())?;
    let out = json!({"format": FORMAT, "v": 1, "kit_id": kit.id, "salt": kit.salt, "nonce": B64.encode(nonce), "ct": B64.encode(ct)});
    if serde_json::to_vec(&out).map_or(usize::MAX, |b| b.len()) > MAX_BACKUP {
        return Err("the vault is too large to back up".into());
    }
    Ok(out)
}

#[derive(Deserialize)]
struct FileShape {
    format: String,
    v: u32,
    kit_id: String,
    salt: String,
    nonce: String,
    ct: String,
}

/// Opens a backup file object with the words.
pub fn open(file: &Value, words: &str) -> std::result::Result<Contents, String> {
    let f: FileShape = serde_json::from_value(file.clone()).map_err(|_| NOT_BACKUP.to_string())?;
    let nonce = B64.decode(&f.nonce).ok().filter(|n| n.len() == 24);
    let ct = B64.decode(&f.ct).ok();
    let (Some(nonce), Some(ct)) = (nonce, ct) else { return Err(NOT_BACKUP.into()) };
    if f.format != FORMAT || f.v != 1 {
        return Err(NOT_BACKUP.into());
    }
    let kit = Kit::from_words(&f.kit_id, &f.salt, words)?;
    let aad = kit.aad();
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new((&*kit.key).into())
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad: aad.as_bytes() })
            .map_err(|_| "these words do not open this backup".to_string())?,
    );
    serde_json::from_slice(&plain).map_err(|_| NOT_BACKUP.to_string())
}

impl Vault {
    /// Adds every secret and action whose name is new, in one save; never overwrites. Actions pass `validate`
    /// (after the secrets are in) and `allow`, else they are skipped. On any error memory and file are as before.
    pub fn merge(&mut self, c: Contents, allow: impl Fn(&Action) -> bool) -> Result<Merged> {
        self.reload()?;
        let (old_s, old_a) = (self.secrets.clone(), self.actions.clone());
        let mut m = Merged::default();
        for s in c.secrets {
            match self.secrets.binary_search_by(|x| x.name.cmp(&s.name)) {
                Err(i) if valid_name(&s.name) => {
                    self.secrets.insert(i, s);
                    m.added_secrets += 1;
                }
                _ => m.skipped.push(s.name.clone()),
            }
        }
        for a in c.actions {
            match self.actions.binary_search_by(|x| x.name.cmp(&a.name)) {
                Err(i) if allow(&a) && a.validate(self).is_ok() => {
                    self.actions.insert(i, a);
                    m.added_actions += 1;
                }
                _ => m.skipped.push(a.name.clone()),
            }
        }
        if let Err(e) = self.save() {
            (self.secrets, self.actions) = (old_s, old_a);
            return Err(e);
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::ActionKind;
    use crate::store::tests::{secret, tmpdir};
    use crate::StaticKey;
    use std::collections::BTreeMap;

    fn cmd(name: &str, cwd: &str, uses: &str) -> Action {
        let env = BTreeMap::from([("K".to_string(), uses.to_string())]);
        Action { name: name.into(), description: String::new(), kind: ActionKind::Command { program: "x".into(), args: vec![], cwd: Some(cwd.into()), env, input_file: None }, ask_phone: false, run_as_user: false }
    }

    fn vault_with(tag: &str) -> (std::path::PathBuf, Vault) {
        let d = tmpdir(tag);
        let mut v = Vault::open_at(&d, &StaticKey([9; 32])).unwrap();
        v.put(secret("API_KEY", "backup-sentinel-value-1")).unwrap();
        v.put_action(cmd("deploy", &d.to_string_lossy(), "API_KEY")).unwrap();
        (d, v)
    }

    #[test]
    fn round_trip_and_no_value_in_file() {
        let (d, v) = vault_with("rk-rt");
        let (kit, words) = new_kit();
        assert_eq!(words.split(' ').count(), 24);
        assert!(!format!("{kit:?}").contains(&hex(&*kit.key)));
        let f = seal(&kit, &v, "PC1", 42).unwrap();
        let text = f.to_string();
        assert!(!text.contains("backup-sentinel-value-1") && !text.contains(&*words));
        assert_ne!(f["nonce"], seal(&kit, &v, "PC1", 42).unwrap()["nonce"]);
        let c = open(&f, &words).unwrap();
        assert_eq!((c.machine.as_str(), c.at, c.generation), ("PC1", 42, v.generation()));
        assert_eq!(c.secrets[0].value, "backup-sentinel-value-1");
        assert_eq!(c.actions[0].name, "deploy");
        // serialisable for the DPAPI blob
        let back: Kit = serde_json::from_str(&serde_json::to_string(&kit).unwrap()).unwrap();
        assert_eq!(open(&seal(&back, &v, "PC1", 1).unwrap(), &words).unwrap().at, 1);
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Expected values computed independently with Python hashlib/hmac and the BIP-39 English list.
    #[test]
    fn fixed_vector() {
        let entropy: Vec<u8> = (0..32).collect();
        let words = Mnemonic::from_entropy(&entropy).unwrap().words().collect::<Vec<_>>().join(" ");
        let w: Vec<&str> = words.split(' ').collect();
        assert_eq!((w[0], w[23]), ("abandon", "unaware"));
        let salt = hex(&(0..16).collect::<Vec<u8>>());
        let kit = Kit::from_words(&"ab".repeat(16), &salt, &words).unwrap();
        assert_eq!(hex(&*kit.key), "9c51f3c032fbbd9064ceb50221e029f01a9afc93f96a4ef0becc6b5f2b2ad151");
    }

    #[test]
    fn tampered_fields_fail() {
        let (d, v) = vault_with("rk-tamper");
        let (kit, words) = new_kit();
        let f = seal(&kit, &v, "PC1", 1).unwrap();
        let other = rand16();
        for (field, val) in [("format", json!("x")), ("v", json!(2)), ("kit_id", json!(other)), ("salt", json!(other)), ("nonce", json!(B64.encode([0u8; 24]))), ("ct", json!(B64.encode([1u8; 64])))] {
            let mut t = f.clone();
            t[field] = val;
            assert!(open(&t, &words).is_err(), "{field}");
        }
        for bad in [json!(null), json!([]), json!({"format": FORMAT}), json!({"nonce": B64.encode([0u8; 5])})] {
            assert_eq!(open(&bad, &words).unwrap_err(), NOT_BACKUP);
        }
        let mut short = f.clone();
        short["nonce"] = json!(B64.encode([0u8; 5]));
        assert_eq!(open(&short, &words).unwrap_err(), NOT_BACKUP);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn word_errors_and_normalising() {
        let (d, v) = vault_with("rk-words");
        let (kit, words) = new_kit();
        let f = seal(&kit, &v, "PC1", 1).unwrap();
        let (_, other) = new_kit();
        assert_eq!(open(&f, &other).unwrap_err(), "these words do not open this backup");
        let mut w: Vec<String> = words.split(' ').map(String::from).collect();
        w[4] = "notaword".into();
        let e = open(&f, &w.join(" ")).unwrap_err();
        assert_eq!(e, "word 5 is not one of the recovery words");
        assert_eq!(open(&f, &words.split(' ').take(23).collect::<Vec<_>>().join(" ")).unwrap_err(), BAD_WORDS);
        let mut sw: Vec<&str> = words.split(' ').collect();
        sw.swap(0, 1);
        if sw[0] != sw[1] {
            assert!(open(&f, &sw.join(" ")).is_err());
        }
        let messy = format!("  {}\n", words.to_uppercase().replace(' ', " \t\r\n "));
        assert!(open(&f, &messy).is_ok());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn merge_adds_new_never_overwrites_and_skips_invalid() {
        let (d, v) = vault_with("rk-merge-src");
        let (kit, words) = new_kit();
        let mut c = open(&seal(&kit, &v, "PC1", 1).unwrap(), &words).unwrap();
        let d2 = tmpdir("rk-merge-dst");
        let mut t = Vault::open_at(&d2, &StaticKey([4; 32])).unwrap();
        t.put(secret("API_KEY", "already-here-value")).unwrap();
        c.secrets.push(secret("NEW_ONE", "new-one-value-xx"));
        c.secrets.push(secret("bad name", "x"));
        c.actions.push(cmd("needs_missing", &d.to_string_lossy(), "NOPE"));
        c.actions.push(cmd("refused", &d.to_string_lossy(), "NEW_ONE"));
        let m = t.merge(c, |a| a.name != "refused").unwrap();
        assert_eq!((m.added_secrets, m.added_actions), (1, 1));
        assert_eq!(m.skipped, ["API_KEY", "bad name", "needs_missing", "refused"]);
        let r = Vault::open_at(&d2, &StaticKey([4; 32])).unwrap();
        assert_eq!(r.get("API_KEY").unwrap().value, "already-here-value");
        assert_eq!(r.get("NEW_ONE").unwrap().value, "new-one-value-xx");
        assert_eq!(r.list_actions().len(), 1);
        std::fs::remove_dir_all(d).unwrap();
        std::fs::remove_dir_all(d2).unwrap();
    }

    #[test]
    fn merge_is_atomic() {
        let (d, v) = vault_with("rk-atomic-src");
        let (kit, words) = new_kit();
        let c = open(&seal(&kit, &v, "PC1", 1).unwrap(), &words).unwrap();
        let d2 = tmpdir("rk-atomic-dst");
        let mut t = Vault::open_at(&d2, &StaticKey([4; 32])).unwrap();
        t.put(secret("OTHER", "other-value-1")).unwrap();
        let before = std::fs::read(d2.join("vault.bin")).unwrap();
        // a folder where save writes its temp file makes the save fail
        std::fs::create_dir(d2.join(format!("vault.bin.{}.tmp", std::process::id()))).unwrap();
        assert!(t.merge(c, |_| true).is_err());
        assert_eq!(t.list().len(), 1);
        assert!(t.list_actions().is_empty());
        assert_eq!(std::fs::read(d2.join("vault.bin")).unwrap(), before);
        std::fs::remove_dir_all(d).unwrap();
        std::fs::remove_dir_all(d2).unwrap();
    }
}

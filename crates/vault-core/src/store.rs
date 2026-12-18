use crate::actions::{Action, ActionInfo};
use crate::{Error, KeySource, Result};
use chacha20poly1305::{
    aead::{Aead, AeadCore, OsRng},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8] = b"PVLT1";
const NONCE_LEN: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Login,
    ApiKey,
    AccessToken,
    ServiceToken,
    DatabaseUrl,
    SshKey,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Secret {
    pub name: String,
    pub kind: Kind,
    pub value: String,
    pub username: Option<String>,
    pub url: Option<String>,
    pub note: Option<String>,
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secret")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("value", &"***")
            .field("username", &self.username)
            .field("url", &self.url)
            .field("note", &self.note)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretInfo {
    pub name: String,
    pub kind: Kind,
    pub username: Option<String>,
    pub url: Option<String>,
}

/// `^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`
pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..].iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

#[derive(Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    secrets: Vec<Secret>,
    #[serde(default)] // version 1 files have no actions
    actions: Vec<Action>,
    #[serde(default)]
    generation: u64,
}

pub struct Vault {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    pub(crate) secrets: Vec<Secret>,
    pub(crate) actions: Vec<Action>,
    /// File generation must not drop below this (keychain value at open, then our own saves).
    generation: u64,
    keeper: Option<Box<dyn Fn(u64) -> Result<()> + Send + Sync>>,
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault").field("path", &self.path).field("secrets", &self.secrets.len()).finish()
    }
}

fn default_dir() -> Result<PathBuf> {
    if let Some(h) = std::env::var_os("PVAULT_HOME") {
        return Ok(PathBuf::from(h));
    }
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
    };
    base.map(|b| b.join("plexar-vault"))
        .ok_or_else(|| Error::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "no vault directory (set PVAULT_HOME)")))
}

impl Vault {
    pub fn open(key: &dyn KeySource) -> Result<Vault> {
        Vault::open_at(&default_dir()?, key)
    }

    pub fn open_at(dir: &Path, key: &dyn KeySource) -> Result<Vault> {
        let generation = key.generation()?.unwrap_or(0);
        let keeper = key.gen_keeper();
        let key = Zeroizing::new(key.load_or_create()?);
        let path = dir.join("vault.bin");
        let mut v = Vault { path, key, secrets: Vec::new(), actions: Vec::new(), generation, keeper };
        v.reload()?;
        Ok(v)
    }

    pub fn list(&self) -> Vec<SecretInfo> {
        // secrets kept sorted by name
        self.secrets
            .iter()
            .map(|s| SecretInfo { name: s.name.clone(), kind: s.kind, username: s.username.clone(), url: s.url.clone() })
            .collect()
    }

    /// File generation of the loaded state (SPEC 9.14 snapshot version).
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn get(&self, name: &str) -> Option<&Secret> {
        self.secrets.iter().find(|s| s.name == name)
    }

    /// Re-read the file so a long-lived handle (desktop app) does not overwrite secrets written by another process.
    pub fn reload(&mut self) -> Result<()> {
        // shortcut: last-writer-wins between reload and rename; add a file lock if two writers ever race in practice
        match std::fs::read(&self.path) {
            Ok(bytes) => {
                let f = decrypt(&self.key, &bytes)?;
                if f.generation < self.generation {
                    return Err(Error::Rollback);
                }
                (self.secrets, self.actions, self.generation) = (f.secrets, f.actions, f.generation);
            }
            // a deleted file after a known save is a rollback to the empty vault
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && self.generation > 0 => return Err(Error::Rollback),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    pub fn put(&mut self, s: Secret) -> Result<()> {
        if !valid_name(&s.name) {
            return Err(Error::BadName);
        }
        self.reload()?;
        match self.secrets.binary_search_by(|x| x.name.cmp(&s.name)) {
            Ok(i) => self.secrets[i] = s,
            Err(i) => self.secrets.insert(i, s),
        }
        self.save()
    }

    /// Like `put`, but refuses to overwrite: Error::Exists(name) (CLI, SPEC §7.2).
    pub fn put_new(&mut self, s: Secret) -> Result<()> {
        self.reload()?;
        if self.get(&s.name).is_some() {
            return Err(Error::Exists(s.name));
        }
        self.put(s)
    }

    /// Edit a secret in place: rename and change its details. An empty value and a missing note keep the old ones.
    /// Refused if the new name is taken or an action would no longer be valid (it uses the old name, or the value got too short).
    pub fn edit(&mut self, old: &str, mut s: Secret) -> Result<()> {
        if !valid_name(&s.name) {
            return Err(Error::BadName);
        }
        self.reload()?;
        let i = self.secrets.iter().position(|x| x.name == old).ok_or_else(|| Error::UnknownSecret(old.to_string()))?;
        if s.name != old && self.get(&s.name).is_some() {
            return Err(Error::Exists(s.name));
        }
        if s.value.is_empty() {
            s.value = self.secrets[i].value.clone();
        }
        if s.note.is_none() {
            s.note = self.secrets[i].note.clone();
        }
        let before = self.secrets.clone();
        self.secrets.remove(i);
        let j = self.secrets.binary_search_by(|x| x.name.cmp(&s.name)).unwrap_err();
        self.secrets.insert(j, s);
        if self.actions.iter().any(|a| a.validate(self).is_err()) {
            self.secrets = before;
            return Err(Error::InvalidAction("an action uses this secret; change or remove the action first"));
        }
        self.save()
    }

    pub fn remove(&mut self, name: &str) -> Result<bool> {
        self.reload()?;
        let Some(i) = self.secrets.iter().position(|s| s.name == name) else { return Ok(false) };
        self.secrets.remove(i);
        self.save()?;
        Ok(true)
    }

    pub fn list_actions(&self) -> Vec<ActionInfo> {
        self.actions.iter().map(|a| ActionInfo { name: a.name.clone(), description: a.description.clone(), kind: a.kind.clone(), ask_phone: a.ask_phone, run_as_user: a.run_as_user }).collect()
    }

    pub(crate) fn action(&self, name: &str) -> Option<&Action> {
        self.actions.iter().find(|a| a.name == name)
    }

    pub fn put_action(&mut self, a: Action) -> Result<()> {
        self.reload()?;
        a.validate(self)?;
        match self.actions.binary_search_by(|x| x.name.cmp(&a.name)) {
            Ok(i) => self.actions[i] = a,
            Err(i) => self.actions.insert(i, a),
        }
        self.save()
    }

    pub fn remove_action(&mut self, name: &str) -> Result<bool> {
        self.reload()?;
        let Some(i) = self.actions.iter().position(|a| a.name == name) else { return Ok(false) };
        self.actions.remove(i);
        self.save()?;
        Ok(true)
    }

    pub fn values(&self) -> Vec<&str> {
        self.secrets.iter().map(|s| s.value.as_str()).collect()
    }

    pub(crate) fn save(&mut self) -> Result<()> {
        let generation = self.generation + 1;
        let mut json = serde_json::to_vec(&StoreFile { version: 2, secrets: self.secrets.clone(), actions: self.actions.clone(), generation }).map_err(|_| Error::Corrupt)?;
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let ct = cipher.encrypt(&nonce, json.as_slice()).map_err(|_| Error::Decrypt);
        json.zeroize();
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct?);
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.path.with_extension(format!("bin.{}.tmp", std::process::id()));
        std::fs::write(&tmp, &out)?;
        std::fs::rename(&tmp, &self.path)?;
        self.generation = generation;
        if let Some(k) = &self.keeper {
            k(generation)?;
        }
        Ok(())
    }
}

fn decrypt(key: &[u8; 32], bytes: &[u8]) -> Result<StoreFile> {
    let rest = bytes.strip_prefix(MAGIC).filter(|r| r.len() >= NONCE_LEN).ok_or(Error::Corrupt)?;
    let (nonce, ct) = rest.split_at(NONCE_LEN);
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new(key.into()).decrypt(XNonce::from_slice(nonce), ct).map_err(|_| Error::Decrypt)?,
    );
    // serde_json errors can quote input, so drop the message (I4).
    let mut file: StoreFile = serde_json::from_slice(&plain).map_err(|_| Error::Corrupt)?;
    file.secrets.sort_by(|a, b| a.name.cmp(&b.name));
    file.actions.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(file)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::StaticKey;

    pub fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pvault-test-{tag}-{}-{:?}", std::process::id(), std::time::Instant::now()).replace([':', ' ', '.'], "_"));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    pub fn secret(name: &str, value: &str) -> Secret {
        Secret { name: name.into(), kind: Kind::ApiKey, value: value.into(), username: None, url: None, note: None }
    }

    #[test]
    fn edit_renames_keeps_value_and_guards_actions() {
        let dir = tmpdir("edit");
        let k = StaticKey([4; 32]);
        let mut v = Vault::open_at(&dir, &k).unwrap();
        v.put(Secret { note: Some("n".into()), ..secret("OLD.", "value-1234") }).unwrap();
        v.put(secret("TAKEN", "value-5678")).unwrap();
        // rename with blank value and note: both kept
        v.edit("OLD.", secret("NEW", "")).unwrap();
        let s = v.get("NEW").unwrap();
        assert_eq!((s.value.as_str(), s.note.as_deref()), ("value-1234", Some("n")));
        assert!(v.get("OLD.").is_none());
        assert!(matches!(v.edit("NEW", secret("TAKEN", "")), Err(Error::Exists(_))));
        assert!(matches!(v.edit("MISSING", secret("X", "")), Err(Error::UnknownSecret(_))));
        // an action that uses the secret blocks a rename and a too-short value, but not a new valid value
        v.put_action(Action { name: "a".into(), description: String::new(), ask_phone: false, run_as_user: false, kind: crate::ActionKind::Http {
            method: "GET".into(), base_url: "https://example.com".into(), header: "Authorization".into(), template: "Bearer {secret}".into(),
            secret: "NEW".into(), allow_body: false, return_fields: vec![] } }).unwrap();
        assert!(matches!(v.edit("NEW", secret("NEWER", "")), Err(Error::InvalidAction(_))));
        assert!(matches!(v.edit("NEW", secret("NEW", "short")), Err(Error::InvalidAction(_))));
        v.edit("NEW", secret("NEW", "value-9999")).unwrap();
        assert_eq!(Vault::open_at(&dir, &k).unwrap().get("NEW").unwrap().value, "value-9999");
    }

    #[test]
    fn two_handles_do_not_drop_each_others_writes() {
        let dir = tmpdir("twohandles");
        let k = StaticKey([3; 32]);
        let mut a = Vault::open_at(&dir, &k).unwrap();
        let mut b = Vault::open_at(&dir, &k).unwrap(); // stale: opened before a writes
        a.put(secret("FROM_A", "aaaa1111")).unwrap();
        b.put(secret("FROM_B", "bbbb2222")).unwrap();
        let names: Vec<_> = Vault::open_at(&dir, &k).unwrap().list().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["FROM_A", "FROM_B"]);
    }

    #[test]
    fn roundtrip_and_no_plaintext_on_disk() {
        let d = tmpdir("rt");
        let mut v = Vault::open_at(&d, &StaticKey([7; 32])).unwrap();
        v.put(secret("B_KEY", "plaintext-sentinel-value-123")).unwrap();
        v.put(secret("A_KEY", "other-value")).unwrap();
        let raw = std::fs::read(d.join("vault.bin")).unwrap();
        assert!(raw.starts_with(b"PVLT1"));
        assert!(!raw.windows(28).any(|w| w == b"plaintext-sentinel-value-123"));
        let v2 = Vault::open_at(&d, &StaticKey([7; 32])).unwrap();
        assert_eq!(v2.list().iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["A_KEY", "B_KEY"]);
        assert_eq!(v2.get("B_KEY").unwrap().value, "plaintext-sentinel-value-123");
        assert_eq!(v2.values().len(), 2);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn wrong_key_is_decrypt_error() {
        let d = tmpdir("wk");
        Vault::open_at(&d, &StaticKey([1; 32])).unwrap().put(secret("X", "abcdef")).unwrap();
        assert!(matches!(Vault::open_at(&d, &StaticKey([2; 32])), Err(Error::Decrypt)));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn upsert_remove_badname() {
        let d = tmpdir("ur");
        let mut v = Vault::open_at(&d, &StaticKey([3; 32])).unwrap();
        v.put(secret("K", "v1v1")).unwrap();
        v.put(secret("K", "v2v2")).unwrap();
        assert_eq!(v.list().len(), 1);
        assert_eq!(v.get("K").unwrap().value, "v2v2");
        assert!(v.remove("K").unwrap());
        assert!(!v.remove("K").unwrap());
        for bad in ["", "1abc", "a b", "a/b", &"a".repeat(129)] {
            assert!(matches!(v.put(secret(bad, "x")), Err(Error::BadName)));
        }
        assert!(valid_name(&"a".repeat(128)));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn v1_file_loads_and_save_writes_v2() {
        let d = tmpdir("v1");
        let key = [5u8; 32];
        let json = br#"{"version":1,"secrets":[{"name":"OLD","kind":"api_key","value":"old-value","username":null,"url":null,"note":null}]}"#;
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let mut raw = MAGIC.to_vec();
        raw.extend_from_slice(&nonce);
        raw.extend(XChaCha20Poly1305::new((&key).into()).encrypt(&nonce, json.as_slice()).unwrap());
        std::fs::write(d.join("vault.bin"), raw).unwrap();
        let mut v = Vault::open_at(&d, &StaticKey(key)).unwrap();
        assert_eq!(v.get("OLD").unwrap().value, "old-value");
        assert!(v.list_actions().is_empty());
        v.put(secret("NEW", "new-value")).unwrap();
        let bytes = std::fs::read(d.join("vault.bin")).unwrap();
        let plain = XChaCha20Poly1305::new((&key).into()).decrypt(XNonce::from_slice(&bytes[5..29]), &bytes[29..]).unwrap();
        let f: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(f["version"], 2);
        assert!(f["actions"].as_array().unwrap().is_empty());
        std::fs::remove_dir_all(d).unwrap();
    }

    /// StaticKey plus an in-memory keychain generation shared between handles.
    struct MemKey(StaticKey, std::sync::Arc<std::sync::Mutex<Option<u64>>>);
    impl KeySource for MemKey {
        fn load_or_create(&self) -> Result<[u8; 32]> {
            self.0.load_or_create()
        }
        fn generation(&self) -> Result<Option<u64>> {
            Ok(*self.1.lock().unwrap())
        }
        fn set_generation(&self, g: u64) -> Result<()> {
            let mut m = self.1.lock().unwrap();
            *m = Some(m.map_or(g, |o| o.max(g)));
            Ok(())
        }
        fn gen_keeper(&self) -> Option<Box<dyn Fn(u64) -> Result<()> + Send + Sync>> {
            let m = self.1.clone();
            Some(Box::new(move |g| MemKey(StaticKey([0; 32]), m.clone()).set_generation(g)))
        }
    }

    #[test]
    fn rollback_detected_on_open_and_reload() {
        let d = tmpdir("rollback");
        let k = MemKey(StaticKey([6; 32]), Default::default());
        let mut v = Vault::open_at(&d, &k).unwrap();
        v.put(secret("A", "aaaa")).unwrap();
        let old = std::fs::read(d.join("vault.bin")).unwrap();
        v.put(secret("B", "bbbb")).unwrap();
        v.put(secret("C", "cccc")).unwrap();
        assert_eq!(k.generation().unwrap(), Some(3));
        std::fs::write(d.join("vault.bin"), &old).unwrap();
        assert!(matches!(Vault::open_at(&d, &k), Err(Error::Rollback)));
        assert!(matches!(v.put(secret("D", "dddd")), Err(Error::Rollback)));
        // missing keychain entry => accept
        assert!(Vault::open_at(&d, &MemKey(StaticKey([6; 32]), Default::default())).is_ok());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn rollback_when_file_deleted_after_known_generation() {
        let d = tmpdir("rollbackdel");
        let k = MemKey(StaticKey([6; 32]), Default::default());
        let mut v = Vault::open_at(&d, &k).unwrap();
        v.put(secret("A", "aaaa")).unwrap();
        std::fs::remove_file(d.join("vault.bin")).unwrap();
        assert!(matches!(v.put(secret("B", "bbbb")), Err(Error::Rollback))); // in-memory generation
        assert!(matches!(Vault::open_at(&d, &k), Err(Error::Rollback))); // keychain generation
        k.set_generation(0).unwrap();
        assert_eq!(k.generation().unwrap(), Some(1)); // never lowered
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn put_new_refuses_existing() {
        let d = tmpdir("putnew");
        let mut v = Vault::open_at(&d, &StaticKey([3; 32])).unwrap();
        v.put_new(secret("K", "v1v1")).unwrap();
        assert!(matches!(v.put_new(secret("K", "v2v2")), Err(Error::Exists(n)) if n == "K"));
        assert_eq!(v.get("K").unwrap().value, "v1v1");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn debug_hides_value() {
        let s = secret("N", "super-secret-debug-value");
        let out = format!("{s:?} {s:#?}");
        assert!(!out.contains("super-secret-debug-value"));
        assert!(out.contains("***"));
    }
}

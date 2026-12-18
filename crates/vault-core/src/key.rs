use crate::{Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use chacha20poly1305::{aead::OsRng, KeyInit, XChaCha20Poly1305};
use zeroize::Zeroizing;

pub trait KeySource {
    fn load_or_create(&self) -> Result<[u8; 32]>;
    /// Highest vault generation seen (rollback detection, SPEC §7.2); Ok(None) = unknown, accept.
    fn generation(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    /// Records `g`; never lowers the stored value.
    fn set_generation(&self, _g: u64) -> Result<()> {
        Ok(())
    }
    /// Writer the Vault keeps to record the generation after each save (it outlives the borrowed KeySource).
    fn gen_keeper(&self) -> Option<Box<dyn Fn(u64) -> Result<()> + Send + Sync>> {
        None
    }
}

/// Master key in the OS keychain: service = `PVAULT_KEYRING_SERVICE` or `plexar-vault`, user = `master`,
/// secret = `<base64 key>` or `<base64 key>;g=<generation>` (one entry, so deleting it drops both).
pub struct KeyringKey;

/// Fixed key, for tests only.
pub struct StaticKey(pub [u8; 32]);

impl KeySource for StaticKey {
    fn load_or_create(&self) -> Result<[u8; 32]> {
        Ok(self.0)
    }
}

pub(crate) fn keyring_service() -> String {
    std::env::var("PVAULT_KEYRING_SERVICE").unwrap_or_else(|_| "plexar-vault".into())
}

fn kerr(e: keyring::Error) -> Error {
    Error::Keyring(e.to_string())
}

fn entry(user: &str) -> Result<keyring::Entry> {
    keyring::Entry::new(&keyring_service(), user).map_err(kerr)
}

/// Ok(None) only for NoEntry; any other keychain error fails closed.
fn read(user: &str) -> Result<Option<Zeroizing<String>>> {
    match entry(user)?.get_password() {
        Ok(s) => Ok(Some(Zeroizing::new(s))),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(kerr(e)),
    }
}

/// Splits the master secret into (base64 key, generation); generation falls back to the pre-R5 `generation` entry.
fn split(master: &str) -> Result<(&str, Option<u64>)> {
    let bad = || Error::Keyring("stored generation is not a number".into());
    match master.trim().split_once(";g=") {
        Some((k, g)) => Ok((k, Some(g.parse().map_err(|_| bad())?))),
        None => {
            let legacy = read("generation")?.map(|g| g.trim().parse::<u64>()).transpose().map_err(|_| bad())?;
            Ok((master.trim(), legacy))
        }
    }
}

impl KeySource for KeyringKey {
    fn load_or_create(&self) -> Result<[u8; 32]> {
        match read("master")? {
            Some(m) => {
                let b64 = m.trim().split_once(";g=").map_or(m.trim(), |(k, _)| k);
                let bytes = Zeroizing::new(STANDARD.decode(b64).map_err(|_| Error::Keyring("stored key is not base64".into()))?);
                bytes.as_slice().try_into().map_err(|_| Error::Keyring("stored key has wrong length".into()))
            }
            None => {
                let key: [u8; 32] = XChaCha20Poly1305::generate_key(&mut OsRng).into();
                entry("master")?.set_password(&STANDARD.encode(key)).map_err(kerr)?;
                Ok(key)
            }
        }
    }

    fn generation(&self) -> Result<Option<u64>> {
        match read("master")? {
            Some(m) => Ok(split(&m)?.1),
            None => Ok(None),
        }
    }

    fn set_generation(&self, g: u64) -> Result<()> {
        let m = read("master")?.ok_or_else(|| Error::Keyring("master key missing".into()))?;
        let (k, old) = split(&m)?;
        let g = old.map_or(g, |o| o.max(g));
        entry("master")?.set_password(&Zeroizing::new(format!("{k};g={g}"))).map_err(kerr)?;
        // migrated into the master entry; drop the old one
        match entry("generation")?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(kerr(e)),
        }
    }

    fn gen_keeper(&self) -> Option<Box<dyn Fn(u64) -> Result<()> + Send + Sync>> {
        Some(Box::new(|g| KeyringKey.set_generation(g)))
    }
}

/// Master key as a DPAPI blob (user scope, no UI) at `path`; plaintext = same `<base64 key>;g=<n>` as KeyringKey.
#[cfg(windows)]
pub struct DpapiKey {
    pub path: std::path::PathBuf,
}

/// DPAPI blob helpers, also used by the service for its `service-sign` key.
#[cfg(windows)]
pub mod dpapi {
    use crate::{Error, Result};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use zeroize::Zeroizing;

    fn err(m: &str) -> Error {
        Error::Keyring(format!("dpapi: {m}"))
    }

    fn call(data: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>> {
        let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        // SAFETY: input points at live memory; out is filled by the OS and freed with LocalFree below.
        let ok = unsafe {
            if protect {
                CryptProtectData(&input, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            } else {
                CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            }
        };
        if ok == 0 {
            return Err(err(if protect { "protect failed" } else { "key file unreadable or corrupt" }));
        }
        // SAFETY: on success out.pbData holds out.cbData bytes allocated by LocalAlloc.
        unsafe {
            let buf = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
            let v = Zeroizing::new(buf.to_vec());
            zeroize::Zeroize::zeroize(buf);
            LocalFree(out.pbData as _);
            Ok(v)
        }
    }

    pub fn read(path: &std::path::Path) -> Result<Option<Zeroizing<String>>> {
        let blob = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let plain = call(&blob, false)?;
        let s = std::str::from_utf8(&plain).map_err(|_| err("key file unreadable or corrupt"))?;
        Ok(Some(Zeroizing::new(s.to_owned())))
    }

    /// Atomic: temp file + rename, so a crash never leaves a half-written key.
    pub fn write(path: &std::path::Path, plain: &str) -> Result<()> {
        let blob = call(plain.as_bytes(), true)?;
        let tmp = path.with_extension("dpapi.tmp");
        std::fs::write(&tmp, &*blob)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[cfg(windows)]
fn split_dpapi(m: &str) -> Result<(&str, Option<u64>)> {
    match m.trim().split_once(";g=") {
        Some((k, g)) => Ok((k, Some(g.parse().map_err(|_| Error::Keyring("stored generation is not a number".into()))?))),
        None => Ok((m.trim(), None)),
    }
}

#[cfg(windows)]
impl KeySource for DpapiKey {
    fn load_or_create(&self) -> Result<[u8; 32]> {
        match dpapi::read(&self.path)? {
            Some(m) => {
                let bytes = Zeroizing::new(STANDARD.decode(split_dpapi(&m)?.0).map_err(|_| Error::Keyring("stored key is not base64".into()))?);
                bytes.as_slice().try_into().map_err(|_| Error::Keyring("stored key has wrong length".into()))
            }
            None => {
                let key: [u8; 32] = XChaCha20Poly1305::generate_key(&mut OsRng).into();
                dpapi::write(&self.path, &Zeroizing::new(STANDARD.encode(key)))?;
                Ok(key)
            }
        }
    }

    fn generation(&self) -> Result<Option<u64>> {
        match dpapi::read(&self.path)? {
            Some(m) => Ok(split_dpapi(&m)?.1),
            None => Ok(None),
        }
    }

    fn set_generation(&self, g: u64) -> Result<()> {
        let m = dpapi::read(&self.path)?.ok_or_else(|| Error::Keyring("master key missing".into()))?;
        let (k, old) = split_dpapi(&m)?;
        let g = old.map_or(g, |o| o.max(g));
        dpapi::write(&self.path, &Zeroizing::new(format!("{k};g={g}")))
    }

    fn gen_keeper(&self) -> Option<Box<dyn Fn(u64) -> Result<()> + Send + Sync>> {
        let path = self.path.clone();
        Some(Box::new(move |g| DpapiKey { path: path.clone() }.set_generation(g)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The only test touching the real keychain; opt-in so CI never writes to it.
    #[test]
    fn keyring_roundtrip() {
        if std::env::var("PVAULT_TEST_KEYRING").as_deref() != Ok("1") {
            return;
        }
        let svc = format!("plexar-vault-test-{}", std::process::id());
        std::env::set_var("PVAULT_KEYRING_SERVICE", &svc);
        let a = KeyringKey.load_or_create().unwrap();
        let b = KeyringKey.load_or_create().unwrap();
        assert_eq!(KeyringKey.generation().unwrap(), None);
        KeyringKey.set_generation(7).unwrap();
        KeyringKey.set_generation(3).unwrap(); // never lowers
        assert_eq!(KeyringKey.generation().unwrap(), Some(7));
        assert_eq!(KeyringKey.load_or_create().unwrap(), a);
        keyring::Entry::new(&svc, "master").unwrap().delete_credential().unwrap();
        assert_eq!(a, b);
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_roundtrip() {
        let dir = std::env::temp_dir().join(format!("pvault-dpapi-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let k = DpapiKey { path: dir.join("key.dpapi") };
        assert_eq!(k.generation().unwrap(), None);
        let a = k.load_or_create().unwrap();
        assert_eq!(k.load_or_create().unwrap(), a);
        let raw = std::fs::read(&k.path).unwrap();
        let b64 = STANDARD.encode(a);
        assert!(!raw.windows(b64.len()).any(|w| w == b64.as_bytes()));
        k.set_generation(7).unwrap();
        k.set_generation(3).unwrap(); // never lowers
        assert_eq!(k.generation().unwrap(), Some(7));
        (k.gen_keeper().unwrap())(9).unwrap();
        assert_eq!(k.generation().unwrap(), Some(9));
        assert_eq!(DpapiKey { path: k.path.clone() }.load_or_create().unwrap(), a);
        std::fs::write(&k.path, b"garbage").unwrap();
        assert!(k.load_or_create().is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

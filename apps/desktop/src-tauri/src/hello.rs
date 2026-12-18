//! Windows Hello key for approving privileged service ops (SPEC §8.2, §8.3).
use std::path::PathBuf;

const KEY_NAME: &str = "PlexarVault";

/// `%LOCALAPPDATA%\PlexarVault\hello.pub`: what the elevated `enroll` step copies.
pub fn pub_path() -> Result<PathBuf, String> {
    std::env::var_os("LOCALAPPDATA")
        .map(|d| PathBuf::from(d).join("PlexarVault").join("hello.pub"))
        .ok_or_else(|| "LOCALAPPDATA is not set".to_string())
}

#[cfg(windows)]
mod imp {
    use super::KEY_NAME;
    use windows::core::HSTRING;
    use windows::Security::Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
    use windows::Security::Cryptography::CryptographicBuffer;

    fn status(s: KeyCredentialStatus) -> String {
        match s {
            KeyCredentialStatus::UserCanceled => "Windows Hello was cancelled",
            KeyCredentialStatus::NotFound => "No Windows Hello key yet: set up Windows Hello first",
            KeyCredentialStatus::SecurityDeviceLocked => "Windows Hello is locked: unlock it and try again",
            KeyCredentialStatus::UserPrefersPassword => "Windows Hello needs a PIN or biometric sign-in",
            _ => "Windows Hello failed",
        }
        .to_string()
    }

    fn hello_err(_: windows::core::Error) -> String {
        "Windows Hello is not available on this computer".to_string()
    }

    /// Creates (or replaces) the key and returns its SubjectPublicKeyInfo DER as (base64, bytes).
    pub fn create_key() -> Result<(String, Vec<u8>), String> {
        let r = KeyCredentialManager::RequestCreateAsync(&HSTRING::from(KEY_NAME), KeyCredentialCreationOption::ReplaceExisting)
            .and_then(|op| op.join())
            .map_err(hello_err)?;
        let s = r.Status().map_err(hello_err)?;
        if s != KeyCredentialStatus::Success {
            return Err(status(s));
        }
        // Default blob type is X509 SubjectPublicKeyInfo.
        let key = r.Credential().and_then(|c| c.RetrievePublicKeyWithDefaultBlobType()).map_err(hello_err)?;
        let mut der = windows::core::Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&key, &mut der).map_err(hello_err)?;
        Ok((CryptographicBuffer::EncodeToBase64String(&key).map_err(hello_err)?.to_string(), der.to_vec()))
    }

    /// Signs `msg` (RSA-PKCS1v15-SHA256) with the Hello key; returns base64.
    pub fn sign(msg: &str) -> Result<String, String> {
        let r = KeyCredentialManager::OpenAsync(&HSTRING::from(KEY_NAME)).and_then(|op| op.join()).map_err(hello_err)?;
        let s = r.Status().map_err(hello_err)?;
        if s != KeyCredentialStatus::Success {
            return Err(status(s));
        }
        let buf = CryptographicBuffer::CreateFromByteArray(msg.as_bytes()).map_err(hello_err)?;
        let res = r.Credential().and_then(|c| c.RequestSignAsync(&buf)).and_then(|op| op.join()).map_err(hello_err)?;
        let s = res.Status().map_err(hello_err)?;
        if s != KeyCredentialStatus::Success {
            return Err(status(s));
        }
        Ok(CryptographicBuffer::EncodeToBase64String(&res.Result().map_err(hello_err)?).map_err(hello_err)?.to_string())
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn create_key() -> Result<(String, Vec<u8>), String> {
        Err("Windows Hello is only available on Windows".into())
    }
    pub fn sign(_msg: &str) -> Result<String, String> {
        Err("Windows Hello is only available on Windows".into())
    }
}

pub use imp::sign;

/// SHA-256 of the DER public key as hex in groups of 4: what `enroll` shows (SPEC §8.6).
pub fn fingerprint(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hex: Vec<String> = Sha256::digest(der).iter().map(|b| format!("{b:02x}")).collect();
    hex.chunks(2).map(|c| c.concat()).collect::<Vec<_>>().join(" ")
}

/// Creates the Hello key and writes its public key to `pub_path()`; returns its fingerprint.
pub fn create_key() -> Result<String, String> {
    let (b64, der) = imp::create_key()?;
    let path = pub_path()?;
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| format!("could not write the public key: {e}"))?;
    std::fs::write(&path, b64).map_err(|e| format!("could not write the public key: {e}"))?;
    Ok(fingerprint(&der))
}

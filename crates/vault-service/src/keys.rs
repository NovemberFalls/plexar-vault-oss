//! Vault-minted signing keys (SPEC 7.5): the private key and its password never leave the service.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rsa::rand_core::{OsRng, RngCore};
use vault_core::{valid_name, Kind, Secret, Vault};
use zeroize::Zeroizing;

const NOTE: &str = "Tauri updater private key, minted by Plexar Vault";

/// 32 base62 chars from the OS RNG (rejection sampling, no modulo bias).
fn password() -> Zeroizing<String> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut p = Zeroizing::new(String::with_capacity(32));
    let mut b = Zeroizing::new([0u8; 64]);
    while p.len() < 32 {
        OsRng.fill_bytes(b.as_mut());
        for &x in b.iter().filter(|&&x| x < 248) {
            if p.len() < 32 {
                p.push(A[(x % 62) as usize] as char);
            }
        }
    }
    p
}

fn secret(name: &str, value: &str, note: Option<&str>) -> Secret {
    Secret { name: name.into(), kind: Kind::ServiceToken, value: value.into(), username: None, url: None, note: note.map(Into::into) }
}

/// Stores `<name>` (base64 secret-key box) and `<name>_PASSWORD`; returns the base64 public-key box.
pub fn mint(v: &mut Vault, name: &str, kind: &str) -> Result<String, String> {
    let pw_name = format!("{name}_PASSWORD");
    if kind != "tauri-updater" || !valid_name(name) || !valid_name(&pw_name) {
        return Err("bad args".into());
    }
    v.reload().map_err(|_| "refused".to_string())?;
    if v.get(name).is_some() || v.get(&pw_name).is_some() {
        return Err("a secret with that name already exists".into());
    }
    let pw = password();
    // shortcut: minisign takes the password as a plain String it does not wipe; upgrade if the crate takes Zeroizing
    let kp = minisign::KeyPair::generate_encrypted_keypair(Some(pw.to_string())).map_err(|_| "key generation failed".to_string())?;
    let sk = Zeroizing::new(B64.encode(kp.sk.to_box(None).map_err(|_| "key generation failed".to_string())?.to_string()));
    let pubkey = B64.encode(kp.pk.to_box().map_err(|_| "key generation failed".to_string())?.to_string());
    v.put_new(secret(name, &sk, Some(NOTE))).map_err(|_| "refused".to_string())?;
    if v.put_new(secret(&pw_name, &pw, None)).is_err() {
        let _ = v.remove(name);
        return Err("refused".into());
    }
    Ok(pubkey)
}

/// Decrypts `<name>` with `<name>_PASSWORD` inside the service and returns its base64 public-key box.
pub fn public_key(v: &mut Vault, name: &str) -> Result<String, String> {
    let bad = || "no signing key with that name".to_string();
    v.reload().map_err(|_| bad())?;
    let sk = Zeroizing::new(B64.decode(&v.get(name).ok_or_else(bad)?.value).map_err(|_| bad())?);
    let pw = Zeroizing::new(v.get(&format!("{name}_PASSWORD")).ok_or_else(bad)?.value.clone());
    let sk = minisign::SecretKeyBox::from_string(std::str::from_utf8(&sk).map_err(|_| bad())?).map_err(|_| bad())?;
    let sk = sk.into_secret_key(Some(pw.to_string())).map_err(|_| bad())?;
    let pk = minisign::PublicKey::from_secret_key(&sk).map_err(|_| bad())?;
    Ok(B64.encode(pk.to_box().map_err(|_| bad())?.to_string()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn password_is_32_base62() {
        let (a, b) = (super::password(), super::password());
        assert!(a.len() == 32 && a.bytes().all(|c| c.is_ascii_alphanumeric()) && *a != *b);
    }
}

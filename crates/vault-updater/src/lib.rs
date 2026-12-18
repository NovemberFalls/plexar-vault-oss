//! Self-update logic (SPEC §11): signed manifest, sha256-checked files, swap with `.old` copies, rollback.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The release public key compiled into the updater (SPEC §11).
pub const RELEASE_PUB: &str = include_str!("../release.pub");
pub const PLACEHOLDER: &str = "REPLACE_WITH_VAULT_RELEASE_KEY_PUBKEY";
pub const FEED: &str = "https://vault-remote.plexar.tech/v1/updates/latest.json";
/// The only files an update may write; any other name refuses the whole manifest.
pub const NAMES: [&str; 4] = ["pvault-service.exe", "pvault.exe", "pvault-mcp.exe", "Plexar Vault.exe"];
const MANIFEST_MAX: u64 = 1 << 20;
const FILE_MAX: u64 = 512 << 20;

/// The vault service as the updater drives it; tests use a fake.
pub trait Services {
    fn stop(&self) -> Result<(), String>;
    fn start(&self) -> Result<(), String>;
    /// The running service's `status.version`, or None if it does not answer.
    fn version(&self) -> Option<String>;
}

pub struct Updater<S> {
    pub feed: String,
    pub pubkey: String,
    pub install_dir: PathBuf,
    pub staging: PathBuf,
    pub svc: S,
    pub ready_timeout: Duration,
}

#[derive(Deserialize)]
struct Manifest {
    version: String,
    #[serde(default)]
    date: String,
    #[serde(default)]
    notes_md: String,
    #[serde(default)]
    min_from: Option<String>,
    files: Vec<FileEntry>,
}

#[derive(Deserialize)]
struct FileEntry {
    name: String,
    sha256: String,
    url: String,
}

/// Plain `major.minor.patch`; anything else (pre-release, build tags) is not a version we install.
pub fn ver(s: &str) -> Option<(u64, u64, u64)> {
    let mut p = s.split('.').map(|x| if x.is_empty() || !x.bytes().all(|b| b.is_ascii_digit()) { None } else { x.parse().ok() });
    let v = (p.next()??, p.next()??, p.next()??);
    p.next().is_none().then_some(v)
}

/// `scheme://host[:port]` of a URL, for the same-host rule.
fn origin(url: &str) -> Option<&str> {
    let rest = url.find("://")? + 3;
    let end = url[rest..].find(['/', '?', '#']).map_or(url.len(), |i| rest + i);
    (end > rest).then(|| &url[..end])
}

fn get(url: &str, max: u64) -> Result<Vec<u8>, String> {
    let resp = ureq::AgentBuilder::new().timeout(Duration::from_secs(60)).redirects(0).build().get(url).call().map_err(|_| "download failed".to_string())?;
    let mut body = Vec::new();
    resp.into_reader().take(max + 1).read_to_end(&mut body).map_err(|_| "download failed".to_string())?;
    if body.len() as u64 > max {
        return Err("download too large".into());
    }
    Ok(body)
}

impl<S: Services> Updater<S> {
    fn key(&self) -> Result<minisign::PublicKey, String> {
        if self.pubkey.contains(PLACEHOLDER) {
            return Err("updates not configured".into());
        }
        // Accepts a minisign .pub box or the bare base64 line: the key is the last non-empty line.
        let line = self.pubkey.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("");
        minisign::PublicKey::from_base64(line).map_err(|_| "updates not configured".to_string())
    }

    fn current(&self) -> Result<String, String> {
        self.svc.version().ok_or_else(|| "vault service is not running".to_string())
    }

    /// Download, verify the signature of the exact bytes, then validate names, hosts and versions.
    fn manifest(&self) -> Result<Manifest, String> {
        let pk = self.key()?;
        let body = get(&self.feed, MANIFEST_MAX)?;
        let sig = get(&format!("{}.sig", self.feed), 4096)?;
        verify_sig(&pk, &sig, &body)?;
        let m: Manifest = serde_json::from_slice(&body).map_err(|_| "bad manifest")?;
        let feed_origin = origin(&self.feed).ok_or("bad feed")?;
        let mut seen = Vec::new();
        for f in &m.files {
            if !NAMES.contains(&f.name.as_str()) || seen.contains(&&f.name) || origin(&f.url) != Some(feed_origin) || f.sha256.len() != 64 {
                return Err("bad manifest".into());
            }
            seen.push(&f.name);
        }
        if ver(&m.version).is_none() || m.min_from.as_deref().is_some_and(|v| ver(v).is_none()) {
            return Err("bad manifest".into());
        }
        Ok(m)
    }

    /// True when `m` may be installed over `current`.
    fn applies(m: &Manifest, current: &str) -> bool {
        let (Some(new), Some(cur)) = (ver(&m.version), ver(current)) else { return false };
        new > cur && m.min_from.as_deref().and_then(ver).is_none_or(|min| cur >= min)
    }

    /// `check` -> `{current, available?: {version, date, notes_md}}`, or `{current, error}`.
    pub fn check(&self) -> Value {
        let current = self.svc.version().unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
        match self.manifest() {
            Err(e) => json!({"current": current, "error": e}),
            Ok(m) if Self::applies(&m, &current) => json!({"current": current, "available": {"version": m.version, "date": m.date, "notes_md": m.notes_md}}),
            Ok(_) => json!({"current": current}),
        }
    }

    /// `install {version}`: everything is verified before the service is touched.
    pub fn install(&self, version: &str) -> Result<Value, String> {
        let m = self.manifest()?;
        let current = self.current()?;
        if m.version != version || !Self::applies(&m, &current) {
            return Err("that version is not available".into());
        }
        let _ = std::fs::remove_dir_all(&self.staging);
        std::fs::create_dir_all(&self.staging).map_err(|_| "staging failed")?;
        for f in &m.files {
            let body = get(&f.url, FILE_MAX)?;
            let hex: String = Sha256::digest(&body).iter().map(|b| format!("{b:02x}")).collect();
            if !hex.eq_ignore_ascii_case(&f.sha256) {
                let _ = std::fs::remove_dir_all(&self.staging);
                return Err("file hash mismatch".into());
            }
            std::fs::write(self.staging.join(&f.name), body).map_err(|_| "staging failed")?;
        }
        let names: Vec<&str> = m.files.iter().map(|f| f.name.as_str()).collect();
        self.svc.stop()?;
        let mut swapped = Vec::new();
        let res = self.swap(&names, &mut swapped).and_then(|_| self.start_and_wait());
        let _ = std::fs::remove_dir_all(&self.staging);
        if res.is_err() {
            let _ = self.svc.stop();
            restore(&self.install_dir, &swapped);
            let _ = self.svc.start();
            return Err("update failed; the previous version was restored".into());
        }
        Ok(json!({"installed": m.version}))
    }

    fn swap<'a>(&self, names: &[&'a str], swapped: &mut Vec<(&'a str, bool)>) -> Result<(), String> {
        for &name in names {
            let dest = self.install_dir.join(name);
            let old = old_path(&dest);
            let had = dest.exists();
            sweep_stale(&dest);
            if had {
                // A running copy of an older version (e.g. a pvault-mcp still open) locks `.old`
                // against delete but not rename: move it aside so the swap can go on.
                if old.exists() && std::fs::remove_file(&old).is_err() {
                    let mut aside = old.as_os_str().to_owned();
                    aside.push(format!(".{}", std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
                    retry(|| std::fs::rename(&old, &aside)).map_err(|_| "swap failed")?;
                }
                // Rename works even while the exe runs (the desktop app may be open).
                retry(|| std::fs::rename(&dest, &old)).map_err(|_| "swap failed")?;
            }
            swapped.push((name, had));
            retry(|| std::fs::copy(self.staging.join(name), &dest)).map_err(|_| "swap failed")?;
        }
        Ok(())
    }

    fn start_and_wait(&self) -> Result<(), String> {
        self.svc.start()?;
        let deadline = Instant::now() + self.ready_timeout;
        loop {
            if self.svc.version().is_some() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err("service did not come back".into());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

/// A virus scanner opens program files for a moment right after they are written or run, and Windows then refuses a
/// rename or overwrite: try again for up to 5 s before giving up.
fn retry<T>(mut f: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match f() {
            // access denied, sharing violation
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32)) && Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
            r => return r,
        }
    }
}

fn old_path(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".old");
    PathBuf::from(s)
}

/// Best effort: delete `<name>.old.<n>` copies left by earlier swaps once nothing holds them.
fn sweep_stale(dest: &Path) {
    let (Some(dir), Some(name)) = (dest.parent(), dest.file_name().and_then(|n| n.to_str())) else { return };
    let prefix = format!("{name}.old.");
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.file_name().to_str().is_some_and(|n| n.starts_with(&prefix)) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

fn restore(dir: &Path, swapped: &[(&str, bool)]) {
    for &(name, had) in swapped.iter().rev() {
        let dest = dir.join(name);
        let _ = std::fs::remove_file(&dest);
        if had {
            let _ = retry(|| std::fs::rename(old_path(&dest), &dest));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_origins() {
        assert_eq!(ver("0.2.0"), Some((0, 2, 0)));
        assert!(ver("0.10.0") > ver("0.9.9"));
        for bad in ["0.2", "0.2.0.1", "0.2.0-rc1", "v0.2.0", "0..1", ""] {
            assert_eq!(ver(bad), None, "{bad}");
        }
        assert_eq!(origin("https://a.b/v1/x.json"), Some("https://a.b"));
        assert_eq!(origin("http://127.0.0.1:5/f"), Some("http://127.0.0.1:5"));
        assert_ne!(origin("https://a.b.evil/x"), Some("https://a.b"));
        assert_eq!(origin("nope"), None);
    }
}

#[cfg(test)]
mod release_key {
    #[test]
    fn shipped_release_key_parses() {
        let line = super::RELEASE_PUB.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap();
        assert!(!super::RELEASE_PUB.contains(super::PLACEHOLDER));
        minisign::PublicKey::from_base64(line).expect("release.pub must hold the VAULT_RELEASE_KEY public key");
    }
}

/// Accepts a minisign signature box as text, or base64 of it (what `tauri signer sign` writes to .sig).
pub fn verify_sig(pk: &minisign::PublicKey, sig: &[u8], body: &[u8]) -> Result<(), String> {
    use base64::Engine;
    let text = std::str::from_utf8(sig).map_err(|_| "bad signature")?.trim();
    let decoded;
    let text = if text.starts_with("untrusted comment:") {
        text
    } else {
        decoded = base64::engine::general_purpose::STANDARD.decode(text).map_err(|_| "bad signature")?;
        std::str::from_utf8(&decoded).map_err(|_| "bad signature")?
    };
    let sig = minisign::SignatureBox::from_string(text).map_err(|_| "bad signature")?;
    minisign::verify(pk, &sig, Cursor::new(body), true, false, false).map_err(|_| "bad signature".to_string())
}

#[cfg(test)]
mod tauri_sig {
    const PUB: &str = include_str!("../tests/fixtures/test.key.pub");
    const BODY: &[u8] = include_bytes!("../tests/fixtures/manifest.json");
    const SIG: &[u8] = include_bytes!("../tests/fixtures/manifest.json.sig");
    fn pk() -> minisign::PublicKey {
        use base64::Engine;
        let t = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(PUB.trim()).unwrap()).unwrap();
        minisign::PublicKey::from_base64(t.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap()).unwrap()
    }
    #[test]
    fn verifies_real_tauri_signer_output() {
        super::verify_sig(&pk(), SIG, BODY).unwrap();
    }
    #[test]
    fn rejects_tampered_body() {
        assert!(super::verify_sig(&pk(), SIG, b"{\"version\":\"9.9.8\"}").is_err());
    }
}

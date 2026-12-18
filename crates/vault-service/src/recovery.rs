//! The service's recovery kit (SPEC 10.6): the current kit in `<home>\recovery.dpapi`, one pending kit in memory.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vault_core::key::dpapi;
use vault_core::recovery::Kit;
use zeroize::Zeroizing;

const PENDING_TTL: Duration = Duration::from_secs(15 * 60);

#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    #[serde(flatten)]
    kit: Kit,
    created: u64,
}

/// (current kit, pending kit and when it was made)
type Kits = (Option<Stored>, Option<(Kit, Instant)>);

pub struct Recovery {
    path: PathBuf,
    m: Mutex<Kits>,
}

/// SPEC 10.6: the words open everything, so only the installed app (beside the service, where only administrators
/// can write) may ask for recovery_create or restore.
pub fn is_app(caller: &str, service: &std::path::Path) -> bool {
    service.parent().is_some_and(|d| !caller.is_empty() && d.join("Plexar Vault.exe").to_string_lossy().eq_ignore_ascii_case(caller))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Recovery {
    /// An unreadable or corrupt file means no kit; it never stops the service.
    pub fn new(home: &std::path::Path) -> Recovery {
        let path = home.join("recovery.dpapi");
        let cur = dpapi::read(&path).ok().flatten().and_then(|s| serde_json::from_str::<Stored>(&s).ok());
        Recovery { path, m: Mutex::new((cur, None)) }
    }

    /// `status.recovery`: null or {kit_id, created}.
    pub fn status(&self) -> Value {
        self.m.lock().unwrap().0.as_ref().map_or(Value::Null, |s| json!({"kit_id": s.kit.id, "created": s.created}))
    }

    pub fn current(&self) -> Option<Kit> {
        self.m.lock().unwrap().0.as_ref().map(|s| s.kit.clone())
    }

    /// A new pending kit replaces any older pending one; the current kit stays in force.
    pub fn create(&self) -> Value {
        let (kit, words) = vault_core::recovery::new_kit();
        let r = json!({"kit_id": kit.id, "words": words.as_str()});
        self.m.lock().unwrap().1 = Some((kit, Instant::now()));
        r
    }

    /// Makes the pending kit with this id current. A failed write keeps the old kit and the pending one.
    pub fn confirm(&self, kit_id: &str) -> Result<(), String> {
        let mut g = self.m.lock().unwrap();
        let (kit, born) = match g.1.take() {
            Some((k, t)) if k.id == kit_id && t.elapsed() < PENDING_TTL => (k, t),
            other => {
                g.1 = other.filter(|(_, t)| t.elapsed() < PENDING_TTL);
                return Err("unknown or expired recovery kit".into());
            }
        };
        let s = Stored { kit, created: now() };
        if let Err(e) = self.write(&s) {
            g.1 = Some((s.kit, born));
            return Err(e);
        }
        g.0 = Some(s);
        Ok(())
    }

    /// After a restore on a service with no kit: the restore's words become its kit.
    pub fn adopt(&self, kit: Kit) -> Result<(), String> {
        let mut g = self.m.lock().unwrap();
        if g.0.is_some() {
            return Ok(());
        }
        let s = Stored { kit, created: now() };
        self.write(&s)?;
        g.0 = Some(s);
        Ok(())
    }

    fn write(&self, s: &Stored) -> Result<(), String> {
        let text = Zeroizing::new(serde_json::to_string(s).map_err(|_| "could not save the recovery kit".to_string())?);
        dpapi::write(&self.path, &text).map_err(|_| "could not save the recovery kit".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::is_app;
    use std::path::Path;

    #[test]
    fn only_the_installed_app() {
        let svc = Path::new(r"C:\Program Files\PlexarVault\pvault-service.exe");
        assert!(is_app(r"c:\program files\plexarvault\plexar vault.exe", svc));
        for no in ["", r"C:\Users\x\Downloads\Plexar Vault.exe", r"C:\Program Files\PlexarVault\pvault-mcp.exe", r"C:\Program Files\PlexarVault\x\Plexar Vault.exe", r"C:\Program Files\PlexarVault\Plexar Vault.exe.old"] {
            assert!(!is_app(no, svc), "{no}");
        }
    }
}

//! AI-proposed secret imports (SPEC §7.7). A proposal names a file and the names to take from it,
//! never a value: the desktop app reads the file as the user and imports with one approval.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use vault_core::Kind;

const MAX_PENDING: usize = 20;
const MAX_ITEMS: usize = 200;
const TTL_S: u64 = 24 * 3600;
const MAX_REASON: usize = 300;

#[derive(Clone, Serialize, Deserialize)]
pub struct Item {
    /// where the value is (SPEC 7.7): a variable name, a JSON Pointer, or `*` for the whole file
    pub from: String,
    /// the vault name (naming convention: `valid_vault_name`)
    pub to: String,
    pub kind: Kind,
}

#[derive(Clone, Serialize, Deserialize)]
struct Proposal {
    id: String,
    file: String,
    items: Vec<Item>,
    reason: String,
    requester: String,
    /// SPEC 7.8: as claimed by the caller (cleaned); absent in files written by 0.2.2
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session: Option<String>,
    at: u64,
    /// None = pending; Some(n) = imported n; dismissed without import = denied
    #[serde(default, skip_serializing_if = "Option::is_none")]
    imported: Option<usize>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dismissed: bool,
}

/// SPEC §7.7 convention: `<PROJECT>_<WHAT>` in upper case, e.g. STUDIO_OPENAI_API_KEY.
pub fn valid_vault_name(n: &str) -> bool {
    let parts: Vec<&str> = n.split('_').collect();
    n.len() <= 64
        && parts.len() >= 2
        && n.starts_with(|c: char| c.is_ascii_uppercase())
        && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
}

/// A variable name as it may appear in a .env file.
fn valid_var(n: &str) -> bool {
    !n.is_empty() && n.len() <= 128 && n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// The form of a `from` (SPEC 7.7): 0 variable, 1 JSON Pointer, 2 whole file; None when it is none of them.
fn from_form(f: &str) -> Option<u8> {
    match f {
        "*" => Some(2),
        _ if f.starts_with('/') => (f.len() <= 256 && !f.chars().any(char::is_control)).then_some(1),
        _ => valid_var(f).then_some(0),
    }
}

/// History target (SPEC 7.8): "<n> secrets from <file name>".
pub fn target(file: &str, n: usize) -> String {
    format!("{n} secrets from {}", Path::new(file).file_name().map_or(String::new(), |f| f.to_string_lossy().into_owned()))
}

pub struct Imports {
    path: PathBuf,
    m: Mutex<Vec<Proposal>>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Imports {
    pub fn new(home: &Path) -> Imports {
        let path = home.join("import-proposals.json");
        let list = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Imports { path, m: Mutex::new(list) }
    }

    fn save(&self, l: &mut Vec<Proposal>) -> Result<(), String> {
        let t = now();
        l.retain(|p| t.saturating_sub(p.at) < TTL_S);
        let tmp = self.path.with_extension("json.tmp");
        let data = serde_json::to_vec_pretty(l).map_err(|_| "encode failed".to_string())?;
        std::fs::write(&tmp, data).and_then(|_| std::fs::rename(&tmp, &self.path)).map_err(|_| "could not save import proposals".to_string())
    }

    pub fn propose(&self, file: String, items: Vec<Item>, reason: String, requester: String, session: Option<String>) -> Result<Value, String> {
        if reason.chars().count() > MAX_REASON {
            return Err(format!("reason is too long (max {MAX_REASON} characters)"));
        }
        if !Path::new(&file).is_absolute() || file.len() > 260 {
            return Err("file must be an absolute path".into());
        }
        if items.is_empty() || items.len() > MAX_ITEMS {
            return Err(format!("give 1 to {MAX_ITEMS} items"));
        }
        let mut seen = std::collections::HashSet::new();
        let form = from_form(&items[0].from);
        if form == Some(2) && items.len() > 1 {
            return Err("\"*\" (the whole file) must be the only item".into());
        }
        for it in &items {
            match from_form(&it.from) {
                None => return Err(format!("{:?} is not a variable name, a JSON Pointer starting with / or *", it.from)),
                f if f != form => return Err("use one form of from in a request: variable names, JSON Pointers or *".into()),
                _ => {}
            }
            if !valid_vault_name(&it.to) {
                return Err(format!("{:?} breaks the naming convention: <PROJECT>_<WHAT> in capitals, digits and _, e.g. STUDIO_OPENAI_API_KEY", it.to));
            }
            if !seen.insert(&it.to) {
                return Err(format!("{} appears twice", it.to));
            }
        }
        let mut l = self.m.lock().unwrap();
        while l.iter().filter(|p| !p.dismissed).count() >= MAX_PENDING {
            let oldest = l.iter().position(|p| !p.dismissed).unwrap();
            l.remove(oldest);
        }
        let id = crate::phone::rand_hex();
        l.push(Proposal { id: id.clone(), file, items, reason, requester, session, at: now(), imported: None, dismissed: false });
        self.save(&mut l)?;
        Ok(json!({"id": id, "status": "pending"}))
    }

    pub fn list(&self) -> Value {
        let t = now();
        let l = self.m.lock().unwrap();
        json!(l.iter().filter(|p| !p.dismissed && t.saturating_sub(p.at) < TTL_S).collect::<Vec<_>>())
    }

    /// The app reports the outcome: Some(n) after the approved import, None when the user declined.
    /// Returns the history target.
    pub fn finish(&self, id: &str, imported: Option<usize>) -> Result<String, String> {
        let mut l = self.m.lock().unwrap();
        let p = l.iter_mut().find(|p| p.id == id && !p.dismissed).ok_or("unknown import proposal")?;
        p.dismissed = true;
        p.imported = imported;
        let t = target(&p.file, p.items.len());
        self.save(&mut l)?;
        Ok(t)
    }

    pub fn status(&self, id: &str) -> Value {
        let l = self.m.lock().unwrap();
        match l.iter().find(|p| p.id == id && now().saturating_sub(p.at) < TTL_S) {
            None => json!({"status": "expired"}),
            Some(p) if !p.dismissed => json!({"status": "pending"}),
            Some(Proposal { imported: Some(n), .. }) => json!({"status": "imported", "count": n}),
            Some(_) => json!({"status": "denied"}),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn naming_convention() {
        for ok in ["STUDIO_OPENAI_API_KEY", "STUDIO_UPDATER_KEY", "P2_X"] {
            assert!(valid_vault_name(ok), "{ok}");
        }
        for bad in ["openai_key", "KEY", "_STUDIO_KEY", "STUDIO__KEY", "STUDIO_KEY_", "2FA_KEY", "STUDIO-KEY", "STUDIO.KEY"] {
            assert!(!valid_vault_name(bad), "{bad}");
        }
    }

    #[test]
    fn from_forms() {
        let it = |from: &str, to: &str| Item { from: from.into(), to: to.into(), kind: Kind::ApiKey };
        let home = std::env::temp_dir().join(format!("pvault-imports-{}", crate::phone::rand_hex()));
        std::fs::create_dir_all(&home).unwrap();
        let im = Imports::new(&home);
        let p = |items: Vec<Item>| im.propose(r"C:\x\a.json".into(), items, String::new(), "r".into(), None);
        assert!(p(vec![it("API_KEY", "P_A"), it("OTHER", "P_B")]).is_ok());
        assert!(p(vec![it("/google_oauth/client_secret", "P_A"), it("/a~1b/0", "P_B")]).is_ok());
        assert!(p(vec![it("*", "P_A")]).is_ok());
        assert!(p(vec![it("*", "P_A"), it("*", "P_B")]).is_err());
        assert!(p(vec![it("API_KEY", "P_A"), it("/x", "P_B")]).is_err());
        assert!(p(vec![it("/x", "P_A"), it("*", "P_B")]).is_err());
        assert!(p(vec![it(&format!("/{}", "a".repeat(256)), "P_A")]).is_err());
        assert!(p(vec![it("/a\nb", "P_A")]).is_err());
        assert!(p(vec![it("x y", "P_A")]).is_err());
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn file_from_0_2_2_loads() {
        let old = r#"[{"id":"a","file":"C:\\x\\.env","items":[],"reason":"r","requester":"x (pid 1)","at":1}]"#;
        let l: Vec<Proposal> = serde_json::from_str(old).unwrap();
        assert!(l[0].session.is_none());
        assert_eq!(target(r"C:\x\.env", 2), "2 secrets from .env");
    }
}

//! AI-proposed actions (SPEC §7.6). A proposal is a definition only: an action holds secret names, never values.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use vault_core::{Action, ActionInfo};

const MAX_PENDING: usize = 20;
const TTL_S: u64 = 24 * 3600;
const MAX_REASON: usize = 300;

#[derive(Clone, Serialize, Deserialize)]
struct Proposal {
    id: String,
    action: Action,
    reason: String,
    requester: String,
    /// SPEC 7.8: as claimed by the caller (cleaned); absent in files written by 0.2.2
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session: Option<String>,
    at: u64,
    /// kept until it expires so action_proposal_status can still answer added or denied
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dismissed: bool,
}

pub struct Proposals {
    path: PathBuf,
    m: Mutex<Vec<Proposal>>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Proposals {
    pub fn new(home: &Path) -> Proposals {
        let path = home.join("proposals.json");
        let list = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Proposals { path, m: Mutex::new(list) }
    }

    fn save(&self, l: &mut Vec<Proposal>) -> Result<(), String> {
        let t = now();
        l.retain(|p| t.saturating_sub(p.at) < TTL_S);
        let tmp = self.path.with_extension("json.tmp");
        let data = serde_json::to_vec_pretty(l).map_err(|_| "encode failed".to_string())?;
        std::fs::write(&tmp, data).and_then(|_| std::fs::rename(&tmp, &self.path)).map_err(|_| "could not save proposals".to_string())
    }

    /// The caller has already validated `action` exactly as add_action does.
    pub fn propose(&self, action: Action, reason: String, requester: String, session: Option<String>) -> Result<Value, String> {
        if reason.chars().count() > MAX_REASON {
            return Err(format!("reason is too long (max {MAX_REASON} characters)"));
        }
        let mut l = self.m.lock().unwrap();
        l.retain(|p| p.dismissed || p.action.name != action.name);
        while l.iter().filter(|p| !p.dismissed).count() >= MAX_PENDING {
            let oldest = l.iter().position(|p| !p.dismissed).unwrap();
            l.remove(oldest);
        }
        let id = crate::phone::rand_hex();
        l.push(Proposal { id: id.clone(), action, reason, requester, session, at: now(), dismissed: false });
        self.save(&mut l)?;
        Ok(json!({"id": id, "status": "pending"}))
    }

    pub fn list(&self) -> Value {
        let t = now();
        let l = self.m.lock().unwrap();
        json!(l.iter().filter(|p| !p.dismissed && t.saturating_sub(p.at) < TTL_S).collect::<Vec<_>>())
    }

    /// Returns the action's name (for history).
    pub fn dismiss(&self, id: &str) -> Result<String, String> {
        let mut l = self.m.lock().unwrap();
        let p = l.iter_mut().find(|p| p.id == id && !p.dismissed).ok_or("unknown proposal")?;
        p.dismissed = true;
        let name = p.action.name.clone();
        self.save(&mut l)?;
        Ok(name)
    }

    /// added when an action with the same name and identical definition exists, else denied once dismissed.
    pub fn status(&self, id: &str, actions: &[ActionInfo]) -> &'static str {
        let l = self.m.lock().unwrap();
        let Some(p) = l.iter().find(|p| p.id == id && now().saturating_sub(p.at) < TTL_S) else { return "expired" };
        let a = &p.action;
        if actions.iter().any(|x| x.name == a.name && x.description == a.description && x.kind == a.kind && x.ask_phone == a.ask_phone && x.run_as_user == a.run_as_user) {
            "added"
        } else if p.dismissed {
            "denied"
        } else {
            "pending"
        }
    }
}

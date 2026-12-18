//! Local history (SPEC §7.8): one JSON line per event in `<home>\history.jsonl`.
//! Never a secret value, an error text, an action's output, or an action's path, query or body.
use serde::Serialize;
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_BYTES: u64 = 2 << 20;
const UNAPPROVED_PER_MIN: usize = 60;
const DEFAULT_LIST: usize = 200;
const MAX_LIST: usize = 500;
pub const MAX_SESSION: usize = 80;
pub const MAX_TARGET: usize = 128;

#[derive(Clone, Serialize)]
pub struct Event {
    pub at: u64,
    pub machine: String,
    pub op: String,
    pub label: String,
    pub target: String,
    pub requester: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    pub via: &'static str,
    pub outcome: &'static str,
}

/// Control and direction/zero-width characters removed, trimmed, at most `max` characters.
pub fn clean(s: &str, max: usize) -> String {
    let bad = |c: char| c.is_control() || matches!(c, '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}');
    let s: String = s.chars().filter(|&c| !bad(c)).collect();
    s.trim().chars().take(max).collect::<String>().trim_end().to_string()
}

/// The 60-a-minute bucket of an event no person decided one by one, None when uncapped. Each action that really ran
/// has its own bucket (names of real actions only, so the map stays small): junk cannot hide a run.
fn cap_key(e: &Event) -> Option<String> {
    match (e.via, e.outcome) {
        ("none" | "grant", "done") => Some(format!("ran {}", e.target)),
        ("none" | "app" | "grant", _) | (_, "refused") | ("unlocked", "failed") => Some(String::new()),
        _ => None,
    }
}

pub struct History {
    path: PathBuf,
    /// `cap_key` -> times in the last minute; the lock also orders appends and trims
    recent: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl History {
    pub fn new(home: &Path) -> History {
        History { path: home.join("history.jsonl"), recent: Mutex::new(HashMap::new()) }
    }

    /// Best effort: a failed write never fails the operation.
    pub fn record(&self, e: &Event) {
        let mut recent = self.recent.lock().unwrap();
        let mut limited = None;
        if let Some(key) = cap_key(e) {
            let now = Instant::now();
            let fresh = |t: &Instant| now.duration_since(*t) < Duration::from_secs(60);
            recent.retain(|_, q| {
                q.retain(fresh);
                !q.is_empty()
            });
            let q = recent.entry(key).or_default();
            match q.len().cmp(&UNAPPROVED_PER_MIN) {
                Ordering::Less => {}
                // the gap itself is recorded, so nothing is dropped without a trace
                Ordering::Equal => limited = Some(Event { outcome: "limited", ..e.clone() }),
                Ordering::Greater => return,
            }
            q.push_back(now);
        }
        let e = limited.as_ref().unwrap_or(e);
        let Ok(mut line) = serde_json::to_string(e) else { return };
        line.push('\n');
        let len = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut f| f.write_all(line.as_bytes()).and_then(|_| f.metadata()))
            .map_or(0, |m| m.len());
        if len > MAX_BYTES {
            let _ = self.trim();
        }
    }

    /// Drops the older half, cut at a line boundary (temp file + rename).
    fn trim(&self) -> std::io::Result<()> {
        let data = std::fs::read(&self.path)?;
        let half = data.len() / 2;
        let start = data[half..].iter().position(|&b| b == b'\n').map_or(data.len(), |i| half + i + 1);
        let tmp = self.path.with_extension("jsonl.tmp");
        std::fs::write(&tmp, &data[start..])?;
        std::fs::rename(&tmp, &self.path)
    }

    /// Newest first; an unreadable line is skipped.
    pub fn list(&self, limit: Option<usize>) -> Value {
        // no lock: a reader must not delay approvals; a half-written last line is skipped
        let data = std::fs::read(&self.path).unwrap_or_default();
        let n = limit.unwrap_or(DEFAULT_LIST).min(MAX_LIST);
        Value::Array(String::from_utf8_lossy(&data).lines().rev().filter_map(|l| serde_json::from_str::<Value>(l).ok().filter(Value::is_object)).take(n).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(n: u64, via: &'static str) -> Event {
        Event { at: n, machine: "pc".into(), op: "run_action".into(), label: "Run action".into(), target: "t".into(), requester: "r".into(), session: None, via, outcome: "done" }
    }

    fn home(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pvault-hist-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn unapproved_capped_per_minute() {
        let d = home("cap");
        let h = History::new(&d);
        for i in 0..70 {
            h.record(&Event { outcome: "refused", ..ev(i, if i % 2 == 0 { "none" } else { "app" }) });
        }
        // a fake signature, then a program looping under a 1 h grant: both capped
        h.record(&Event { outcome: "refused", ..ev(500, "hello") });
        h.record(&Event { outcome: "failed", ..ev(501, "unlocked") });
        // junk does not hide a run, and each action has its own cap
        for i in 0..70 {
            h.record(&ev(600 + i, "grant"));
        }
        h.record(&Event { target: "other".into(), ..ev(800, "none") });
        h.record(&ev(999, "hello"));
        let l = h.list(Some(500));
        let l = l.as_array().unwrap();
        let count = |o: &str| l.iter().filter(|x| x["outcome"] == o).count();
        assert_eq!((count("refused"), count("limited"), count("done")), (60, 2, 62));
        assert!(l.iter().any(|x| x["target"] == "other"));
        assert_eq!(l[0]["at"], 999, "approved events are not capped");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn trim_keeps_newest_and_skips_corrupt() {
        let d = home("trim");
        let h = History::new(&d);
        let mut big = String::new();
        let mut i = 0u64;
        while big.len() as u64 <= MAX_BYTES {
            big += &serde_json::to_string(&ev(i, "hello")).unwrap();
            big.push('\n');
            i += 1;
        }
        big += "not json\n{\"broken\":\n";
        std::fs::write(d.join("history.jsonl"), big).unwrap();
        h.record(&ev(1_000_000, "hello"));
        let len = std::fs::metadata(d.join("history.jsonl")).unwrap().len();
        assert!(len < MAX_BYTES / 2 + 1024, "not trimmed: {len}");
        let l = h.list(None);
        assert_eq!(l.as_array().unwrap().len(), DEFAULT_LIST);
        assert_eq!(l[0]["at"], 1_000_000);
        assert_eq!(l[1]["at"], i - 1, "corrupt lines skipped, newest kept");
        assert_eq!(h.list(Some(2)).as_array().unwrap().len(), 2);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn clean_rules() {
        assert_eq!(clean(" \u{202E}a\tb\u{200B}c\u{FEFF} ", 80), "abc");
        assert_eq!(clean(&"x".repeat(200), 80).chars().count(), 80);
        assert_eq!(clean("\u{2066}\n", 80), "");
        assert_eq!(clean("a\u{2028}b\u{2029}c\u{061C}d\u{180E}", 80), "abcd");
    }
}

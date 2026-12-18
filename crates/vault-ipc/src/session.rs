//! Who is asking (SPEC 7.8): the calling Claude Code session's name. Best effort, never an error.
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_FILE: u64 = 64 * 1024;
const MAX_ANCESTORS: usize = 10;

/// The first `<pid>.json` in `dir`, in `pids` order, that is at most 64 KB, parses, has that `pid` and a non-empty
/// string `name`. No other file in `dir` is opened.
pub fn lookup(dir: &Path, pids: &[u32]) -> Option<String> {
    pids.iter().find_map(|&pid| {
        let mut b = Vec::new();
        std::fs::File::open(dir.join(format!("{pid}.json"))).ok()?.take(MAX_FILE + 1).read_to_end(&mut b).ok()?;
        if b.len() as u64 > MAX_FILE {
            return None;
        }
        let v: serde_json::Value = serde_json::from_slice(&b).ok()?;
        let name = v["name"].as_str().filter(|n| !n.is_empty())?;
        (v["pid"].as_u64() == Some(pid as u64)).then(|| name.to_string())
    })
}

/// `%CLAUDE_CONFIG_DIR%\sessions`, else `%USERPROFILE%\.claude\sessions`.
pub fn sessions_dir(claude_config_dir: Option<PathBuf>, user_profile: Option<PathBuf>) -> Option<PathBuf> {
    match claude_config_dir.filter(|d| !d.as_os_str().is_empty()) {
        Some(d) => Some(d.join("sessions")),
        None => user_profile.filter(|d| !d.as_os_str().is_empty()).map(|d| d.join(".claude").join("sessions")),
    }
}

/// `folder <last part of the current directory>`.
pub fn folder(cwd: &Path) -> Option<String> {
    cwd.file_name().map(|n| format!("folder {}", n.to_string_lossy()))
}

/// Session name for this process, looked up now (sessions get renamed).
pub fn current() -> Option<String> {
    let var = |k| std::env::var_os(k).map(PathBuf::from);
    sessions_dir(var("CLAUDE_CONFIG_DIR"), var("USERPROFILE"))
        .and_then(|d| lookup(&d, &ancestors()))
        .or_else(|| folder(&std::env::current_dir().ok()?))
}

/// Parent first, at most 10, stopping on a repeat.
fn walk(parent: &std::collections::HashMap<u32, u32>, me: u32) -> Vec<u32> {
    let (mut out, mut seen, mut cur) = (Vec::new(), std::collections::HashSet::from([me]), me);
    while out.len() < MAX_ANCESTORS {
        match parent.get(&cur) {
            Some(&p) if p != 0 && seen.insert(p) => {
                out.push(p);
                cur = p;
            }
            _ => break,
        }
    }
    out
}

#[cfg(windows)]
fn ancestors() -> Vec<u32> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
    let mut parent = std::collections::HashMap::new();
    // SAFETY: the snapshot handle is checked and closed; `e` is a zeroed struct with dwSize set.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return vec![];
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut e) != 0;
        while ok {
            parent.insert(e.th32ProcessID, e.th32ParentProcessID);
            ok = Process32NextW(snap, &mut e) != 0;
        }
        CloseHandle(snap);
    }
    walk(&parent, std::process::id())
}

#[cfg(not(windows))]
fn ancestors() -> Vec<u32> {
    vec![]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_rules() {
        let dir = std::env::temp_dir().join(format!("pvault-sessions-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let w = |pid: u32, body: String| std::fs::write(dir.join(format!("{pid}.json")), body).unwrap();
        w(11, r#"{"pid":11,"name":"far"}"#.into());
        w(12, r#"{"pid":12,"name":"near"}"#.into());
        w(13, r#"{"pid":99,"name":"mismatch"}"#.into());
        w(14, r#"{"pid":14}"#.into());
        w(15, format!(r#"{{"pid":15,"name":"big","pad":"{}"}}"#, "x".repeat(70 * 1024)));
        w(16, r#"{"pid":16,"name":""}"#.into());
        assert_eq!(lookup(&dir, &[12, 11]).as_deref(), Some("near"), "parent first");
        assert_eq!(lookup(&dir, &[13, 14, 15, 16, 404, 11]).as_deref(), Some("far"), "mismatch, no name, oversize, empty, missing skipped");
        assert_eq!(lookup(&dir, &[13, 14]), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn folders_and_walk() {
        let (c, u) = (Some(PathBuf::from(r"C:\cfg")), Some(PathBuf::from(r"C:\Users\x")));
        assert_eq!(sessions_dir(c.clone(), u.clone()), Some(PathBuf::from(r"C:\cfg\sessions")));
        assert_eq!(sessions_dir(Some(PathBuf::new()), u.clone()), Some(PathBuf::from(r"C:\Users\x\.claude\sessions")));
        assert_eq!(sessions_dir(None, u), Some(PathBuf::from(r"C:\Users\x\.claude\sessions")));
        assert_eq!(sessions_dir(None, None), None);
        assert_eq!(folder(Path::new(r"C:\code\plexar-vault")).as_deref(), Some("folder plexar-vault"));
        let m = std::collections::HashMap::from([(1, 2), (2, 3), (3, 2)]);
        assert_eq!(walk(&m, 1), vec![2, 3], "stops on a repeat");
        let chain: std::collections::HashMap<u32, u32> = (1..30).map(|i| (i, i + 1)).collect();
        assert_eq!(walk(&chain, 1).len(), MAX_ANCESTORS);
    }
}

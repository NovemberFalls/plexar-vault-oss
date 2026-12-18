//! "Connect AI tools": registers pvault-mcp with MCP clients. Only the exe path ever goes into a config; no secret values.
use serde::Serialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

const KEY: &str = "plexar-vault";
pub const SERVER: &str = r"C:\Program Files\PlexarVault\pvault-mcp.exe";

#[derive(Serialize)]
pub struct Client {
    pub id: &'static str,
    pub label: &'static str,
    /// "connected" | "disconnected" | "missing"
    pub state: &'static str,
    pub note: String,
}

/// Adds our server, keeping every other key and server. Err = the file is not a JSON object.
pub fn merge(cfg: Value, exe: &str) -> Result<Value, String> {
    let mut cfg = if cfg.is_null() { json!({}) } else { cfg };
    let servers = cfg.as_object_mut().ok_or("the config is not a JSON object")?
        .entry("mcpServers").or_insert_with(|| json!({}))
        .as_object_mut().ok_or("mcpServers is not a JSON object")?;
    servers.insert(KEY.into(), json!({ "command": exe, "args": [] }));
    Ok(cfg)
}

/// Removes only our server.
pub fn remove(mut cfg: Value) -> Result<Value, String> {
    if let Some(s) = cfg.get_mut("mcpServers").and_then(Value::as_object_mut) { s.remove(KEY); }
    else if !cfg.is_object() { return Err("the config is not a JSON object".into()); }
    Ok(cfg)
}

fn has_ours(cfg: &Value) -> bool { cfg.pointer("/mcpServers/plexar-vault").is_some() }

/// Missing or empty file = null; anything else must parse.
fn read(path: &Path) -> Result<Value, String> {
    match std::fs::read_to_string(path) {
        Ok(t) if t.trim().is_empty() => Ok(Value::Null),
        Ok(t) => serde_json::from_str(&t).map_err(|_| format!("{} is not valid JSON; fix or remove it, then try again", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Value::Null),
        Err(_) => Err(format!("could not read {}", path.display())),
    }
}

/// Backs the original up once (`<file>.pvault-backup`), then tmp + rename.
fn write(path: &Path, cfg: &Value) -> Result<(), String> {
    let name = path.file_name().ok_or("bad path")?.to_string_lossy().into_owned();
    let bak = path.with_file_name(format!("{name}.pvault-backup"));
    if path.exists() && !bak.exists() { std::fs::copy(path, &bak).map_err(|_| "could not back up the config")?; }
    let tmp = path.with_file_name(format!("{name}.pvault-tmp"));
    let text = serde_json::to_string_pretty(cfg).map_err(|_| "could not encode the config")?;
    std::fs::write(&tmp, text).and_then(|_| std::fs::rename(&tmp, path)).map_err(|_| "could not write the config".to_string())
}

fn edit(path: &Path, f: impl FnOnce(Value) -> Result<Value, String>) -> Result<(), String> {
    write(path, &f(read(path)?)?)
}

/// (config file, folder that proves the app is installed)
fn file_client(id: &str) -> Option<(PathBuf, PathBuf)> {
    let env = |k: &str| std::env::var_os(k).map(PathBuf::from);
    match id {
        "claude-desktop" => { let d = env("APPDATA")?.join("Claude"); Some((d.join("claude_desktop_config.json"), d)) }
        "cursor" => { let d = env("USERPROFILE")?.join(".cursor"); Some((d.join("mcp.json"), d)) }
        _ => None,
    }
}

fn claude_exe() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).flat_map(|d| ["claude.exe", "claude.cmd"].map(|n| d.join(n))).find(|p| p.is_file())
}

fn claude(args: &[&str]) -> Result<bool, String> {
    let exe = claude_exe().ok_or("Claude Code is not installed")?;
    let mut c = Command::new(exe);
    c.args(args).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000); // no console window
    c.status().map(|s| s.success()).map_err(|_| "could not run claude".to_string())
}

pub fn list() -> Vec<Client> {
    let mut v = Vec::new();
    v.push(match claude_exe() {
        None => Client { id: "claude-code", label: "Claude Code", state: "missing", note: "Not installed".into() },
        Some(_) => Client { id: "claude-code", label: "Claude Code", state: if claude(&["mcp", "get", KEY]).unwrap_or(false) { "connected" } else { "disconnected" }, note: String::new() },
    });
    for (id, label) in [("claude-desktop", "Claude Desktop"), ("cursor", "Cursor")] {
        let (file, dir) = file_client(id).unwrap_or_default();
        v.push(if !dir.is_dir() { Client { id, label, state: "missing", note: "Not installed".into() } }
        else { match read(&file) {
            Ok(c) => Client { id, label, state: if has_ours(&c) { "connected" } else { "disconnected" }, note: String::new() },
            Err(e) => Client { id, label, state: "disconnected", note: e },
        } });
    }
    v
}

pub fn set(id: &str, on: bool) -> Result<String, String> {
    if on && !Path::new(SERVER).is_file() { return Err("Install the Plexar Vault service first".into()); }
    if id == "claude-code" {
        let ok = if on { claude(&["mcp", "add", "-s", "user", KEY, SERVER])? } else { claude(&["mcp", "remove", "-s", "user", KEY])? };
        return if ok { Ok(String::new()) } else { Err("Claude Code did not accept the change".into()) };
    }
    let (file, dir) = file_client(id).ok_or("unknown client")?;
    if !dir.is_dir() { return Err("Not installed".into()); }
    edit(&file, |c| if on { merge(c, SERVER) } else { remove(c) })?;
    Ok(if on && id == "claude-desktop" { "Restart Claude Desktop to load it.".into() } else { String::new() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pvault-mcpcfg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("cfg.json")
    }

    #[test]
    fn mcp_config_merge_into_empty_or_absent() {
        let want = json!({"mcpServers":{"plexar-vault":{"command":"x","args":[]}}});
        assert_eq!(merge(Value::Null, "x").unwrap(), want);
        assert_eq!(merge(json!({}), "x").unwrap(), want);
        let p = tmp("absent");
        edit(&p, |c| merge(c, "x")).unwrap();
        assert_eq!(read(&p).unwrap(), want);
    }

    #[test]
    fn mcp_config_merge_preserves_others() {
        let c = json!({"theme":"dark","mcpServers":{"other":{"command":"o"}}});
        let m = merge(c, "x").unwrap();
        assert_eq!(m["theme"], "dark");
        assert_eq!(m["mcpServers"]["other"], json!({"command":"o"}));
        assert!(has_ours(&m));
    }

    #[test]
    fn mcp_config_reconnect_is_idempotent() {
        let once = merge(json!({"a":1}), "x").unwrap();
        assert_eq!(merge(once.clone(), "x").unwrap(), once);
    }

    #[test]
    fn mcp_config_remove_only_ours() {
        let m = merge(json!({"mcpServers":{"other":{"command":"o"}},"k":1}), "x").unwrap();
        assert_eq!(remove(m).unwrap(), json!({"mcpServers":{"other":{"command":"o"}},"k":1}));
        assert_eq!(remove(json!({"k":1})).unwrap(), json!({"k":1}));
    }

    #[test]
    fn mcp_config_invalid_json_refused() {
        let p = tmp("bad");
        std::fs::write(&p, "{ not json").unwrap();
        assert!(edit(&p, |c| merge(c, "x")).unwrap_err().contains("not valid JSON"));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{ not json");
        assert!(merge(json!([1]), "x").is_err());
    }

    #[test]
    fn mcp_config_backup_created_once() {
        let p = tmp("bak");
        std::fs::write(&p, r#"{"first":true}"#).unwrap();
        edit(&p, |c| merge(c, "x")).unwrap();
        edit(&p, |c| remove(c)).unwrap();
        let bak = p.with_file_name("cfg.json.pvault-backup");
        assert_eq!(std::fs::read_to_string(bak).unwrap(), r#"{"first":true}"#);
    }
}

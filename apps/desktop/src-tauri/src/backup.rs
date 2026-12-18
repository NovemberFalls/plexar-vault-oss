//! SPEC 10.6 desktop side: recovery-kit commands, automatic backup files, check and restore.
use crate::{lock, Backend, PipeBackend, Shared};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::State;
use vault_core::recovery::NOT_BACKUP;
use zeroize::Zeroizing;

const EVERY: Duration = Duration::from_secs(30);
const KEEP: usize = 30;
const MAX_FILE: u64 = 8 << 20;
const MALFORMED: &str = "malformed response from the service";

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct BackupState {
    folder: Option<String>,
    last: Option<Last>,
    error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Last {
    generation: u64,
    kit_id: String,
    at: u64,
    /// file name inside `folder`
    file: String,
}

/// The state file; `lock` also makes `backup_now` and the thread write one at a time.
pub struct Backups {
    path: PathBuf,
    lock: Mutex<()>,
}

impl Backups {
    fn guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|p| p.into_inner())
    }
}

fn default_path() -> PathBuf {
    std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_default().join("plexar-vault").join("backup.json")
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn load(p: &Path) -> BackupState {
    std::fs::read_to_string(p).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save(p: &Path, s: &BackupState) -> Result<(), String> {
    let bad = |_| "could not save the backup settings".to_string();
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(bad)?;
    }
    std::fs::write(p, serde_json::to_vec_pretty(s).map_err(|_| "could not save the backup settings")?).map_err(bad)
}

/// The background thread, with its own service connection (open ops only) so it never waits on a Hello prompt.
pub fn start() -> Arc<Backups> {
    let b = Arc::new(Backups { path: default_path(), lock: Mutex::new(()) });
    let t = b.clone();
    std::thread::spawn(move || {
        let mut pipe = PipeBackend::default();
        loop {
            {
                let _g = t.guard();
                let _ = tick(&t.path, &mut pipe, now(), false);
            }
            std::thread::sleep(EVERY);
        }
    });
    b
}

/// UTC date of a unix time as YYYY-MM-DD (days-to-civil, H. Hinnant).
// shortcut: UTC, not local time; a backup near midnight may carry the neighbouring date. Upgrade if users notice.
fn ymd(secs: u64) -> String {
    let z = (secs / 86400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + i64::from(m <= 2))
}

/// Machine name with characters Windows does not allow in file names replaced by `_`.
fn clean(machine: &str) -> String {
    machine.chars().map(|c| if c.is_control() || r#"<>:"/\|?*"#.contains(c) { '_' } else { c }).collect()
}

/// Exactly `Plexar Vault <machine> YYYY-MM-DD <kit>.pvbackup`; `kit` = the first 8 characters of the kit id, as printed.
fn is_ours(name: &str, machine: &str, kit: &str) -> bool {
    name.strip_prefix(&format!("Plexar Vault {machine} "))
        .and_then(|r| r.strip_suffix(&format!(" {kit}.pvbackup")))
        .is_some_and(|d| d.len() == 10 && d.bytes().enumerate().all(|(i, c)| if i == 4 || i == 7 { c == b'-' } else { c.is_ascii_digit() }))
}

/// tmp in the same folder, flush, read back and compare, rename. On failure only the tmp file is removed.
fn write_verified(folder: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let tmp = folder.join(format!("{name}.tmp"));
    let r = (|| -> std::io::Result<bool> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        if std::fs::read(&tmp)? != bytes {
            return Ok(false);
        }
        std::fs::rename(&tmp, folder.join(name))?;
        Ok(true)
    })();
    match r {
        Ok(true) => Ok(()),
        r => {
            let _ = std::fs::remove_file(&tmp);
            Err(match r {
                Err(e) => format!("could not write the backup file: {e}"),
                _ => "the backup file did not read back the same".into(),
            })
        }
    }
}

/// Deletes the oldest regular files of exactly this machine's and kit's pattern beyond the newest KEEP, never `just`
/// (a clock that was wrong can date older files later). Nothing else.
fn prune(folder: &Path, machine: &str, kit: &str, just: &str) {
    let Ok(rd) = std::fs::read_dir(folder) else { return };
    let mut ours: Vec<String> = rd
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n != just && is_ours(n, machine, kit))
        .collect();
    ours.sort(); // the date sorts as text
    for n in &ours[..(ours.len() + 1).saturating_sub(KEEP)] {
        let _ = std::fs::remove_file(folder.join(n));
    }
}

fn write_backup(folder: &Path, b: &mut dyn Backend, machine: &str, at: u64) -> Result<Last, String> {
    if !folder.is_dir() {
        return Err("the backup folder is not there".into());
    }
    let ex = b.call("backup_export", json!({}), None)?;
    let (Some(backup), Some(generation), Some(kit_id)) = (ex.get("backup").filter(|v| v.is_object()), ex["generation"].as_u64(), ex["kit_id"].as_str()) else {
        return Err(MALFORMED.into());
    };
    let bytes = serde_json::to_vec_pretty(backup).map_err(|_| MALFORMED)?;
    let m = clean(machine);
    // the kit in the name: a PC set up again under the same name must not replace the old vault's file
    let kit = kit_id.get(..8).ok_or(MALFORMED)?;
    let file = format!("Plexar Vault {m} {} {kit}.pvbackup", ymd(at));
    write_verified(folder, &file, &bytes)?;
    prune(folder, &m, kit, &file);
    Ok(Last { generation, kit_id: kit_id.into(), at, file })
}

/// One check: writes when a kit and a folder exist and (generation, kit_id) changed or the last file is gone,
/// or always when `force`. A write failure is kept in `error` until a later success. Ok(true) = a file was written.
pub fn tick(state_path: &Path, b: &mut dyn Backend, at: u64, force: bool) -> Result<bool, String> {
    let mut s = load(state_path);
    let Some(folder) = s.folder.clone().map(PathBuf::from) else {
        return if force { Err("choose a backup folder first".into()) } else { Ok(false) };
    };
    let st = b.call("status", json!({}), None)?;
    let Some(kit_id) = st["recovery"]["kit_id"].as_str() else {
        return if force { Err("there is no recovery kit yet".into()) } else { Ok(false) };
    };
    let fresh = s.last.as_ref().is_some_and(|l| {
        l.kit_id == kit_id && Some(l.generation) == st["generation"].as_u64() && folder.join(&l.file).is_file()
    });
    if fresh && !force {
        return Ok(false);
    }
    let r = write_backup(&folder, b, st["machine"].as_str().unwrap_or("PC"), at);
    match &r {
        Ok(last) => (s.last, s.error) = (Some(last.clone()), None),
        Err(e) => s.error = Some(e.clone()),
    }
    save(state_path, &s)?;
    r.map(|_| true)
}

/// The folder's drive is the system drive. A UNC path never is.
fn same_disk(folder: &str, system: &str) -> bool {
    let drive = |p: &str| p.get(..2).filter(|d| d.ends_with(':')).map(str::to_ascii_uppercase);
    !folder.starts_with(r"\\") && !folder.starts_with("//") && drive(folder).is_some() && drive(folder) == drive(system)
}

fn read_backup(path: &str) -> Result<Value, String> {
    if std::fs::metadata(path).map_err(|_| "cannot open the file")?.len() > MAX_FILE {
        return Err("the file is larger than 8 MB".into());
    }
    let bytes = std::fs::read(path).map_err(|_| "cannot open the file")?;
    serde_json::from_slice(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes)).map_err(|_| NOT_BACKUP.into())
}

#[cfg(windows)]
fn pick(folder: bool) -> Option<PathBuf> {
    let d = rfd::FileDialog::new();
    if folder { d.pick_folder() } else { d.add_filter("Plexar Vault backup", &["pvbackup"]).pick_file() }
}

#[cfg(not(windows))]
fn pick(_: bool) -> Option<PathBuf> {
    None
}

#[tauri::command(async)]
pub fn recovery_create(st: State<Shared>) -> Result<Value, String> {
    let mut r = lock(&st)?.privileged("recovery_create", json!({}))?;
    let words = Zeroizing::new(match r.get_mut("words").map(Value::take) {
        Some(Value::String(w)) => w,
        _ => return Err(MALFORMED.into()),
    });
    let list: Vec<&str> = words.split_whitespace().collect();
    if list.len() != 24 || !r["kit_id"].is_string() {
        return Err(MALFORMED.into());
    }
    Ok(json!({ "kit_id": r["kit_id"], "words": list }))
}

#[tauri::command(async)]
pub fn recovery_confirm(st: State<Shared>, kit_id: String) -> Result<(), String> {
    lock(&st)?.open("recovery_confirm", json!({ "kit_id": kit_id })).map(|_| ())
}

#[tauri::command(async)]
pub fn backup_state(bk: State<Arc<Backups>>) -> Result<Value, String> {
    let st = PipeBackend::default().call("status", json!({}), None)?;
    let s = { let _g = bk.guard(); load(&bk.path) };
    let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let same = s.folder.as_deref().is_some_and(|f| same_disk(f, &system));
    Ok(json!({ "recovery": st["recovery"], "folder": s.folder, "last": s.last, "error": s.error, "same_disk": same }))
}

#[tauri::command(async)]
pub fn backup_choose_folder(bk: State<Arc<Backups>>) -> Result<Option<String>, String> {
    let Some(p) = pick(true) else { return Ok(None) };
    let folder = p.into_os_string().into_string().map_err(|_| "this folder name cannot be used")?;
    let _g = bk.guard();
    let mut s = load(&bk.path);
    s.folder = Some(folder.clone());
    save(&bk.path, &s)?;
    Ok(Some(folder))
}

#[tauri::command(async)]
pub fn backup_now(bk: State<Arc<Backups>>) -> Result<(), String> {
    let _g = bk.guard();
    tick(&bk.path, &mut PipeBackend::default(), now(), true).map(|_| ())
}

#[tauri::command(async)]
pub fn backup_choose_file() -> Option<String> {
    pick(false).and_then(|p| p.into_os_string().into_string().ok())
}

/// Opens the file in the app with vault-core; changes nothing.
#[tauri::command(async)]
pub fn backup_check(path: String, words: String) -> Result<Value, String> {
    let words = Zeroizing::new(words);
    let c = vault_core::recovery::open(&read_backup(&path)?, &words)?;
    let secrets: Vec<&str> = c.secrets.iter().map(|s| s.name.as_str()).collect();
    let actions: Vec<&str> = c.actions.iter().map(|a| a.name.as_str()).collect();
    Ok(json!({ "machine": c.machine, "at": c.at, "secrets": secrets, "actions": actions }))
}

#[tauri::command(async)]
pub fn backup_restore(st: State<Shared>, path: String, words: String) -> Result<Value, String> {
    let words = Zeroizing::new(words);
    let backup = read_backup(&path)?;
    lock(&st)?.privileged("restore", json!({ "backup": backup, "words": words.as_str() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_ipc::Auth;

    struct Fake {
        status: Value,
        exports: Arc<Mutex<u32>>,
    }

    impl Backend for Fake {
        fn call(&mut self, op: &str, _: Value, _: Option<Auth>) -> Result<Value, String> {
            match op {
                "status" => Ok(self.status.clone()),
                "backup_export" => {
                    let mut n = self.exports.lock().unwrap();
                    *n += 1;
                    Ok(json!({ "backup": {"format": "plexar-vault-backup", "n": *n}, "generation": self.status["generation"], "kit_id": self.status["recovery"]["kit_id"] }))
                }
                _ => Err("unexpected".into()),
            }
        }
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pvd-bk-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("out")).unwrap();
        d
    }

    fn fake(kit: Option<&str>, generation: u64) -> (Fake, Arc<Mutex<u32>>) {
        let n = Arc::new(Mutex::new(0));
        let rec = kit.map_or(Value::Null, |k| json!({"kit_id": k, "created": 1}));
        (Fake { status: json!({"machine": "BOX:1", "generation": generation, "recovery": rec}), exports: n.clone() }, n)
    }

    fn with_folder(d: &Path) -> PathBuf {
        let p = d.join("backup.json");
        save(&p, &BackupState { folder: Some(d.join("out").to_string_lossy().into()), ..Default::default() }).unwrap();
        p
    }

    const DAY: u64 = 1_765_670_400; // 2025-12-14

    #[test]
    fn dates_and_names() {
        assert_eq!(ymd(0), "1970-01-01");
        assert_eq!(ymd(DAY + 86399), "2025-12-14");
        assert_eq!(ymd(951_782_400), "2000-02-29");
        assert_eq!(clean("a<b>:c\"d/e\\f|g?h*i\n"), "a_b__c_d_e_f_g_h_i_");
        assert!(is_ours("Plexar Vault M 2025-12-14 k1k1k1k1.pvbackup", "M", "k1k1k1k1"));
        for n in ["Plexar Vault M 2025-1-14 k1k1k1k1.pvbackup", "Plexar Vault M2 2025-12-14 k1k1k1k1.pvbackup", "Plexar Vault M 2025-12-14 k1k1k1k1.pvbackup.tmp", "plexar vault M 2025-12-14 k1k1k1k1.pvbackup", "Plexar Vault M 2025-12-14 k2k2k2k2.pvbackup", "Plexar Vault M 2025-12-14.pvbackup"] {
            assert!(!is_ours(n, "M", "k1k1k1k1"), "{n}");
        }
    }

    #[test]
    fn same_disk_rules() {
        assert!(same_disk(r"c:\Users\me\Backups", "C:"));
        assert!(!same_disk(r"D:\Backups", "C:"));
        assert!(!same_disk(r"\\nas\share", "C:"));
        assert!(!same_disk("//nas/share", "C:"));
    }

    #[test]
    fn nothing_without_kit_or_folder() {
        let d = tmp("none");
        let p = d.join("backup.json");
        let (mut f, n) = fake(Some("k1k1k1k1aa"), 1);
        assert!(!tick(&p, &mut f, DAY, false).unwrap());
        assert!(tick(&p, &mut f, DAY, true).is_err());
        let p = with_folder(&d);
        let (mut f, n2) = fake(None, 1);
        assert!(!tick(&p, &mut f, DAY, false).unwrap());
        assert!(tick(&p, &mut f, DAY, true).is_err());
        assert_eq!((*n.lock().unwrap(), *n2.lock().unwrap()), (0, 0));
        assert_eq!(std::fs::read_dir(d.join("out")).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn writes_only_on_change_or_missing_file() {
        let d = tmp("change");
        let p = with_folder(&d);
        let (mut f, n) = fake(Some("k1k1k1k1aa"), 5);
        assert!(tick(&p, &mut f, DAY, false).unwrap());
        let file = d.join("out").join("Plexar Vault BOX_1 2025-12-14 k1k1k1k1.pvbackup");
        let v: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(v["n"], 1);
        assert_eq!(load(&p).last, Some(Last { generation: 5, kit_id: "k1k1k1k1aa".into(), at: DAY, file: "Plexar Vault BOX_1 2025-12-14 k1k1k1k1.pvbackup".into() }));

        assert!(!tick(&p, &mut f, DAY + 30, false).unwrap(), "unchanged generation writes nothing");
        assert_eq!(*n.lock().unwrap(), 1);

        f.status["generation"] = json!(6);
        assert!(tick(&p, &mut f, DAY + 60, false).unwrap(), "changed generation writes");
        assert_eq!(serde_json::from_slice::<Value>(&std::fs::read(&file).unwrap()).unwrap()["n"], 2, "same day, same kit replaces");

        std::fs::remove_file(&file).unwrap();
        assert!(tick(&p, &mut f, DAY + 90, false).unwrap(), "missing last file writes");
        assert!(tick(&p, &mut f, DAY + 120, true).unwrap(), "backup now always writes");
        assert_eq!(*n.lock().unwrap(), 4);
        assert_eq!(std::fs::read_dir(d.join("out")).unwrap().count(), 1, "no tmp left");

        // a new kit the same day: its own file, the old kit's file untouched
        let before = std::fs::read(&file).unwrap();
        f.status["recovery"]["kit_id"] = json!("k2k2k2k2aa");
        assert!(tick(&p, &mut f, DAY + 150, false).unwrap(), "changed kit_id writes");
        assert_eq!(std::fs::read(&file).unwrap(), before);
        assert!(d.join("out").join("Plexar Vault BOX_1 2025-12-14 k2k2k2k2.pvbackup").is_file());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn error_recorded_then_cleared_and_folder_never_created() {
        let d = tmp("err");
        let p = with_folder(&d);
        std::fs::remove_dir(d.join("out")).unwrap();
        let (mut f, _) = fake(Some("k1k1k1k1aa"), 1);
        assert!(tick(&p, &mut f, DAY, false).is_err());
        assert!(load(&p).error.is_some());
        assert!(!d.join("out").exists(), "a missing folder is never created");
        std::fs::create_dir(d.join("out")).unwrap();
        assert!(tick(&p, &mut f, DAY + 30, false).unwrap());
        assert!(load(&p).error.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn failed_write_keeps_earlier_files_and_removes_only_its_tmp() {
        let d = tmp("fail");
        let p = with_folder(&d);
        let out = d.join("out");
        let (mut f, _) = fake(Some("k1k1k1k1aa"), 1);
        assert!(tick(&p, &mut f, DAY - 86400, false).unwrap());
        // today's target is a folder: the rename fails
        std::fs::create_dir(out.join("Plexar Vault BOX_1 2025-12-14 k1k1k1k1.pvbackup")).unwrap();
        std::fs::write(out.join("other.tmp"), b"x").unwrap();
        f.status["generation"] = json!(2);
        assert!(tick(&p, &mut f, DAY, false).is_err());
        let mut names: Vec<String> = std::fs::read_dir(&out).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, ["Plexar Vault BOX_1 2025-12-13 k1k1k1k1.pvbackup", "Plexar Vault BOX_1 2025-12-14 k1k1k1k1.pvbackup", "other.tmp"]);
        assert!(out.join("Plexar Vault BOX_1 2025-12-13 k1k1k1k1.pvbackup").is_file());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn prune_keeps_newest_30_and_never_touches_look_alikes() {
        let d = tmp("prune");
        let p = with_folder(&d);
        let out = d.join("out");
        for i in 1..=32 {
            std::fs::write(out.join(format!("Plexar Vault BOX_1 {} k1k1k1k1.pvbackup", ymd(DAY - i * 86400))), b"old").unwrap();
        }
        let alikes = ["Plexar Vault OTHER 2000-01-01 k1k1k1k1.pvbackup", "Plexar Vault BOX_1 2000-01-01 k1k1k1k1.pvbackup.bak", "Plexar Vault BOX_1 2000-1-01 k1k1k1k1.pvbackup", "notes.txt"];
        for a in alikes {
            std::fs::write(out.join(a), b"keep").unwrap();
        }
        std::fs::create_dir(out.join("Plexar Vault BOX_1 1999-01-01 k1k1k1k1.pvbackup")).unwrap();
        let (mut f, _) = fake(Some("k1k1k1k1aa"), 1);
        assert!(tick(&p, &mut f, DAY, false).unwrap());
        let ours: Vec<String> = std::fs::read_dir(&out).unwrap().map(|e| e.unwrap()).filter(|e| e.file_type().unwrap().is_file())
            .map(|e| e.file_name().into_string().unwrap()).filter(|n| is_ours(n, "BOX_1", "k1k1k1k1")).collect();
        assert_eq!(ours.len(), 30);
        assert!(out.join("Plexar Vault BOX_1 2025-12-14 k1k1k1k1.pvbackup").is_file(), "the new one stays");
        assert!(!out.join(format!("Plexar Vault BOX_1 {} k1k1k1k1.pvbackup", ymd(DAY - 32 * 86400))).exists());
        assert!(!out.join(format!("Plexar Vault BOX_1 {} k1k1k1k1.pvbackup", ymd(DAY - 30 * 86400))).exists());
        assert!(out.join(format!("Plexar Vault BOX_1 {} k1k1k1k1.pvbackup", ymd(DAY - 29 * 86400))).exists());
        for a in alikes {
            assert!(out.join(a).is_file(), "{a}");
        }
        assert!(out.join("Plexar Vault BOX_1 1999-01-01 k1k1k1k1.pvbackup").is_dir());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn read_backup_strips_bom_and_refuses_junk() {
        let d = tmp("read");
        let f = d.join("b.pvbackup");
        std::fs::write(&f, b"\xEF\xBB\xBF{\"a\":1}").unwrap();
        assert_eq!(read_backup(f.to_str().unwrap()).unwrap()["a"], 1);
        std::fs::write(&f, b"nope").unwrap();
        assert_eq!(read_backup(f.to_str().unwrap()).unwrap_err(), NOT_BACKUP);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Older files dated later (the clock was wrong) must not push out the backup just written; another kit's files stay.
    #[test]
    fn prune_keeps_the_new_file_and_other_kits() {
        let d = std::env::temp_dir().join(format!("pvault-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let name = |day: u64, kit: &str| format!("Plexar Vault M {} {kit}.pvbackup", ymd(day * 86400));
        for i in 0..40 {
            std::fs::write(d.join(name(20_000 + i, "aaaaaaaa")), b"later").unwrap();
        }
        std::fs::write(d.join(name(1, "bbbbbbbb")), b"other kit").unwrap();
        let just = name(10_000, "aaaaaaaa");
        std::fs::write(d.join(&just), b"new").unwrap();
        prune(&d, "M", "aaaaaaaa", &just);
        assert!(d.join(&just).is_file() && d.join(name(1, "bbbbbbbb")).is_file());
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), KEEP + 1);
        std::fs::remove_dir_all(&d).unwrap();
    }
}

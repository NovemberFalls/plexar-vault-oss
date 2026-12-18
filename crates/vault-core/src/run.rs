use crate::scrub::{Scrubber, StreamScrubber};
use crate::Result;
use std::collections::BTreeMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct RunOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

// Kill the whole tree: grandchildren would otherwise keep the pipes open.
fn kill_tree(child: &mut std::process::Child) {
    let pid = child.id().to_string();
    #[cfg(windows)]
    let _ = Command::new("taskkill").args(["/F", "/T", "/PID", &pid]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    #[cfg(not(windows))]
    let _ = Command::new("kill").args(["-KILL", "--", &format!("-{pid}")]).status();
    let _ = child.kill();
}

/// Spawns `program args...` directly (no shell) with `extra_env` added; output is scrubbed.
pub fn run(program: &str, args: &[String], cwd: Option<&str>, extra_env: &BTreeMap<String, String>, scrubber: &Scrubber, timeout: Duration) -> Result<RunOutput> {
    let mut cmd = Command::new(program);
    cmd.args(args).envs(extra_env);
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    #[cfg(not(windows))]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0); // so kill_tree can signal the group
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| match e.kind() {
        // name what was refused: program and folder come from the action definition, never a secret
        std::io::ErrorKind::PermissionDenied => std::io::Error::new(e.kind(), format!(
            "access denied starting {program} (folder {}). The vault service runs as its own account (NT SERVICE\\PlexarVault) and cannot open programs or folders only your user can read, such as a per-user Python install", cwd.unwrap_or("not set"))),
        _ => e,
    })?;
    let pipe = |mut r: Box<dyn Read + Send>, s: Scrubber| {
        std::thread::spawn(move || {
            let mut st = StreamScrubber::new(&s);
            let (mut out, mut buf) = (Vec::new(), [0u8; 8192]);
            while let Ok(n @ 1..) = r.read(&mut buf) {
                out.extend(st.push(&buf[..n]));
            }
            out.extend(st.finish());
            out
        })
    };
    let out_t = pipe(Box::new(child.stdout.take().unwrap()), scrubber.clone());
    let err_t = pipe(Box::new(child.stderr.take().unwrap()), scrubber.clone());
    let deadline = Instant::now() + timeout;
    let (exit_code, timed_out) = loop {
        if let Some(st) = child.try_wait()? {
            break (st.code(), false);
        }
        if Instant::now() >= deadline {
            kill_tree(&mut child);
            let _ = child.wait();
            break (None, true);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    Ok(RunOutput { exit_code, stdout: out_t.join().unwrap_or_default(), stderr: err_t.join().unwrap_or_default(), timed_out })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> (&'static str, Vec<String>) {
        if cfg!(windows) { ("cmd", vec!["/C".into(), script.into()]) } else { ("sh", vec!["-c".into(), script.into()]) }
    }

    #[test]
    fn masks_env_echo() {
        let s = Scrubber::new(&["child-secret-xyz"]);
        let env = BTreeMap::from([("PV_T".to_string(), "child-secret-xyz".to_string())]);
        let cmd = if cfg!(windows) { "echo %PV_T% & echo %PV_T% 1>&2" } else { "echo $PV_T; echo $PV_T >&2" };
        let (p, a) = sh(cmd);
        let o = run(p, &a, None, &env, &s, Duration::from_secs(20)).unwrap();
        let (out, err) = (String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert!(out.contains("[pvault:masked]") && !out.contains("child-secret-xyz"), "{out}");
        assert!(err.contains("[pvault:masked]") && !err.contains("child-secret-xyz"), "{err}");
        assert_eq!(o.exit_code, Some(0));
    }

    #[test]
    fn exit_code_passes_through() {
        let (p, a) = sh("exit 7");
        let o = run(p, &a, None, &BTreeMap::new(), &Scrubber::new(&[]), Duration::from_secs(20)).unwrap();
        assert_eq!((o.exit_code, o.timed_out), (Some(7), false));
    }

    #[test]
    fn timeout_kills() {
        let (p, a) = sh(if cfg!(windows) { "ping -n 30 127.0.0.1" } else { "sleep 30" });
        let t = Instant::now();
        let o = run(p, &a, None, &BTreeMap::new(), &Scrubber::new(&[]), Duration::from_millis(500)).unwrap();
        assert!(o.timed_out && o.exit_code.is_none());
        assert!(t.elapsed() < Duration::from_secs(10));
    }
}

#[cfg(all(test, windows))]
mod denied_tests {
    #[test]
    fn access_denied_names_program_and_account() {
        // starting a folder as a program fails with access denied on Windows
        let e = super::run(r"C:\Windows", &[], Some(r"C:\"), &Default::default(), &super::Scrubber::new(&[]), std::time::Duration::from_secs(5)).unwrap_err().to_string();
        assert!(e.contains(r"C:\Windows") && e.contains("NT SERVICE"), "{e}");
    }
}

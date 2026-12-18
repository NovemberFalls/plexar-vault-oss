//! SPEC 7.9: runs the vault's run-as-user actions as the signed-in user. The service has already approved each job
//! and only hands jobs to the installed app. A separate pipe connection, so the long wait never blocks the UI's calls.
use serde_json::{json, Value};
use std::time::Duration;
use vault_core::actions::{UserJob, COMMAND_TIMEOUT};
use vault_core::scrub::Scrubber;
use vault_ipc::Client;

pub fn start() {
    std::thread::spawn(|| loop {
        if let Ok(mut c) = Client::connect(&vault_ipc::pipe_name()) {
            while serve_one(&mut c).is_ok() {}
        }
        std::thread::sleep(Duration::from_secs(3)); // service down or restarting
    });
}

fn serve_one(c: &mut Client) -> Result<(), String> {
    let r = c.call("user_job_wait", json!({}), None)?;
    let Some(id) = r["id"].as_u64() else { return Ok(()) };
    let job: UserJob = serde_json::from_value(r["job"].clone()).map_err(|_| "bad job")?;
    c.call("user_job_done", answer(id, &job), None).map(|_| ())
}

fn answer(id: u64, job: &UserJob) -> Value {
    let values: Vec<&str> = job.env.values().map(String::as_str).collect();
    match vault_core::run::run(&job.program, &job.args, job.cwd.as_deref(), &job.env, &Scrubber::new(&values), COMMAND_TIMEOUT) {
        Ok(o) => json!({"id": id, "exit_code": o.exit_code, "timed_out": o.timed_out,
            "stdout": String::from_utf8_lossy(&o.stdout), "stderr": String::from_utf8_lossy(&o.stderr)}),
        Err(e) => json!({"id": id, "error": e.to_string()}),
    }
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn runs_with_env_and_scrubs() {
        let job = vault_core::actions::UserJob {
            program: r"C:\Windows\System32\cmd.exe".into(),
            args: vec!["/c".into(), "echo %K%".into()],
            cwd: Some(r"C:\".into()),
            env: [("K".to_string(), "secret-value-123".to_string())].into(),
        };
        let a = super::answer(7, &job);
        assert_eq!((a["id"].as_u64(), a["exit_code"].as_i64()), (Some(7), Some(0)));
        let out = a["stdout"].as_str().unwrap();
        assert!(!out.contains("secret-value-123") && !out.trim().is_empty(), "{out}");
    }
}

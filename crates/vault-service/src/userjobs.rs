//! SPEC 7.9: run-as-user actions. run_action approves and resolves the secrets as usual, then hands the command to
//! the desktop app (running as the signed-in user), which waits in `user_job_wait`, runs it and answers `user_job_done`.
use std::collections::{HashMap, HashSet};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};
use vault_core::actions::UserJob;
use vault_core::run::RunOutput;

/// How long a job waits for the app to pick it up, and how long it may then run (the command timeout is 120 s).
pub const PICKUP: Duration = Duration::from_secs(10);
pub const RUN: Duration = Duration::from_secs(135);
pub const NO_APP: &str = "this action runs as you: open Plexar Vault and try again";

#[derive(Default)]
pub struct Jobs {
    inner: Mutex<Inner>,
    cv: Condvar,
}

#[derive(Default)]
struct Inner {
    next: u64,
    queue: Vec<(u64, UserJob)>,
    taken: HashSet<u64>,
    done: HashMap<u64, Result<RunOutput, String>>,
}

impl Jobs {
    /// run_action's side: hand the job over and wait for the app's result.
    pub fn run(&self, job: UserJob) -> Result<RunOutput, String> {
        let start = Instant::now();
        let mut g = self.inner.lock().unwrap();
        g.next += 1;
        let id = g.next;
        g.queue.push((id, job));
        self.cv.notify_all();
        loop {
            if let Some(r) = g.done.remove(&id) {
                g.taken.remove(&id);
                return r;
            }
            let taken = g.taken.contains(&id);
            match (if taken { RUN } else { PICKUP }).checked_sub(start.elapsed()) {
                Some(left) if !left.is_zero() => g = self.cv.wait_timeout(g, left).unwrap().0,
                _ => {
                    // a late answer finds the id gone and is dropped
                    g.queue.retain(|(i, _)| *i != id);
                    g.taken.remove(&id);
                    return Err(if taken { "the action did not finish in time" } else { NO_APP }.into());
                }
            }
        }
    }

    /// The app's side: wait up to `wait` for the next job.
    pub fn take(&self, wait: Duration) -> Option<(u64, UserJob)> {
        let deadline = Instant::now() + wait;
        let mut g = self.inner.lock().unwrap();
        loop {
            if !g.queue.is_empty() {
                let (id, job) = g.queue.remove(0);
                g.taken.insert(id);
                return Some((id, job));
            }
            let left = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
            g = self.cv.wait_timeout(g, left).unwrap().0;
        }
    }

    /// The app's answer; ignored unless that job is still out.
    pub fn done(&self, id: u64, r: Result<RunOutput, String>) {
        let mut g = self.inner.lock().unwrap();
        if g.taken.contains(&id) {
            g.done.insert(id, r);
            self.cv.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn job() -> UserJob {
        UserJob { program: "p".into(), args: vec![], cwd: None, env: Default::default() }
    }

    #[test]
    fn hand_over_and_answer() {
        let jobs = Arc::new(Jobs::default());
        let j = jobs.clone();
        let app = std::thread::spawn(move || {
            let (id, job) = j.take(Duration::from_secs(5)).unwrap();
            assert_eq!(job.program, "p");
            j.done(id, Ok(RunOutput { exit_code: Some(3), stdout: b"out".to_vec(), stderr: vec![], timed_out: false }));
        });
        let r = jobs.run(job()).unwrap();
        app.join().unwrap();
        assert_eq!((r.exit_code, r.stdout), (Some(3), b"out".to_vec()));
        assert!(jobs.take(Duration::from_millis(10)).is_none());
    }

    #[test]
    fn no_app_times_out_and_late_answer_is_dropped() {
        let jobs = Jobs::default();
        assert!(jobs.take(Duration::from_millis(10)).is_none());
        let t = Instant::now();
        assert_eq!(jobs.run(job()).unwrap_err(), NO_APP);
        assert!(t.elapsed() >= PICKUP);
        jobs.done(1, Ok(RunOutput { exit_code: Some(0), stdout: vec![], stderr: vec![], timed_out: false }));
        assert!(jobs.inner.lock().unwrap().done.is_empty() && jobs.inner.lock().unwrap().queue.is_empty());
    }
}

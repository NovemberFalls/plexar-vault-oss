//! pvault-updater: the PlexarVaultUpdater service (SPEC §11). Pipe ops `check` and `install {version}`.
#[cfg(not(windows))]
fn main() {
    eprintln!("pvault-updater runs on Windows only");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        None => service::run().map_err(|e| format!("service: {e}")),
        #[cfg(debug_assertions)]
        Some("--console") => console(&args[1..]),
        _ => Err("pvault-updater runs as the PlexarVaultUpdater service".into()),
    };
    if let Err(e) = res {
        eprintln!("pvault-updater: {e}");
        std::process::exit(1);
    }
}

#[cfg(all(windows, debug_assertions))]
fn console(rest: &[String]) -> Result<(), String> {
    let (mut pipe, mut feed, mut dir, mut name) = (None, None, None, None);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let slot = match a.as_str() {
            "--pipe" => &mut pipe,
            "--feed" => &mut feed,
            "--install-dir" => &mut dir,
            "--service-name" => &mut name,
            _ => return Err(format!("unknown argument: {a}")),
        };
        *slot = Some(it.next().cloned().ok_or(format!("{a} needs a value"))?);
    }
    let need = |v: Option<String>, n: &str| v.ok_or(format!("{n} is required"));
    let staging = std::env::temp_dir().join(format!("pvault-updater-staging-{}", std::process::id()));
    let u = updater(need(feed, "--feed")?, need(dir, "--install-dir")?.into(), staging, need(name, "--service-name")?, vault_ipc::pipe_name());
    pipe::serve(u, &need(pipe, "--pipe")?, pipe::CONSOLE_SDDL)
}

#[cfg(windows)]
fn updater(feed: String, install_dir: std::path::PathBuf, staging: std::path::PathBuf, service: String, vault_pipe: String) -> vault_updater::Updater<scm::Scm> {
    vault_updater::Updater { feed, pubkey: vault_updater::RELEASE_PUB.into(), install_dir, staging, svc: scm::Scm { name: service, pipe: vault_pipe }, ready_timeout: std::time::Duration::from_secs(30) }
}

/// The real vault service, driven through the SCM; `version` asks it for `status` over its pipe.
#[cfg(windows)]
mod scm {
    use std::ffi::OsStr;
    use std::time::{Duration, Instant};
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    pub struct Scm {
        pub name: String,
        pub pipe: String,
    }

    impl Scm {
        fn open(&self) -> Result<windows_service::service::Service, String> {
            let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(|_| "service manager unavailable")?;
            m.open_service(&self.name, ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP).map_err(|_| "vault service not found".into())
        }
    }

    impl vault_updater::Services for Scm {
        fn stop(&self) -> Result<(), String> {
            let s = self.open()?;
            let deadline = Instant::now() + Duration::from_secs(30);
            let _ = s.stop(); // fails harmlessly when already stopped
            loop {
                if s.query_status().map_err(|_| "service query failed")?.current_state == ServiceState::Stopped {
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    return Err("vault service did not stop".into());
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }

        fn start(&self) -> Result<(), String> {
            self.open()?.start(&[] as &[&OsStr]).map_err(|_| "vault service did not start".into())
        }

        fn version(&self) -> Option<String> {
            let mut c = vault_ipc::Client::connect(&self.pipe).ok()?;
            c.call("status", serde_json::json!({}), None).ok()?["version"].as_str().map(String::from)
        }
    }
}

#[cfg(windows)]
mod pipe {
    use serde_json::{json, Value};
    use std::fs::File;
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use vault_ipc::{read_frame, write_frame, Request};
    use vault_updater::{Services, Updater};
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT};

    pub const PIPE: &str = r"\\.\pipe\plexar-vault-updater";
    // Same rights as the vault pipe: interactive users may connect, not create instances (SPEC §11, 8.6).
    pub const SERVICE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;OW)(A;;0x12019b;;;IU)";
    #[cfg(debug_assertions)]
    pub const CONSOLE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;OW)";
    const MAX_CONNECTIONS: usize = 16;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn create(pipe: &str, sddl: &str, first: bool) -> io::Result<File> {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let w = wide(sddl);
        // SAFETY: w is NUL-terminated; sd is freed with LocalFree below.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let name = wide(pipe);
        let open = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        let mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        // SAFETY: all pointers are live for the call.
        let h = unsafe { CreateNamedPipeW(name.as_ptr(), open, mode, PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, &sa) };
        let e = io::Error::last_os_error();
        // SAFETY: sd came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(sd as _) };
        if h == INVALID_HANDLE_VALUE {
            return Err(e);
        }
        // SAFETY: h is a fresh, owned pipe handle.
        Ok(unsafe { File::from_raw_handle(h as _) })
    }

    pub fn serve<S: Services + Send + Sync + 'static>(u: Updater<S>, pipe: &str, sddl: &str) -> Result<(), String> {
        // The mutex also serializes installs: one at a time.
        let u = Arc::new(Mutex::new(u));
        let conns = Arc::new(AtomicUsize::new(0));
        let mut first = true;
        loop {
            let f = match create(pipe, sddl, first) {
                Ok(f) => f,
                Err(e) if first => return Err(format!("create pipe: {e}")),
                Err(_) => {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    continue;
                }
            };
            first = false;
            // SAFETY: f owns a valid pipe handle.
            if unsafe { ConnectNamedPipe(f.as_raw_handle() as _, std::ptr::null_mut()) } == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
                continue;
            }
            if conns.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                conns.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let (u, conns) = (u.clone(), conns.clone());
            std::thread::spawn(move || {
                connection(&u, f);
                conns.fetch_sub(1, Ordering::SeqCst);
            });
        }
    }

    fn connection<S: Services>(u: &Mutex<Updater<S>>, mut f: File) {
        while let Ok(v) = read_frame(&mut f) {
            let Ok(req) = serde_json::from_value::<Request>(v) else { return };
            let res = match req.op.as_str() {
                "check" => Ok(u.lock().unwrap_or_else(|e| e.into_inner()).check()),
                // Only a version string is taken from the client: never a URL or a path.
                "install" => match req.args.get("version").and_then(Value::as_str) {
                    Some(v) => match u.try_lock() {
                        Ok(g) => g.install(v),
                        Err(_) => Err("an update is already running".into()),
                    },
                    None => Err("install needs a version".into()),
                },
                _ => Err("unknown op".into()),
            };
            let resp = match res {
                Ok(ok) => json!({"id": req.id, "ok": ok}),
                Err(err) => json!({"id": req.id, "err": err}),
            };
            if write_frame(&mut f, &resp).is_err() {
                return;
            }
        }
    }
}

#[cfg(windows)]
mod service {
    use std::ffi::OsString;
    use std::sync::OnceLock;
    use std::time::Duration;
    use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
    use windows_service::{define_windows_service, service_dispatcher};

    const NAME: &str = "PlexarVaultUpdater";
    static HANDLE: OnceLock<ServiceStatusHandle> = OnceLock::new();

    define_windows_service!(ffi_main, service_main);

    pub fn run() -> windows_service::Result<()> {
        service_dispatcher::start(NAME, ffi_main)
    }

    fn status(state: ServiceState, code: u32) {
        let accept = if state == ServiceState::Running { ServiceControlAccept::STOP } else { ServiceControlAccept::empty() };
        if let Some(h) = HANDLE.get() {
            let _ = h.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accept,
                exit_code: ServiceExitCode::Win32(code),
                checkpoint: 0,
                wait_hint: Duration::ZERO,
                process_id: None,
            });
        }
    }

    fn dirs() -> Result<(std::path::PathBuf, std::path::PathBuf), String> {
        let pf = std::env::var_os("ProgramFiles").ok_or("ProgramFiles is not set")?;
        let pd = std::env::var_os("ProgramData").ok_or("ProgramData is not set")?;
        Ok((std::path::PathBuf::from(pf).join("PlexarVault"), std::path::PathBuf::from(pd).join("PlexarVaultUpdater")))
    }

    fn service_main(_: Vec<OsString>) {
        let handler = |c| match c {
            ServiceControl::Stop => {
                status(ServiceState::Stopped, 0);
                std::process::exit(0);
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let Ok(h) = service_control_handler::register(NAME, handler) else { return };
        let _ = HANDLE.set(h);
        status(ServiceState::Running, 0);
        let res = dirs().and_then(|(install, staging)| {
            let u = super::updater(vault_updater::FEED.into(), install, staging, "PlexarVault".into(), vault_ipc::DEFAULT_PIPE.into());
            super::pipe::serve(u, super::pipe::PIPE, super::pipe::SERVICE_SDDL)
        });
        status(ServiceState::Stopped, if res.is_err() { 1 } else { 0 });
    }
}

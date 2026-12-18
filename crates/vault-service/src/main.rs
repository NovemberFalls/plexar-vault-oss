//! pvault-service: the Plexar Vault broker (SPEC §8).
#[cfg(windows)]
mod auth;
#[cfg(windows)]
mod phone;
#[cfg(windows)]
mod server;

#[cfg(not(windows))]
fn main() {
    eprintln!("pvault-service runs on Windows only");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        None => service::run().map_err(|e| format!("service: {e}")),
        Some("enroll") => enroll(&args[1..]),
        Some("reset-approver") => reset_approver(&args[1..]),
        #[cfg(debug_assertions)]
        Some("--console") => console(&args[1..]),
        _ => Err("usage: pvault-service enroll <pubfile> | reset-approver".into()),
    };
    if let Err(e) = res {
        eprintln!("pvault-service: {e}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn service_home() -> Result<std::path::PathBuf, String> {
    let pd = std::env::var_os("ProgramData").ok_or("ProgramData is not set")?;
    Ok(std::path::PathBuf::from(pd).join("PlexarVault"))
}

#[cfg(all(windows, debug_assertions))]
fn console(rest: &[String]) -> Result<(), String> {
    let (mut home, mut pipe) = (None, vault_ipc::DEFAULT_PIPE.to_string());
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--home" => home = it.next().map(std::path::PathBuf::from),
            "--pipe" => pipe = it.next().cloned().ok_or("--pipe needs a value")?,
            _ => return Err(format!("unknown argument: {a}")),
        }
    }
    let home = home.ok_or("--home <dir> is required")?;
    std::fs::create_dir_all(&home).map_err(|e| format!("home: {e}"))?;
    server::serve(&home, &pipe, server::CONSOLE_SDDL)
}

/// Lockout recovery (SPEC 9.6): approver back to "either". Run elevated with the service stopped; no prompt.
/// Debug builds also take `--home <dir>`.
#[cfg(windows)]
fn reset_approver(rest: &[String]) -> Result<(), String> {
    #[cfg_attr(not(debug_assertions), allow(unused_mut))]
    let mut home = None;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            #[cfg(debug_assertions)]
            "--home" => home = it.next().map(std::path::PathBuf::from),
            _ => return Err(format!("unknown argument: {a}")),
        }
    }
    let home = match home {
        Some(h) => h,
        None => service_home()?,
    };
    let path = phone::reset_approver(&home)?;
    println!("approver set to either in {}", path.display());
    println!("Run this with the PlexarVault service stopped, then start it again.");
    Ok(())
}

/// No elevation check here: the data dir ACL (Administrators/SYSTEM only) is the gate.
/// Debug builds also take `--home <dir>` (plain file, console mode) and `--yes` (tests).
#[cfg(windows)]
fn enroll(rest: &[String]) -> Result<(), String> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use sha2::{Digest, Sha256};
    #[cfg_attr(not(debug_assertions), allow(unused_mut))]
    let (mut pubfile, mut home, mut yes) = (None, None, false);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            #[cfg(debug_assertions)]
            "--home" => home = it.next().map(std::path::PathBuf::from),
            #[cfg(debug_assertions)]
            "--yes" => yes = true,
            _ if pubfile.is_none() => pubfile = Some(a.clone()),
            _ => return Err(format!("unknown argument: {a}")),
        }
    }
    let pubfile = pubfile.ok_or("usage: pvault-service enroll <pubfile>")?;
    let text = std::fs::read_to_string(&pubfile).map_err(|e| format!("read {pubfile}: {e}"))?;
    auth::parse_pub(&text).ok_or("not a base64 RSA SubjectPublicKeyInfo")?;
    let der = B64.decode(text.trim()).map_err(|_| "not base64")?;
    let hex = Sha256::digest(&der).chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect::<Vec<_>>().join(" ");
    println!("SHA-256: {hex}");
    if !yes {
        println!("Check that this matches the fingerprint shown in Plexar Vault, then type yes:");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map_err(|e| format!("stdin: {e}"))?;
        if line.trim() != "yes" {
            return Err("not enrolled: confirmation was not 'yes'".into());
        }
    }
    let service = home.is_none();
    let dest = match home {
        Some(h) => h,
        None => service_home()?,
    }
    .join("hello.pub");
    let werr = |e: std::io::Error| format!("write {}: {e}", dest.display());
    std::fs::write(&dest, b"").map_err(werr)?;
    if service {
        // Lock the ACL before the key goes in: Administrators/SYSTEM write, the service only reads.
        let st = std::process::Command::new("icacls.exe")
            .arg(&dest)
            .args(["/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F", r"NT SERVICE\PlexarVault:R"])
            .stdout(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("icacls: {e}"))?;
        if !st.success() {
            return Err(format!("icacls failed on {}", dest.display()));
        }
    }
    std::fs::write(&dest, text.trim()).map_err(werr)?;
    println!("enrolled: {}", dest.display());
    Ok(())
}

#[cfg(windows)]
mod service {
    use std::ffi::OsString;
    use std::sync::OnceLock;
    use std::time::Duration;
    use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
    use windows_service::{define_windows_service, service_dispatcher};

    const NAME: &str = "PlexarVault";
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
        let res = super::service_home().and_then(|home| {
            std::fs::create_dir_all(&home).map_err(|e| e.to_string())?;
            crate::server::serve(&home, vault_ipc::DEFAULT_PIPE, crate::server::SERVICE_SDDL)
        });
        status(ServiceState::Stopped, if res.is_err() { 1 } else { 0 });
    }
}

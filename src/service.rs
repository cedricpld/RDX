//! Mode avancé (poste distant uniquement, droits admin requis) :
//! - `install_service()` : copie `remdx.exe` dans `C:\Program Files\RemDX\` et enregistre `RemDXService` (LocalSystem).
//! - `run_windows_service()` : vrai service SCM Windows (Session 0) qui lance `remdx.exe --host-agent`
//!   dans la session console active avec les privilèges `SYSTEM` (écran verrouillé + UAC + vrai Alt+Tab).
use anyhow::{bail, Context, Result};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use windows::core::{w, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId,
    TOKEN_ALL_ACCESS,
};
use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, WaitForSingleObject,
    CREATE_NO_WINDOW as WIN_CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTUPINFOW,
};

const SERVICE_NAME: &str = "RemDXService";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
static STOP_SVC: AtomicBool = AtomicBool::new(false);
static mut SVC_STATUS_HANDLE: SERVICE_STATUS_HANDLE = SERVICE_STATUS_HANDLE(std::ptr::null_mut());

pub fn install_dir() -> PathBuf {
    PathBuf::from(r"C:\Program Files\RemDX")
}

pub fn installed_exe() -> PathBuf {
    install_dir().join("remdx.exe")
}

pub fn is_service_installed() -> bool {
    Command::new("sc.exe")
        .args(["query", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn is_service_running() -> bool {
    Command::new("sc.exe")
        .args(["query", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("RUNNING"))
        .unwrap_or(false)
}

pub fn install_service() -> Result<()> {
    // Synchronise la config & clés DPAPI (LOCAL_MACHINE) dans C:\ProgramData\RemDX pour le service SYSTEM
    crate::config::sync_to_service_dir()?;
    let cur = std::env::current_exe().context("exe courant introuvable")?;
    let dir = install_dir();
    std::fs::create_dir_all(&dir).context("création C:\\Program Files\\RemDX")?;
    let dst = installed_exe();
    if cur != dst {
        std::fs::copy(&cur, &dst).context("copie de remdx.exe vers Program Files")?;
    }

    let _ = Command::new("sc.exe")
        .args(["stop", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = Command::new("sc.exe")
        .args(["delete", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let bin_path = format!("\"{}\" --service", dst.display());
    let out = Command::new("sc.exe")
        .args([
            "create",
            SERVICE_NAME,
            "binPath=",
            &bin_path,
            "start=",
            "auto",
            "obj=",
            "LocalSystem",
            "DisplayName=",
            "RemDX Remote Desktop Service",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("sc.exe create")?;

    if !out.status.success() {
        bail!(
            "Échec création service : {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let _ = Command::new("sc.exe")
        .args(["start", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    Ok(())
}

pub fn uninstall_service() -> Result<()> {
    let _ = Command::new("sc.exe")
        .args(["stop", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = Command::new("sc.exe")
        .args(["delete", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    Ok(())
}

pub fn run_windows_service() {
    unsafe {
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(w!("RemDXService").as_ptr() as *mut _),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        let _ = StartServiceCtrlDispatcherW(table.as_ptr());
    }
}

unsafe fn set_svc_state(state: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE) {
    let h = SVC_STATUS_HANDLE;
    if h.0.is_null() {
        return;
    }
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP } else { 0 },
        ..Default::default()
    };
    let _ = SetServiceStatus(h, &st);
}

unsafe extern "system" fn service_ctrl_handler(ctrl: u32) {
    if ctrl == SERVICE_CONTROL_STOP {
        STOP_SVC.store(true, Ordering::Relaxed);
        set_svc_state(SERVICE_STOPPED);
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    if let Ok(h) = RegisterServiceCtrlHandlerW(w!("RemDXService"), Some(service_ctrl_handler)) {
        SVC_STATUS_HANDLE = h;
    }
    set_svc_state(SERVICE_START_PENDING);
    set_svc_state(SERVICE_RUNNING);

    // Auto-update silencieux du service SYSTEM en arrière-plan (zéro UAC requis)
    let update_restart = std::sync::Arc::new(AtomicBool::new(false));
    let upd_flag = update_restart.clone();
    std::thread::spawn(move || {
        let exe = installed_exe();
        let _ = std::fs::remove_file(exe.with_extension("exe.old"));
        std::thread::sleep(std::time::Duration::from_secs(15));
        while !STOP_SVC.load(Ordering::Relaxed) {
            if let Ok(Some(rel)) = crate::update::check() {
                if crate::update::install_service_binary(&rel, &exe).is_ok() {
                    upd_flag.store(true, Ordering::Relaxed);
                }
            }
            for _ in 0..900 {
                if STOP_SVC.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
    });

    while !STOP_SVC.load(Ordering::Relaxed) {
        let sess_id = WTSGetActiveConsoleSessionId();
        if sess_id != 0xFFFF_FFFF {
            if let Some(child_proc) = spawn_system_agent_in_session(sess_id) {
                while !STOP_SVC.load(Ordering::Relaxed) {
                    if update_restart.swap(false, Ordering::Relaxed) {
                        let _ = windows::Win32::System::Threading::TerminateProcess(child_proc, 0);
                        break;
                    }
                    if WaitForSingleObject(child_proc, 1000).0 == 0 {
                        break;
                    }
                    if WTSGetActiveConsoleSessionId() != sess_id {
                        break;
                    }
                }
                let _ = CloseHandle(child_proc);
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    set_svc_state(SERVICE_STOPPED);
}

unsafe fn spawn_system_agent_in_session(session_id: u32) -> Option<HANDLE> {
    let mut cur_tok = HANDLE::default();
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut cur_tok).ok()?;
    let mut dup_tok = HANDLE::default();
    let ok_dup = DuplicateTokenEx(
        cur_tok,
        TOKEN_ALL_ACCESS,
        None,
        SecurityImpersonation,
        TokenPrimary,
        &mut dup_tok,
    )
    .is_ok();
    let _ = CloseHandle(cur_tok);
    if !ok_dup {
        return None;
    }

    let ok_sess = SetTokenInformation(
        dup_tok,
        TokenSessionId,
        &session_id as *const u32 as *const _,
        std::mem::size_of::<u32>() as u32,
    )
    .is_ok();
    if !ok_sess {
        let _ = CloseHandle(dup_tok);
        return None;
    }

    let exe = installed_exe();
    let mut cmd: Vec<u16> = format!("\"{}\" --host-agent", exe.display())
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        lpDesktop: PWSTR(w!("winsta0\\default").as_ptr() as *mut _),
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();

    let created = CreateProcessAsUserW(
        dup_tok,
        None,
        PWSTR(cmd.as_mut_ptr()),
        None,
        None,
        false,
        WIN_CREATE_NO_WINDOW,
        None,
        None,
        &si,
        &mut pi,
    )
    .is_ok();
    let _ = CloseHandle(dup_tok);

    if created {
        let _ = CloseHandle(pi.hThread);
        Some(pi.hProcess)
    } else {
        None
    }
}

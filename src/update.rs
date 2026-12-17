//! Mise Ã  jour automatique via GitHub Releases (cedricpld/RDX).
//! - Version courante : injectÃ©e par la CI (`RDX_VERSION`), sinon `CARGO_PKG_VERSION`.
//! - VÃ©rification : `curl.exe` (fourni avec Windows 10/11, aucun droit admin) sur l'API GitHub.
//! - Installation : tÃ©lÃ©chargement de `rdx.exe` Ã  cÃ´tÃ© de l'exÃ©cutable, puis script `.cmd`
//!   qui attend la fermeture, remplace le binaire et relance RDX.
use anyhow::{bail, Context, Result};
use std::os::windows::process::CommandExt;
use std::process::Command;

pub const VERSION: &str = match option_env!("RDX_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};
const API: &str = "https://api.github.com/repos/cedricpld/RemDX/releases/latest";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Debug)]
pub struct Release {
    pub version: String,
    pub url: String,
}

fn parse_ver(s: &str) -> Vec<u64> {
    s.trim().trim_start_matches('v').split('.').map(|p| p.parse().unwrap_or(0)).collect()
}

pub fn is_newer(remote: &str, local: &str) -> bool {
    let (mut a, mut b) = (parse_ver(remote), parse_ver(local));
    let n = a.len().max(b.len());
    a.resize(n, 0);
    b.resize(n, 0);
    a > b
}

fn json_str(body: &str, key: &str, from: usize) -> Option<(String, usize)> {
    let pat = format!("\"{key}\"");
    let i = body[from..].find(&pat)? + from + pat.len();
    let q1 = body[i..].find('"')? + i + 1;
    let q2 = body[q1..].find('"')? + q1;
    Some((body[q1..q2].to_string(), q2))
}

/// Renvoie la release si elle est strictement plus rÃ©cente que la version en cours.
pub fn check() -> Result<Option<Release>> {
    let out = Command::new("curl.exe")
        .args(["-fsSL", "--max-time", "10", "-H", "User-Agent: RemDX-updater", API])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("curl.exe introuvable")?;
    if !out.status.success() {
        bail!("GitHub injoignable");
    }
    let body = String::from_utf8_lossy(&out.stdout);
    let (tag, _) = json_str(&body, "tag_name", 0).context("tag_name absent")?;
    // Cherche l'asset rdx.exe
    let mut pos = 0;
    let mut url = None;
    while let Some((u, p)) = json_str(&body, "browser_download_url", pos) {
        pos = p;
        if u.to_ascii_lowercase().ends_with("/remdx.exe") || u.to_ascii_lowercase().ends_with("/rdx.exe") {
            url = Some(u);
            break;
        }
    }
    let Some(url) = url else { return Ok(None) };
    if !url.starts_with("https://github.com/cedricpld/RemDX/")
        && !url.starts_with("https://github.com/cedricpld/RDX/")
    {
        bail!("URL de release inattendue");
    }
    let version = tag.trim_start_matches('v').to_string();
    Ok(is_newer(&version, VERSION).then_some(Release { version, url }))
}

/// TÃ©lÃ©charge et remplace l'exÃ©cutable, puis relance RDX. Le processus courant doit quitter ensuite.
pub fn install(rel: &Release) -> Result<()> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().context("dossier exe")?;
    let new_exe = dir.join("remdx.update.exe");
    let st = Command::new("curl.exe")
        .args(["-fsSL", "--max-time", "300", "-o"])
        .arg(&new_exe)
        .arg(&rel.url)
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    if !st.success() || std::fs::metadata(&new_exe).map(|m| m.len() < 500_000).unwrap_or(true) {
        let _ = std::fs::remove_file(&new_exe);
        bail!("TÃ©lÃ©chargement Ã©chouÃ©");
    }
    let script = dir.join("remdx-update.cmd");
    let pid = std::process::id();
    std::fs::write(
        &script,
        format!(
            "@echo off\r\n:w\r\ntasklist /FI \"PID eq {pid}\" | find \"{pid}\" >nul && (timeout /t 1 /nobreak >nul & goto w)\r\n\
             move /Y \"{new}\" \"{exe}\" >nul\r\nstart \"\" \"{exe}\"\r\ndel \"%~f0\"\r\n",
            new = new_exe.display(),
            exe = exe.display()
        ),
    )?;
    Command::new("cmd.exe")
        .args(["/C"])
        .arg(&script)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub enum UpdState {
    #[default]
    Idle,
    Checking,
    UpToDate,
    Available(Release),
    Installing,
    Failed(String),
}

pub static STATE: std::sync::Mutex<UpdState> = std::sync::Mutex::new(UpdState::Idle);

/// VÃ©rifie au dÃ©marrage puis toutes les 6 h, en arriÃ¨re-plan.
/// Met à jour silencieusement le binaire du service (`C:\Program Files\RemDX\remdx.exe`)
/// sans UAC (appelé depuis `RemDXService` qui tourne déjà en `SYSTEM`).
pub fn install_service_binary(rel: &Release, exe_path: &std::path::Path) -> Result<()> {
    let tmp = exe_path.with_extension("exe.new");
    let old = exe_path.with_extension("exe.old");
    let st = Command::new("curl.exe")
        .args(["-fsSL", "--max-time", "300", "-o"])
        .arg(&tmp)
        .arg(&rel.url)
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    if !st.success() || std::fs::metadata(&tmp).map(|m| m.len() < 500_000).unwrap_or(true) {
        let _ = std::fs::remove_file(&tmp);
        bail!("Téléchargement échoué");
    }
    let _ = std::fs::remove_file(&old);
    if exe_path.exists() {
        std::fs::rename(exe_path, &old)?;
    }
    if let Err(e) = std::fs::rename(&tmp, exe_path) {
        let _ = std::fs::rename(&old, exe_path);
        return Err(e.into());
    }
    Ok(())
}

pub fn spawn_checker(ctx: eframe::egui::Context) {
    std::thread::Builder::new()
        .name("rdx-update".into())
        .spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(8));
            if let Ok(Some(rel)) = check() {
                if let Ok(mut s) = STATE.lock() {
                    if matches!(*s, UpdState::Idle) {
                        *s = UpdState::Available(rel);
                    }
                }
                ctx.request_repaint();
            }
            std::thread::sleep(std::time::Duration::from_secs(6 * 3600));
        })
        .ok();
}

/// Déclenche une vérification immédiate (bouton UI ou clic droit dans le Tray).
pub fn check_now(ctx: eframe::egui::Context) {
    if let Ok(mut s) = STATE.lock() {
        if matches!(*s, UpdState::Checking | UpdState::Installing) {
            return;
        }
        *s = UpdState::Checking;
    }
    ctx.request_repaint();
    std::thread::Builder::new()
        .name("rdx-update-now".into())
        .spawn(move || {
            let next = match check() {
                Ok(Some(rel)) => UpdState::Available(rel),
                Ok(None) => UpdState::UpToDate,
                Err(e) => UpdState::Failed(format!("{e:#}")),
            };
            if let Ok(mut s) = STATE.lock() {
                *s = next;
            }
            ctx.request_repaint();
        })
        .ok();
}

pub fn start_install(rel: Release, ctx: eframe::egui::Context) {
    *STATE.lock().unwrap() = UpdState::Installing;
    std::thread::spawn(move || match install(&rel) {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            *STATE.lock().unwrap() = UpdState::Failed(format!("{e:#}"));
            ctx.request_repaint();
        }
    });
}

/// Le processus courant a-t-il les droits administrateur ?
pub fn is_elevated() -> bool {
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
}

/// Relance RDX en Ã©lÃ©vation UAC pour installer le service avancÃ© (poste distant uniquement).
#[allow(dead_code)]
pub fn request_advanced_install() {
    use windows::core::{w, HSTRING, PCWSTR};
    if let Ok(exe) = std::env::current_exe() {
        let exe_h = HSTRING::from(exe.as_os_str());
        unsafe {
            windows::Win32::UI::Shell::ShellExecuteW(
                None,
                w!("runas"),
                PCWSTR(exe_h.as_ptr()),
                w!("install-service"),
                PCWSTR::null(),
                windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn version_compare() {
        assert!(is_newer("0.3.12", "0.3.9"));
        assert!(is_newer("v1.0", "0.9.99"));
        assert!(!is_newer("0.3.0", "0.3.0"));
        assert!(!is_newer("0.2.50", "0.3.0"));
    }
}

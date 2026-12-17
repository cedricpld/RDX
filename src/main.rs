// Masque la console noire au double-clic sur rdx.exe, tout en réattachant la console si lancé depuis un terminal !
#![cfg_attr(not(test), windows_subsystem = "windows")]

mod capture;
mod clipboard;
mod codec;
mod config;
mod crypto;
mod host;
mod icon;
mod net;
mod proto;
mod service;
mod tray;
mod ui;
mod update;
mod viewer;

use anyhow::{bail, Result};
use windows::core::w;
use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};

const HELP: &str = "RemDX v0.3 — Bureau distant P2P chiffré (Noise KK + TOTP + Hole Punching UDP)

Usage :
  rdx                                  Lance l'interface graphique (mode par défaut)
  rdx --tray                           Lance RDX en arrière-plan (System Tray + partage actif)
  rdx init                             Affiche (ou crée) la clé publique de ce poste
  rdx monitors                         Liste les écrans détectés (résolutions & orientations)
  rdx setup-host <clé_viewer> [signal] Configure le poste école en ligne de commande
  rdx setup-viewer <clé_host> [signal] Configure le poste maison en ligne de commande
  rdx host [n°écran] [--autostart|--no-autostart]
";

fn attach_parent_console() {
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(dwProcessId: u32) -> i32;
    }
    unsafe {
        let _ = AttachConsole(u32::MAX); // ATTACH_PARENT_PROCESS = -1
    }
}

fn enable_per_monitor_dpi() {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(|s| s.as_str()) == Some("--kb-hook") {
        let parent_pid = args.get(1).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        let cap_sys = args.get(2).map(|s| s != "0").unwrap_or(true);
        viewer::run_kb_hook_helper(parent_pid, cap_sys);
        return;
    }
    enable_per_monitor_dpi();
    net::enable_high_precision_timer();
    if !args.is_empty() && args[0] != "--tray" && args[0] != "--host-ui" {
        attach_parent_console();
    }
    if let Err(e) = run(&args) {
        attach_parent_console();
        eprintln!("Erreur : {e:#}");
        std::process::exit(1);
    }
}

fn acquire_single_instance() -> bool {
    unsafe {
        let Ok(h) = CreateMutexW(None, false, w!("Local\\RDX_SingleInstance_Mutex_v1")) else {
            return true;
        };
        if GetLastError() == ERROR_ALREADY_EXISTS {
            tray::notify_existing_instance();
            return false;
        }
        // Garde le handle vivant toute la durée du processus (HANDLE est Copy, ne pas le fermer)
        let _ = h;
        true
    }
}

fn run(args: &[String]) -> Result<()> {
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match a.as_slice() {
        [] => {
            if !acquire_single_instance() {
                return Ok(());
            }
            ui::launch_gui(false, false)?
        }
        ["--tray"] => {
            if !acquire_single_instance() {
                return Ok(());
            }
            ui::launch_gui(true, true)?
        }
        ["--host-ui"] => {
            if !acquire_single_instance() {
                return Ok(());
            }
            ui::launch_gui(false, true)?
        }
        ["version"] => println!("RemDX v{}", update::VERSION),
        ["install-service"] => {
            attach_parent_console();
            if !update::is_elevated() {
                bail!("Droits administrateur requis pour installer le service RemDX.");
            }
            service::install_service()?;
            println!("RemDXService installé et démarré avec succès.");
        }
        ["uninstall-service"] => {
            attach_parent_console();
            if !update::is_elevated() {
                bail!("Droits administrateur requis.");
            }
            service::uninstall_service()?;
            println!("RemDXService supprimé.");
        }
        ["--service"] => {
            service::run_windows_service();
        }
        ["--host-agent"] => {
            let conf = config::load();
            let mon = conf.get("default_monitor").and_then(|v| v.parse::<u8>().ok()).unwrap_or(0);
            let _ = host::run_cli(mon);
        }
        ["init"] => {
            let (_, _, pub_hex) = config::ensure_identity()?;
            println!("Clé publique de ce poste :\n{pub_hex}");
        }
        ["monitors"] => {
            for m in capture::list_monitors()? {
                println!(
                    "{}: {}  {}x{} @ ({},{}) [{}]",
                    m.id,
                    m.name,
                    m.w,
                    m.h,
                    m.x,
                    m.y,
                    if m.portrait { "Portrait" } else { "Paysage" }
                );
            }
        }
        ["setup-host", viewer_key, rest @ ..] => {
            let _ = config::parse_key32(viewer_key)?;
            let (_, _, my_hex) = config::ensure_identity()?;
            let mut c = config::load();
            c.insert("viewer_key".into(), viewer_key.to_string());
            if let Some(sig) = rest.first() {
                c.insert("signal_server".into(), sig.to_string());
            }
            config::save(&c)?;
            let (b32, uri) = config::generate_totp_secret()?;
            println!("2FA générée : {uri}\n  (saisie manuelle : {b32})");
            println!("Clé publique de ce poste : {my_hex}");
        }
        ["setup-viewer", host_key, rest @ ..] => {
            let _ = config::parse_key32(host_key)?;
            let (_, _, _) = config::ensure_identity()?;
            let mut c = config::load();
            c.insert("host_key".into(), host_key.to_string());
            if let Some(sig) = rest.first() {
                c.insert("signal_server".into(), sig.to_string());
            }
            config::save(&c)?;
            println!("OK. Lance `rdx` pour ouvrir l'interface.");
        }
        ["host", rest @ ..] => {
            if rest.contains(&"--autostart") {
                config::set_autostart(true)?;
                println!("Démarrage automatique activé.");
            }
            if rest.contains(&"--no-autostart") {
                config::set_autostart(false)?;
                println!("Démarrage automatique désactivé.");
                return Ok(());
            }
            let mon: u8 = rest.iter().find_map(|s| s.parse().ok()).unwrap_or(0);
            host::run_cli(mon)?;
        }
        ["--help" | "-h" | "help"] => print!("{HELP}"),
        other => bail!("Commande inconnue `{}`.\n\n{HELP}", other.join(" ")),
    }
    Ok(())
}

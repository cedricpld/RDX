mod capture;
mod config;
mod crypto;
mod host;
mod proto;
mod viewer;

use anyhow::{bail, Result};
use rand::RngCore;

const HELP: &str = "RDX v0.1 — remote desktop chiffré (Noise KK + TOTP)

  rdx init                                   crée l'identité de cette machine, affiche sa clé publique
  rdx monitors                               liste les écrans
  [PC école]  rdx setup-host <clé_viewer> <adresse_maison:port>   autorise le viewer + génère la 2FA
  [maison]    rdx setup-viewer <clé_host> [port]                  enregistre le PC école
  [PC école]  rdx host [n°écran] [--autostart|--no-autostart]
  [maison]    rdx view [--windowed]
";

fn main() {
    if let Err(e) = run() { eprintln!("Erreur : {e:#}"); std::process::exit(1); }
}

fn run() -> Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
    match a.as_slice() {
        ["init"] => {
            let (private, public) = crypto::generate_keypair();
            config::save_secret("identity.key", &private)?;
            let mut c = config::load();
            c.insert("my_key".into(), hex::encode(&public));
            config::save(&c)?;
            println!("Clé publique de cette machine (à copier sur l'autre PC) :\n{}", hex::encode(public));
        }
        ["monitors"] => {
            for (i, (n, r)) in capture::list_monitors()?.iter().enumerate() {
                println!("{i}: {n}  {}x{} @ ({},{})", r.right - r.left, r.bottom - r.top, r.left, r.top);
            }
        }
        ["setup-host", key, addr] => {
            if hex::decode(key)?.len() != 32 { bail!("clé invalide"); }
            let mut secret = [0u8; 20];
            rand::rngs::OsRng.fill_bytes(&mut secret);
            config::save_secret("totp.secret", &secret)?;
            let mut c = config::load();
            c.insert("viewer_key".into(), key.to_string());
            c.insert("viewer_addr".into(), addr.to_string());
            config::save(&c)?;
            let b32 = data_encoding::BASE32_NOPAD.encode(&secret);
            println!("Ajoute ce compte dans ton application 2FA (Google Authenticator, Aegis…) :");
            println!("  otpauth://totp/RDX:{}?secret={b32}&issuer=RDX", std::env::var("COMPUTERNAME").unwrap_or_default());
            println!("  (ou saisie manuelle : {b32})");
            println!("Clé publique du PC école (pour `rdx setup-viewer`) : {}", c.get("my_key").cloned().unwrap_or("lance `rdx init` d'abord".into()));
        }
        ["setup-viewer", key, rest @ ..] => {
            if hex::decode(key)?.len() != 32 { bail!("clé invalide"); }
            let mut c = config::load();
            c.insert("host_key".into(), key.to_string());
            if let Some(p) = rest.first() { c.insert("listen_port".into(), p.to_string()); }
            config::save(&c)?;
            println!("OK. Lance `rdx view`.");
        }
        ["host", rest @ ..] => {
            if rest.contains(&"--autostart") { autostart(true)?; }
            if rest.contains(&"--no-autostart") { autostart(false)?; return Ok(()); }
            let mon = rest.iter().find_map(|s| s.parse().ok()).unwrap_or(0);
            host::run(mon)?;
        }
        ["view", rest @ ..] => viewer::run(rest.contains(&"--windowed"))?,
        _ => print!("{HELP}"),
    }
    Ok(())
}

/// Démarrage automatique à l'ouverture de session (HKCU, sans admin).
fn autostart(on: bool) -> Result<()> {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let st = if on {
        let exe = std::env::current_exe()?;
        std::process::Command::new("reg").args(["add", key, "/v", "RDX", "/t", "REG_SZ", "/f", "/d", &format!("\"{}\" host", exe.display())]).status()?
    } else {
        std::process::Command::new("reg").args(["delete", key, "/v", "RDX", "/f"]).status()?
    };
    if !st.success() { bail!("reg a échoué"); }
    println!("Démarrage auto {}", if on { "activé" } else { "désactivé" });
    Ok(())
}

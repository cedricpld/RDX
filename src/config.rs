//! Configuration persistée dans `%APPDATA%\RDX` (ou `RDX_DIR`).
//! Les clés privées et secrets TOTP sont chiffrés via Windows DPAPI (liés au compte Windows courant).
use crate::{crypto, net::DEFAULT_SIGNAL};
use anyhow::{anyhow, Context, Result};
use rand::RngCore;
use std::collections::BTreeMap;
use std::path::PathBuf;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB};

const CRYPTPROTECT_LOCAL_MACHINE: u32 = 0x04;

pub fn service_dir() -> PathBuf {
    PathBuf::from(r"C:\ProgramData\RemDX")
}

fn is_host_agent() -> bool {
    static IS_AGENT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *IS_AGENT.get_or_init(|| std::env::args().any(|a| a == "--host-agent"))
}

pub fn dir() -> PathBuf {
    let d = if is_host_agent() {
        service_dir()
    } else {
        match std::env::var("RDX_DIR") {
            Ok(p) => PathBuf::from(p),
            Err(_) => PathBuf::from(std::env::var("APPDATA").unwrap_or_else(|_| ".".into())).join("RDX"),
        }
    };
    let _ = std::fs::create_dir_all(&d);
    d
}

fn dpapi(data: &[u8], protect: bool, flags: u32) -> Result<Vec<u8>> {
    unsafe {
        let inb = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB::default();
        if protect {
            CryptProtectData(&inb, None, None, None, None, flags, &mut out)?;
        } else {
            CryptUnprotectData(&inb, None, None, None, None, 0, &mut out)?;
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(out.pbData as _));
        Ok(v)
    }
}

pub fn save_secret(name: &str, data: &[u8]) -> Result<()> {
    let flags = if is_host_agent() { CRYPTPROTECT_LOCAL_MACHINE } else { 0 };
    std::fs::write(dir().join(name), dpapi(data, true, flags)?)?;
    if !is_host_agent() && service_dir().exists() {
        if let Ok(enc) = dpapi(data, true, CRYPTPROTECT_LOCAL_MACHINE) {
            let _ = std::fs::write(service_dir().join(name), enc);
        }
    }
    Ok(())
}

pub fn load_secret(name: &str) -> Result<Vec<u8>> {
    let raw = std::fs::read(dir().join(name)).with_context(|| format!("{name} introuvable"))?;
    dpapi(&raw, false, 0)
}

/// Synchronise la config utilisateur (`%APPDATA%\RDX`) vers `C:\ProgramData\RemDX`
/// en rechiffrant les secrets avec `CRYPTPROTECT_LOCAL_MACHINE` afin que le service `SYSTEM`
/// puisse les lire et accepter les connexions (écran verrouillé, UAC, vrai Alt+Tab).
pub fn sync_to_service_dir() -> Result<()> {
    let sdir = service_dir();
    std::fs::create_dir_all(&sdir).context("création C:\\ProgramData\\RemDX")?;
    let udir = dir();
    let ucfg = udir.join("config.txt");
    if ucfg.exists() {
        std::fs::copy(&ucfg, sdir.join("config.txt")).context("copie config.txt")?;
    }
    for name in ["identity.key", "totp.secret"] {
        if let Ok(plain) = load_secret(name) {
            let enc = dpapi(&plain, true, CRYPTPROTECT_LOCAL_MACHINE)?;
            std::fs::write(sdir.join(name), enc)?;
        }
    }
    Ok(())
}

pub fn has_secret(name: &str) -> bool {
    dir().join(name).exists()
}

pub type Conf = BTreeMap<String, String>;

pub fn load() -> Conf {
    std::fs::read_to_string(dir().join("config.txt"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once('=').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
        .collect()
}

pub fn is_allow_any_2fa(c: &Conf) -> bool {
    c.get("allow_any_2fa").map(|v| v == "1").unwrap_or(false)
}

pub fn save(c: &Conf) -> Result<()> {
    let s: String = c.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
    std::fs::write(dir().join("config.txt"), &s)?;
    if !is_host_agent() && service_dir().exists() {
        let _ = std::fs::write(service_dir().join("config.txt"), &s);
    }
    Ok(())
}

#[allow(dead_code)]
pub fn get(c: &Conf, k: &str) -> Result<String> {
    c.get(k).cloned().ok_or_else(|| anyhow!("paramètre `{k}` non configuré"))
}

/// Garantit qu'une identité X25519 existe dès le premier lancement (zéro friction).
pub fn ensure_identity() -> Result<(Vec<u8>, [u8; 32], String)> {
    let mut c = load();
    if let (Ok(priv_k), Some(pub_hex)) = (load_secret("identity.key"), c.get("my_key").cloned()) {
        if let Ok(pub_v) = hex::decode(&pub_hex) {
            if pub_v.len() == 32 && priv_k.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&pub_v);
                return Ok((priv_k, arr, pub_hex));
            }
        }
    }
    let (private, public) = crypto::generate_keypair();
    save_secret("identity.key", &private)?;
    let pub_hex = hex::encode(&public);
    c.insert("my_key".into(), pub_hex.clone());
    if !c.contains_key("signal_server") {
        c.insert("signal_server".into(), DEFAULT_SIGNAL.into());
    }
    save(&c)?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&public);
    Ok((private, arr, pub_hex))
}

/// Génère (ou régénère) un secret TOTP 160 bits et retourne l'encodage Base32 + URI otpauth.
pub fn generate_totp_secret() -> Result<(String, String)> {
    let mut secret = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    save_secret("totp.secret", &secret)?;
    totp_b32_and_uri()
}

pub fn totp_b32_and_uri() -> Result<(String, String)> {
    let secret = load_secret("totp.secret")?;
    let b32 = data_encoding::BASE32_NOPAD.encode(&secret);
    let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "PC".into());
    let uri = format!("otpauth://totp/RDX:{host}?secret={b32}&issuer=RDX");
    Ok((b32, uri))
}

/// Importe une clé TOTP Base32 existante (permet de réutiliser une seule entrée Google Authenticator sur plusieurs PCs).
pub fn import_totp_b32(b32: &str) -> Result<()> {
    let clean: String = b32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let secret = data_encoding::BASE32_NOPAD
        .decode(clean.trim_end_matches('=').as_bytes())
        .context("Clé Base32 invalide")?;
    if secret.len() < 10 {
        return Err(anyhow!("Clé TOTP trop courte"));
    }
    save_secret("totp.secret", &secret)?;
    Ok(())
}

pub fn signal_server(c: &Conf) -> String {
    c.get("signal_server")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_SIGNAL.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedPeer {
    pub name: String,
    pub key: String,
}

/// Charge la liste des postes autorisés (migre automatiquement l'ancien champ `viewer_key`).
pub fn load_authorized_peers(c: &Conf) -> Vec<AuthorizedPeer> {
    let mut out = Vec::new();
    if let Some(raw) = c.get("authorized_peers") {
        for entry in raw.split(';') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            if let Some((name, key)) = entry.split_once('|') {
                let k = key.trim().to_string();
                if parse_key32(&k).is_ok() && !out.iter().any(|p: &AuthorizedPeer| p.key == k) {
                    out.push(AuthorizedPeer {
                        name: name.trim().to_string(),
                        key: k,
                    });
                }
            }
        }
    }
    if let Some(legacy) = c.get("viewer_key") {
        let k = legacy.trim().to_string();
        if parse_key32(&k).is_ok() && !out.iter().any(|p| p.key == k) {
            out.push(AuthorizedPeer {
                name: "Poste principal".into(),
                key: k,
            });
        }
    }
    out
}

pub fn save_authorized_peers(c: &mut Conf, peers: &[AuthorizedPeer]) {
    let serialized: Vec<String> = peers
        .iter()
        .map(|p| {
            let clean_name = p.name.replace([';', '|', '\n', '\r'], " ").trim().to_string();
            let label = if clean_name.is_empty() { "Poste autorisé".into() } else { clean_name };
            format!("{label}|{}", p.key.trim())
        })
        .collect();
    c.insert("authorized_peers".into(), serialized.join(";"));
    if let Some(first) = peers.first() {
        c.insert("viewer_key".into(), first.key.clone());
    } else {
        c.remove("viewer_key");
    }
}

/// Charge la liste des postes distants enregistrés (migre automatiquement `host_key`).
pub fn load_saved_remotes(c: &Conf) -> Vec<AuthorizedPeer> {
    let mut out = Vec::new();
    if let Some(raw) = c.get("saved_remotes") {
        for entry in raw.split(';') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            if let Some((name, key)) = entry.split_once('|') {
                let k = key.trim().to_string();
                if parse_key32(&k).is_ok() && !out.iter().any(|p: &AuthorizedPeer| p.key == k) {
                    out.push(AuthorizedPeer {
                        name: name.trim().to_string(),
                        key: k,
                    });
                }
            }
        }
    }
    if let Some(legacy) = c.get("host_key") {
        let k = legacy.trim().to_string();
        if parse_key32(&k).is_ok() && !out.iter().any(|p| p.key == k) {
            out.push(AuthorizedPeer {
                name: "PC École".into(),
                key: k,
            });
        }
    }
    out
}

pub fn save_saved_remotes(c: &mut Conf, remotes: &[AuthorizedPeer]) {
    let serialized: Vec<String> = remotes
        .iter()
        .map(|p| {
            let clean_name = p.name.replace([';', '|', '\n', '\r'], " ").trim().to_string();
            let label = if clean_name.is_empty() { "Poste distant".into() } else { clean_name };
            format!("{label}|{}", p.key.trim())
        })
        .collect();
    c.insert("saved_remotes".into(), serialized.join(";"));
}

pub fn parse_key32(hex_str: &str) -> Result<[u8; 32]> {
    let cleaned: String = hex_str.chars().filter(|c| !c.is_whitespace()).collect();
    let raw = hex::decode(&cleaned).context("La clé doit être en hexadécimal (64 caractères)")?;
    if raw.len() != 32 {
        anyhow::bail!("Clé invalide : 64 caractères hexadécimaux attendus");
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

/// État et bascule du démarrage automatique Windows (HKCU\...\Run, sans droits admin).
pub fn is_autostart_enabled() -> bool {
    std::process::Command::new("reg")
        .args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "RDX"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn set_autostart(on: bool) -> Result<()> {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let st = if on {
        let exe = std::env::current_exe()?;
        std::process::Command::new("reg")
            .args([
                "add",
                key,
                "/v",
                "RDX",
                "/t",
                "REG_SZ",
                "/f",
                "/d",
                &format!("\"{}\" --tray", exe.display()),
            ])
            .status()?
    } else {
        std::process::Command::new("reg")
            .args(["delete", key, "/v", "RDX", "/f"])
            .status()?
    };
    if !st.success() && on {
        anyhow::bail!("Impossible de configurer le démarrage automatique");
    }
    Ok(())
}

//! Configuration dans %APPDATA%\RDX. Les secrets (clé privée, secret TOTP) sont chiffrés via DPAPI
//! (liés au compte Windows de l'utilisateur, sans droits admin).
use anyhow::{anyhow, Context, Result};
use std::collections::BTreeMap;
use std::path::PathBuf;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB};

pub fn dir() -> PathBuf {
    let d = match std::env::var("RDX_DIR") {
        Ok(p) => PathBuf::from(p),
        Err(_) => PathBuf::from(std::env::var("APPDATA").unwrap_or_else(|_| ".".into())).join("RDX"),
    };
    let _ = std::fs::create_dir_all(&d);
    d
}

fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>> {
    unsafe {
        let inb = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let mut out = CRYPT_INTEGER_BLOB::default();
        if protect { CryptProtectData(&inb, None, None, None, None, 0, &mut out)?; }
        else { CryptUnprotectData(&inb, None, None, None, None, 0, &mut out)?; }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(out.pbData as _));
        Ok(v)
    }
}

pub fn save_secret(name: &str, data: &[u8]) -> Result<()> {
    std::fs::write(dir().join(name), dpapi(data, true)?)?;
    Ok(())
}
pub fn load_secret(name: &str) -> Result<Vec<u8>> {
    let raw = std::fs::read(dir().join(name)).with_context(|| format!("{name} introuvable (lance `rdx init`)"))?;
    dpapi(&raw, false)
}

pub type Conf = BTreeMap<String, String>;
pub fn load() -> Conf {
    std::fs::read_to_string(dir().join("config.txt")).unwrap_or_default().lines()
        .filter_map(|l| l.split_once('=').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
        .collect()
}
pub fn save(c: &Conf) -> Result<()> {
    let s: String = c.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
    std::fs::write(dir().join("config.txt"), s)?;
    Ok(())
}
pub fn get(c: &Conf, k: &str) -> Result<String> {
    c.get(k).cloned().ok_or_else(|| anyhow!("config `{k}` manquante (voir README)"))
}

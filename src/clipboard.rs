//! Synchronisation bidirectionnelle chiffrée du presse-papiers Windows (sans droits admin) :
//!   - Texte Unicode (`CF_UNICODETEXT`)
//!   - Images / Captures d'écran (`CF_DIB` <-> RGBA compressé LZ4)
//!   - Fichiers légers copiés dans l'Explorateur (`CF_HDROP`, jusqu'à 10 Mo au total : .txt, .py, .bat, images…)
use crate::proto::{Rd, CLIP_FILES, CLIP_IMAGE, CLIP_TEXT};
use anyhow::{bail, Result};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

const CF_DIB: u32 = 8;
const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;
const GMEM_MOVEABLE: u32 = 0x0002;
const GMEM_ZEROINIT: u32 = 0x0040;

const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;       // 2 Mo
const MAX_IMAGE_PIXELS: usize = 4096 * 4096;         // max ~4K
const MAX_FILES_TOTAL_BYTES: usize = 10 * 1024 * 1024; // 10 Mo max pour fichiers légers
const MAX_FILES_COUNT: usize = 24;

#[link(name = "user32")]
extern "system" {
    fn GetClipboardSequenceNumber() -> u32;
    fn OpenClipboard(hWndNewOwner: *mut core::ffi::c_void) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn IsClipboardFormatAvailable(format: u32) -> i32;
    fn GetClipboardData(uFormat: u32) -> *mut core::ffi::c_void;
    fn SetClipboardData(uFormat: u32, hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
}

#[link(name = "kernel32")]
extern "system" {
    fn GlobalAlloc(uFlags: u32, dwBytes: usize) -> *mut core::ffi::c_void;
    fn GlobalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    fn GlobalLock(hMem: *mut core::ffi::c_void) -> *mut u8;
    fn GlobalUnlock(hMem: *mut core::ffi::c_void) -> i32;
    fn GlobalSize(hMem: *mut core::ffi::c_void) -> usize;
}

#[link(name = "shell32")]
extern "system" {
    fn DragQueryFileW(hDrop: *mut core::ffi::c_void, iFile: u32, lpszFile: *mut u16, cch: u32) -> u32;
}

#[repr(C)]
struct DropFilesHeader {
    p_files: u32,
    pt_x: i32,
    pt_y: i32,
    f_nc: i32,
    f_wide: i32,
}

pub struct ClipboardSync {
    last_seq: u32,
    last_hash: u64,
}

impl Default for ClipboardSync {
    fn default() -> Self {
        Self {
            last_seq: unsafe { GetClipboardSequenceNumber() },
            last_hash: 0,
        }
    }
}

fn quick_hash(tag: u8, payload: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    tag.hash(&mut h);
    payload.hash(&mut h);
    h.finish()
}

impl ClipboardSync {
    /// Vérifie si le presse-papiers local a changé ; si oui, retourne le paquet RDX prêt à envoyer.
    pub fn poll_local_change(&mut self) -> Option<Vec<u8>> {
        let seq = unsafe { GetClipboardSequenceNumber() };
        if seq == 0 || seq == self.last_seq {
            return None;
        }
        self.last_seq = seq;

        // Priorité : 1) Fichiers légers copiés dans l'Explorateur, 2) Image/Capture, 3) Texte Unicode
        if unsafe { IsClipboardFormatAvailable(CF_HDROP) != 0 } {
            if let Some(pkt) = read_local_files(&mut self.last_hash) {
                return Some(pkt);
            }
        }
        if unsafe { IsClipboardFormatAvailable(CF_DIB) != 0 } {
            if let Some(pkt) = read_local_image(&mut self.last_hash) {
                return Some(pkt);
            }
        }
        if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) != 0 } {
            if let Some(pkt) = read_local_text(&mut self.last_hash) {
                return Some(pkt);
            }
        }
        None
    }

    /// Applique un message `CLIP_TEXT`, `CLIP_IMAGE` ou `CLIP_FILES` reçu du pair distant.
    pub fn apply_remote_packet(&mut self, msg: &[u8]) -> Result<()> {
        let Some(&tag) = msg.first() else { return Ok(()) };
        match tag {
            CLIP_TEXT => {
                let mut r = Rd::new(&msg[1..]);
                let raw_len = r.u32()? as usize;
                if raw_len > MAX_TEXT_BYTES {
                    bail!("texte presse-papiers trop volumineux");
                }
                let utf8 = lz4_flex::decompress(&msg[5..], raw_len)?;
                let text = String::from_utf8(utf8)?;
                let h = quick_hash(CLIP_TEXT, text.as_bytes());
                self.last_hash = h;
                write_unicode_text(&text)?;
                self.last_seq = unsafe { GetClipboardSequenceNumber() };
            }
            CLIP_IMAGE => {
                let mut r = Rd::new(&msg[1..]);
                let w = r.u32()? as usize;
                let h = r.u32()? as usize;
                let raw_len = r.u32()? as usize;
                if w == 0 || h == 0 || w * h > MAX_IMAGE_PIXELS || raw_len != w * h * 4 {
                    bail!("dimensions image presse-papiers invalides");
                }
                let rgba = lz4_flex::decompress(&msg[13..], raw_len)?;
                self.last_hash = quick_hash(CLIP_IMAGE, &rgba);
                write_dib_image(w, h, &rgba)?;
                self.last_seq = unsafe { GetClipboardSequenceNumber() };
            }
            CLIP_FILES => {
                let mut r = Rd::new(&msg[1..]);
                let count = r.u16()? as usize;
                if count == 0 || count > MAX_FILES_COUNT {
                    bail!("nombre de fichiers invalide");
                }
                let stage_dir = staging_directory()?;
                let mut paths: Vec<PathBuf> = Vec::with_capacity(count);
                let mut total = 0usize;
                let mut hash_acc = DefaultHasher::new();
                CLIP_FILES.hash(&mut hash_acc);

                for _ in 0..count {
                    let nlen = r.u16()? as usize;
                    let raw_name = String::from_utf8_lossy(r.bytes(nlen)?).into_owned();
                    // Nettoyage strict anti-traversal : uniquement le nom de fichier de base !
                    let Some(safe_name) = Path::new(&raw_name)
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .filter(|s| !s.is_empty() && s != "." && s != "..")
                    else {
                        bail!("nom de fichier refusé");
                    };
                    let orig_len = r.u32()? as usize;
                    let comp_len = r.u32()? as usize;
                    total = total.saturating_add(orig_len);
                    if total > MAX_FILES_TOTAL_BYTES {
                        bail!("taille totale des fichiers > 10 Mo");
                    }
                    let data = lz4_flex::decompress(r.bytes(comp_len)?, orig_len)?;
                    safe_name.hash(&mut hash_acc);
                    data.len().hash(&mut hash_acc);

                    let dest = stage_dir.join(&safe_name);
                    std::fs::write(&dest, &data)?;
                    paths.push(dest);
                }
                self.last_hash = hash_acc.finish();
                write_hdrop_files(&paths)?;
                self.last_seq = unsafe { GetClipboardSequenceNumber() };
            }
            _ => {}
        }
        Ok(())
    }
}

pub fn get_text_direct() -> Result<String> {
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            bail!("presse-papiers occupé");
        }
        let res = (|| -> Result<String> {
            let h = GetClipboardData(CF_UNICODETEXT);
            if h.is_null() {
                bail!("aucun texte");
            }
            let ptr = GlobalLock(h) as *const u16;
            if ptr.is_null() {
                bail!("verrouillage impossible");
            }
            let max_u16 = (GlobalSize(h) / 2).min(MAX_TEXT_BYTES);
            let mut len = 0usize;
            while len < max_u16 && *ptr.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
            let _ = GlobalUnlock(h);
            Ok(s)
        })();
        let _ = CloseClipboard();
        res
    }
}

fn read_local_text(last_hash: &mut u64) -> Option<Vec<u8>> {
    let text = get_text_direct().ok()?;
    if text.is_empty() || text.len() > MAX_TEXT_BYTES {
        return None;
    }
    let h = quick_hash(CLIP_TEXT, text.as_bytes());
    if h == *last_hash {
        return None;
    }
    *last_hash = h;
    let comp = lz4_flex::compress(text.as_bytes());
    let mut pkt = Vec::with_capacity(5 + comp.len());
    pkt.push(CLIP_TEXT);
    pkt.extend_from_slice(&(text.len() as u32).to_le_bytes());
    pkt.extend_from_slice(&comp);
    Some(pkt)
}

fn read_local_image(last_hash: &mut u64) -> Option<Vec<u8>> {
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        let out = (|| -> Option<(usize, usize, Vec<u8>)> {
            let h = GetClipboardData(CF_DIB);
            if h.is_null() {
                return None;
            }
            let sz = GlobalSize(h);
            if sz < 40 {
                return None;
            }
            let ptr = GlobalLock(h);
            if ptr.is_null() {
                return None;
            }
            let dib = std::slice::from_raw_parts(ptr, sz);
            let parsed = parse_dib_to_rgba(dib);
            let _ = GlobalUnlock(h);
            parsed
        })();
        let _ = CloseClipboard();

        let (w, h, rgba) = out?;
        let hash = quick_hash(CLIP_IMAGE, &rgba);
        if hash == *last_hash {
            return None;
        }
        *last_hash = hash;
        let comp = lz4_flex::compress(&rgba);
        if comp.len() > MAX_FILES_TOTAL_BYTES {
            return None;
        }
        let mut pkt = Vec::with_capacity(13 + comp.len());
        pkt.push(CLIP_IMAGE);
        pkt.extend_from_slice(&(w as u32).to_le_bytes());
        pkt.extend_from_slice(&(h as u32).to_le_bytes());
        pkt.extend_from_slice(&(rgba.len() as u32).to_le_bytes());
        pkt.extend_from_slice(&comp);
        Some(pkt)
    }
}

fn parse_dib_to_rgba(dib: &[u8]) -> Option<(usize, usize, Vec<u8>)> {
    let hdr_sz = u32::from_le_bytes(dib[0..4].try_into().ok()?) as usize;
    if hdr_sz < 40 || dib.len() < hdr_sz {
        return None;
    }
    let w = i32::from_le_bytes(dib[4..8].try_into().ok()?);
    let h_signed = i32::from_le_bytes(dib[8..12].try_into().ok()?);
    let bpp = u16::from_le_bytes(dib[14..16].try_into().ok()?);
    let compression = u32::from_le_bytes(dib[16..20].try_into().ok()?);
    if w <= 0 || h_signed == 0 || (bpp != 24 && bpp != 32) {
        return None;
    }
    let top_down = h_signed < 0;
    let (uw, uh) = (w as usize, h_signed.unsigned_abs() as usize);
    if uw * uh > MAX_IMAGE_PIXELS {
        return None;
    }
    // BI_RGB = 0, BI_BITFIELDS = 3 (12 octets de masques supplémentaires si hdr_sz == 40)
    let pixel_offset = if compression == 3 && hdr_sz == 40 {
        hdr_sz + 12
    } else if compression == 0 || compression == 3 {
        hdr_sz
    } else {
        return None;
    };
    let bytes_per_px = (bpp / 8) as usize;
    let row_stride = ((uw * bytes_per_px + 3) / 4) * 4;
    if dib.len() < pixel_offset + row_stride * uh {
        return None;
    }
    let pixels = &dib[pixel_offset..];
    let mut rgba = vec![255u8; uw * uh * 4];
    for dy in 0..uh {
        let sy = if top_down { dy } else { uh - 1 - dy };
        let srow = &pixels[sy * row_stride..];
        let drow = &mut rgba[dy * uw * 4..(dy + 1) * uw * 4];
        for x in 0..uw {
            let si = x * bytes_per_px;
            let di = x * 4;
            drow[di] = srow[si + 2];     // R
            drow[di + 1] = srow[si + 1]; // G
            drow[di + 2] = srow[si];     // B
            drow[di + 3] = if bytes_per_px == 4 && srow[si + 3] != 0 { srow[si + 3] } else { 255 };
        }
    }
    Some((uw, uh, rgba))
}

fn read_local_files(last_hash: &mut u64) -> Option<Vec<u8>> {
    let paths: Vec<PathBuf> = unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        let list = (|| -> Option<Vec<PathBuf>> {
            let h = GetClipboardData(CF_HDROP);
            if h.is_null() {
                return None;
            }
            let count = DragQueryFileW(h, 0xFFFF_FFFF, std::ptr::null_mut(), 0) as usize;
            if count == 0 || count > MAX_FILES_COUNT {
                return None;
            }
            let mut out = Vec::with_capacity(count);
            let mut buf = vec![0u16; 1024];
            for i in 0..count as u32 {
                let len = DragQueryFileW(h, i, buf.as_mut_ptr(), buf.len() as u32) as usize;
                if len > 0 && len < buf.len() {
                    out.push(PathBuf::from(String::from_utf16_lossy(&buf[..len])));
                }
            }
            Some(out)
        })();
        let _ = CloseClipboard();
        list?
    };

    // Ne synchronise pas les fichiers que nous venons nous-mêmes d'extraire dans RDX_Clipboard !
    if paths.iter().any(|p| p.to_string_lossy().contains("RDX_Clipboard")) {
        return None;
    }

    let mut total_size = 0usize;
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut hasher = DefaultHasher::new();
    CLIP_FILES.hash(&mut hasher);

    for p in paths {
        let Ok(meta) = std::fs::metadata(&p) else { continue };
        if !meta.is_file() {
            continue; // ignore les dossiers complets
        }
        let flen = meta.len() as usize;
        if flen > MAX_FILES_TOTAL_BYTES || total_size + flen > MAX_FILES_TOTAL_BYTES {
            return None; // dépasse le plafond de 10 Mo pour fichiers légers
        }
        let Some(fname) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else { continue };
        let Ok(bytes) = std::fs::read(&p) else { continue };
        total_size += bytes.len();
        fname.hash(&mut hasher);
        bytes.len().hash(&mut hasher);
        entries.push((fname, bytes));
    }

    if entries.is_empty() {
        return None;
    }
    let h = hasher.finish();
    if h == *last_hash {
        return None;
    }
    *last_hash = h;

    let mut pkt = Vec::new();
    pkt.push(CLIP_FILES);
    pkt.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for (name, data) in entries {
        let nb = name.as_bytes();
        pkt.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        pkt.extend_from_slice(nb);
        let comp = lz4_flex::compress(&data);
        pkt.extend_from_slice(&(data.len() as u32).to_le_bytes());
        pkt.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        pkt.extend_from_slice(&comp);
    }
    Some(pkt)
}

fn write_unicode_text(text: &str) -> Result<()> {
    let mut utf16: Vec<u16> = text.encode_utf16().collect();
    utf16.push(0);
    let byte_len = utf16.len() * 2;
    unsafe {
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem.is_null() {
            bail!("GlobalAlloc échoué");
        }
        let dst = GlobalLock(hmem);
        if dst.is_null() {
            let _ = GlobalFree(hmem);
            bail!("GlobalLock échoué");
        }
        std::ptr::copy_nonoverlapping(utf16.as_ptr() as *const u8, dst, byte_len);
        let _ = GlobalUnlock(hmem);

        if OpenClipboard(std::ptr::null_mut()) == 0 {
            let _ = GlobalFree(hmem);
            bail!("OpenClipboard échoué");
        }
        let _ = EmptyClipboard();
        if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
            let _ = CloseClipboard();
            let _ = GlobalFree(hmem);
            bail!("SetClipboardData échoué");
        }
        let _ = CloseClipboard();
    }
    Ok(())
}

fn write_dib_image(w: usize, h: usize, rgba: &[u8]) -> Result<()> {
    let pixel_bytes = w * h * 4;
    let total = 40 + pixel_bytes;
    let mut dib = Vec::with_capacity(total);
    dib.extend_from_slice(&40u32.to_le_bytes());          // biSize
    dib.extend_from_slice(&(w as i32).to_le_bytes());     // biWidth
    dib.extend_from_slice(&(h as i32).to_le_bytes());     // biHeight (bottom-up standard Windows)
    dib.extend_from_slice(&1u16.to_le_bytes());           // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes());          // biBitCount
    dib.extend_from_slice(&0u32.to_le_bytes());           // BI_RGB
    dib.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    dib.extend_from_slice(&[0u8; 16]);

    for y in (0..h).rev() {
        let row = &rgba[y * w * 4..(y + 1) * w * 4];
        for px in row.chunks_exact(4) {
            dib.extend_from_slice(&[px[2], px[1], px[0], px[3]]); // BGRA
        }
    }

    unsafe {
        let hmem = GlobalAlloc(GMEM_MOVEABLE, dib.len());
        if hmem.is_null() {
            bail!("GlobalAlloc DIB échoué");
        }
        let dst = GlobalLock(hmem);
        std::ptr::copy_nonoverlapping(dib.as_ptr(), dst, dib.len());
        let _ = GlobalUnlock(hmem);

        if OpenClipboard(std::ptr::null_mut()) == 0 {
            let _ = GlobalFree(hmem);
            bail!("OpenClipboard DIB échoué");
        }
        let _ = EmptyClipboard();
        if SetClipboardData(CF_DIB, hmem).is_null() {
            let _ = CloseClipboard();
            let _ = GlobalFree(hmem);
            bail!("SetClipboardData DIB échoué");
        }
        let _ = CloseClipboard();
    }
    Ok(())
}

fn write_hdrop_files(paths: &[PathBuf]) -> Result<()> {
    // Format CF_HDROP Unicode : DROPFILES (20 octets, fWide=1) suivi de "chemin1\0chemin2\0\0" en UTF-16
    let mut wide_list: Vec<u16> = Vec::new();
    for p in paths {
        wide_list.extend(p.to_string_lossy().encode_utf16());
        wide_list.push(0);
    }
    wide_list.push(0); // double NUL final

    let hdr_size = std::mem::size_of::<DropFilesHeader>();
    let total_bytes = hdr_size + wide_list.len() * 2;
    let hdr = DropFilesHeader {
        p_files: hdr_size as u32,
        pt_x: 0,
        pt_y: 0,
        f_nc: 0,
        f_wide: 1,
    };

    unsafe {
        let hmem = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total_bytes);
        if hmem.is_null() {
            bail!("GlobalAlloc HDROP échoué");
        }
        let dst = GlobalLock(hmem);
        std::ptr::copy_nonoverlapping((&hdr as *const DropFilesHeader).cast::<u8>(), dst, hdr_size);
        std::ptr::copy_nonoverlapping(
            wide_list.as_ptr() as *const u8,
            dst.add(hdr_size),
            wide_list.len() * 2,
        );
        let _ = GlobalUnlock(hmem);

        if OpenClipboard(std::ptr::null_mut()) == 0 {
            let _ = GlobalFree(hmem);
            bail!("OpenClipboard HDROP échoué");
        }
        let _ = EmptyClipboard();
        if SetClipboardData(CF_HDROP, hmem).is_null() {
            let _ = CloseClipboard();
            let _ = GlobalFree(hmem);
            bail!("SetClipboardData HDROP échoué");
        }
        let _ = CloseClipboard();
    }
    Ok(())
}

fn staging_directory() -> Result<PathBuf> {
    let base = std::env::temp_dir().join("RDX_Clipboard");
    std::fs::create_dir_all(&base)?;
    Ok(base)
}

//! Session Viewer P2P : connexion, authentification 2FA, décodage multi-formats (16/32 bits)
//! en tâche de fond et hook clavier bas niveau (Win, Alt+Tab, raccourcis système).
use crate::{
    config,
    net::{self, P2pSender},
    proto::*,
};
use anyhow::{bail, Result};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    VK_CANCEL, VK_CONTROL, VK_F11, VK_HOME, VK_LCONTROL, VK_LMENU, VK_MENU, VK_PAUSE, VK_RCONTROL,
    VK_RMENU,
};
use windows::Win32::UI::WindowsAndMessaging::*;

#[derive(Default)]
pub struct DecodedFrame {
    pub w: usize,
    pub h: usize,
    pub rgba: Vec<u8>,
    pub generation: u64,
    pub mon_sel: u8,
    pub cursor: (u16, u16),
    pub color_bits: u8,
}

pub struct ActiveSession {
    pub sender: P2pSender,
    pub frame: Arc<Mutex<DecodedFrame>>,
    pub monitors: Arc<Mutex<Vec<MonitorDesc>>>,
    pub fps: Arc<AtomicU32>,
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        set_keyboard_capture(false, None);
        self.sender.close();
    }
}

// État partagé avec le hook clavier bas niveau Win32
static TARGET_HWND: AtomicIsize = AtomicIsize::new(0);
static CAPTURE_ENABLED: AtomicBool = AtomicBool::new(false);
static TOGGLE_FS_REQ: AtomicBool = AtomicBool::new(false);
static CTRL_DOWN: AtomicBool = AtomicBool::new(false);
static ALT_DOWN: AtomicBool = AtomicBool::new(false);
static KEY_TX: OnceLock<Mutex<Option<Sender<Vec<u8>>>>> = OnceLock::new();
static HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);

pub fn ensure_keyboard_hook(hwnd: isize) {
    TARGET_HWND.store(hwnd, Ordering::Relaxed);
    if !HOOK_INSTALLED.swap(true, Ordering::Relaxed) {
        unsafe {
            let hmod = GetModuleHandleW(None).unwrap_or_default();
            let _ = SetWindowsHookExW(WH_KEYBOARD_LL, Some(kb_hook_proc), hmod, 0);
        }
    }
}

pub fn set_keyboard_capture(active: bool, sender: Option<Sender<Vec<u8>>>) {
    let slot = KEY_TX.get_or_init(|| Mutex::new(None));
    *slot.lock().unwrap() = sender;
    CAPTURE_ENABLED.store(active, Ordering::Relaxed);
    if !active {
        CTRL_DOWN.store(false, Ordering::Relaxed);
        ALT_DOWN.store(false, Ordering::Relaxed);
    }
}

pub fn take_fullscreen_hotkey() -> bool {
    TOGGLE_FS_REQ.swap(false, Ordering::Relaxed)
}

unsafe extern "system" fn kb_hook_proc(code: i32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 && CAPTURE_ENABLED.load(Ordering::Relaxed) {
        let k = &*(lp.0 as *const KBDLLHOOKSTRUCT);
        let hwnd = TARGET_HWND.load(Ordering::Relaxed);
        let injected = (k.flags.0 & LLKHF_INJECTED.0) != 0;
        if hwnd != 0 && GetForegroundWindow().0 as isize == hwnd && !injected {
            let up = (k.flags.0 & LLKHF_UP.0) != 0;
            let ext = (k.flags.0 & LLKHF_EXTENDED.0) != 0;
            let vk = k.vkCode as u16;

            if [VK_CONTROL.0, VK_LCONTROL.0, VK_RCONTROL.0].contains(&vk) {
                CTRL_DOWN.store(!up, Ordering::Relaxed);
            }
            if [VK_MENU.0, VK_LMENU.0, VK_RMENU.0].contains(&vk) {
                ALT_DOWN.store(!up, Ordering::Relaxed);
            }

            // Bascule plein écran <-> fenêtré : Ctrl+Alt+Pause, Ctrl+Alt+Home ou Ctrl+Alt+F11
            let is_fs_combo = (vk == VK_CANCEL.0 || vk == VK_PAUSE.0 || vk == VK_HOME.0 || vk == VK_F11.0)
                && CTRL_DOWN.load(Ordering::Relaxed)
                && ALT_DOWN.load(Ordering::Relaxed);
            if is_fs_combo {
                if !up {
                    TOGGLE_FS_REQ.store(true, Ordering::Relaxed);
                }
                return LRESULT(1);
            }

            if let Some(slot) = KEY_TX.get() {
                if let Some(ref tx) = *slot.lock().unwrap() {
                    let mut m = Vec::with_capacity(5);
                    m.push(KEY);
                    m.extend_from_slice(&(k.scanCode as u16).to_le_bytes());
                    m.push(ext as u8);
                    m.push((!up) as u8);
                    let _ = tx.send(m);
                }
            }
            return LRESULT(1);
        }
    }
    CallNextHookEx(None, code, wp, lp)
}

/// Établit la session P2P, valide la 2FA TOTP et lance les threads de décodage vidéo/contrôle.
pub fn connect_session(
    signal_server: &str,
    host_key_hex: &str,
    totp_code: &str,
    initial_color_bits: u8,
    egui_ctx: eframe::egui::Context,
    on_status: impl Fn(&str),
) -> Result<ActiveSession> {
    let host_pub = config::parse_key32(host_key_hex)?;
    let (my_priv, my_pub, _) = config::ensure_identity()?;
    let clean_code: String = totp_code.chars().filter(|c| c.is_ascii_digit()).collect();
    if clean_code.len() != 6 {
        bail!("Saisis le code 2FA à 6 chiffres de ton application d'authentification.");
    }

    let link = net::connect_viewer(signal_server, &my_priv, &my_pub, &host_pub, &on_status)?;
    on_status("Vérification de la double authentification (2FA)…");

    let mut auth = vec![AUTH];
    auth.extend_from_slice(clean_code.as_bytes());
    link.send_ctrl(auth)?;

    let resp = link
        .rx_ctrl
        .recv_timeout(Duration::from_secs(10))
        .map_err(|_| anyhow::anyhow!("Pas de réponse d'authentification du poste distant."))?;
    if resp != [AUTH_OK, 1] {
        bail!("Code 2FA refusé par le poste distant (vérifie le code à 6 chiffres).");
    }

    if initial_color_bits == 16 {
        let _ = link.send_ctrl(vec![SET_QUALITY, 16, 60]);
    }

    let (sender, rx_ctrl, rx_video) = link.into_parts();
    let frame = Arc::new(Mutex::new(DecodedFrame::default()));
    let monitors = Arc::new(Mutex::new(Vec::<MonitorDesc>::new()));
    let fps = Arc::new(AtomicU32::new(0));

    let mons_c = monitors.clone();
    let ctx_c = egui_ctx.clone();
    std::thread::spawn(move || {
        while let Ok(msg) = rx_ctrl.recv() {
            if msg.first() == Some(&MONITORS_LIST) {
                if let Ok(list) = decode_monitors(&msg) {
                    *mons_c.lock().unwrap() = list;
                    ctx_c.request_repaint();
                }
            }
        }
    });

    let frame_v = frame.clone();
    let fps_v = fps.clone();
    let ctx_v = egui_ctx;
    std::thread::spawn(move || {
        let mut count = 0u32;
        let mut t0 = Instant::now();
        while let Ok(msg) = rx_video.recv() {
            if msg.first() == Some(&FRAME) && apply_frame(&msg, &frame_v).is_ok() {
                count += 1;
                if t0.elapsed() >= Duration::from_secs(1) {
                    let dt = t0.elapsed().as_secs_f32();
                    fps_v.store((count as f32 / dt).round() as u32, Ordering::Relaxed);
                    count = 0;
                    t0 = Instant::now();
                }
                ctx_v.request_repaint();
            }
        }
        ctx_v.request_repaint();
    });

    Ok(ActiveSession {
        sender,
        frame,
        monitors,
        fps,
    })
}

fn apply_frame(msg: &[u8], fb: &Mutex<DecodedFrame>) -> Result<()> {
    let mut r = Rd::new(&msg[1..]);
    let color_bits = r.u8()?;
    let mon_sel = r.u8()?;
    let cur_x = r.u16()?;
    let cur_y = r.u16()?;
    let (w, h, n_tiles) = (r.u32()? as usize, r.u32()? as usize, r.u32()?);
    if w == 0 || h == 0 || w > 16384 || h > 16384 {
        bail!("dimensions invalides");
    }

    // Décompression LZ4 hors du verrou Mutex pour ne jamais bloquer le rendu UI !
    let mut decoded_tiles = Vec::with_capacity(n_tiles as usize);
    for _ in 0..n_tiles {
        let (tx, ty, tw, th) = (r.u16()? as usize, r.u16()? as usize, r.u16()? as usize, r.u16()? as usize);
        let clen = r.u32()? as usize;
        if tx + tw > w || ty + th > h {
            bail!("tuile hors cadre");
        }
        let bpp = if color_bits == 16 { 2 } else { 3 };
        let raw = lz4_flex::decompress(r.bytes(clen)?, tw * th * bpp)?;
        decoded_tiles.push((tx, ty, tw, th, raw));
    }

    let mut guard = fb.lock().unwrap();
    if guard.w != w || guard.h != h {
        guard.w = w;
        guard.h = h;
        guard.rgba = vec![255u8; w * h * 4];
    }
    guard.mon_sel = mon_sel;
    guard.cursor = (cur_x, cur_y);
    guard.color_bits = color_bits;

    for (tx, ty, tw, th, raw) in decoded_tiles {
        if color_bits == 16 {
            for row in 0..th {
                let dst_base = ((ty + row) * w + tx) * 4;
                let src_base = row * tw * 2;
                for col in 0..tw {
                    let v = u16::from_le_bytes([raw[src_base + col * 2], raw[src_base + col * 2 + 1]]);
                    let r5 = ((v >> 11) & 0x1F) as u8;
                    let g6 = ((v >> 5) & 0x3F) as u8;
                    let b5 = (v & 0x1F) as u8;
                    let di = dst_base + col * 4;
                    guard.rgba[di] = (r5 << 3) | (r5 >> 2);
                    guard.rgba[di + 1] = (g6 << 2) | (g6 >> 4);
                    guard.rgba[di + 2] = (b5 << 3) | (b5 >> 2);
                    guard.rgba[di + 3] = 255;
                }
            }
        } else {
            for row in 0..th {
                let dst_base = ((ty + row) * w + tx) * 4;
                let src_base = row * tw * 3;
                for col in 0..tw {
                    let di = dst_base + col * 4;
                    let si = src_base + col * 3;
                    guard.rgba[di] = raw[si];
                    guard.rgba[di + 1] = raw[si + 1];
                    guard.rgba[di + 2] = raw[si + 2];
                    guard.rgba[di + 3] = 255;
                }
            }
        }
    }
    guard.generation = guard.generation.wrapping_add(1);
    Ok(())
}

/// Envoie une séquence rapide de scancodes (ex. Touche Win ou Win+D).
pub fn send_shortcut(sender: &P2pSender, keys: &[(u16, bool)]) {
    for &(sc, ext) in keys {
        let mut m = vec![KEY];
        m.extend_from_slice(&sc.to_le_bytes());
        m.push(ext as u8);
        m.push(1);
        let _ = sender.send_ctrl(m);
    }
    for &(sc, ext) in keys.iter().rev() {
        let mut m = vec![KEY];
        m.extend_from_slice(&sc.to_le_bytes());
        m.push(ext as u8);
        m.push(0);
        let _ = sender.send_ctrl(m);
    }
}

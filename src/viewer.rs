//! Session Viewer P2P : connexion, authentification 2FA, décodage parallèle (`rayon` + SIMD)
//! et capture clavier bas niveau fiable par PID du processus au premier plan.
use crate::{
    codec::decode_frame_parallel,
    config,
    net::{self, P2pSender},
    proto::*,
    tray,
};
use anyhow::{bail, Result};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    VK_CANCEL, VK_CONTROL, VK_D, VK_F11, VK_HOME, VK_LCONTROL, VK_LMENU, VK_LWIN, VK_MENU,
    VK_PAUSE, VK_RCONTROL, VK_RMENU, VK_RWIN, VK_TAB,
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
}

pub struct ActiveSession {
    pub sender: P2pSender,
    pub frame: Arc<Mutex<DecodedFrame>>,
    pub monitors: Arc<Mutex<Vec<MonitorDesc>>>,
    pub fps: Arc<AtomicU32>,
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        set_session_keyboard(false, true, None);
        self.sender.close();
    }
}

// État partagé avec le hook clavier bas niveau Win32 (installé sur le thread UI principal)
static MY_PID: AtomicU32 = AtomicU32::new(0);
static SESSION_ACTIVE: AtomicBool = AtomicBool::new(false);
static CAPTURE_SYS_KEYS: AtomicBool = AtomicBool::new(true);
static TOGGLE_FS_REQ: AtomicBool = AtomicBool::new(false);
static CTRL_DOWN: AtomicBool = AtomicBool::new(false);
static ALT_DOWN: AtomicBool = AtomicBool::new(false);
static KEY_SENDER: OnceLock<Mutex<Option<P2pSender>>> = OnceLock::new();
static HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Installe le hook clavier bas niveau directement sur le thread de la boucle de messages UI Windows.
pub fn install_keyboard_hook_on_ui_thread() {
    let pid = unsafe { GetCurrentProcessId() };
    MY_PID.store(pid, Ordering::Relaxed);
    if !HOOK_INSTALLED.swap(true, Ordering::Relaxed) {
        unsafe {
            let hmod = GetModuleHandleW(None).unwrap_or_default();
            let _ = SetWindowsHookExW(WH_KEYBOARD_LL, Some(kb_hook_proc), hmod, 0);
        }
    }
}

/// Détecte automatiquement le HWND principal appartenant à notre processus pour le System Tray.
pub fn sync_foreground_hwnd_for_tray() {
    unsafe {
        let fg = GetForegroundWindow();
        if !fg.0.is_null() {
            let mut pid = 0u32;
            GetWindowThreadProcessId(fg, Some(&mut pid));
            if pid != 0 && pid == MY_PID.load(Ordering::Relaxed) {
                tray::register_main_hwnd(fg.0 as isize);
            }
        }
    }
}

pub fn set_session_keyboard(session_active: bool, capture_sys_keys: bool, sender: Option<P2pSender>) {
    let slot = KEY_SENDER.get_or_init(|| Mutex::new(None));
    *slot.lock().unwrap() = sender;
    CAPTURE_SYS_KEYS.store(capture_sys_keys, Ordering::Relaxed);
    SESSION_ACTIVE.store(session_active, Ordering::Relaxed);
    if !session_active {
        CTRL_DOWN.store(false, Ordering::Relaxed);
        ALT_DOWN.store(false, Ordering::Relaxed);
    }
}

pub fn take_fullscreen_hotkey() -> bool {
    TOGGLE_FS_REQ.swap(false, Ordering::Relaxed)
}

unsafe extern "system" fn kb_hook_proc(code: i32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 && SESSION_ACTIVE.load(Ordering::Relaxed) {
        let k = &*(lp.0 as *const KBDLLHOOKSTRUCT);
        let injected = (k.flags.0 & LLKHF_INJECTED.0) != 0;
        if !injected {
            let fg = GetForegroundWindow();
            if !fg.0.is_null() {
                let mut fg_pid = 0u32;
                GetWindowThreadProcessId(fg, Some(&mut fg_pid));
                if fg_pid != 0 && fg_pid == MY_PID.load(Ordering::Relaxed) {
                    let up = (k.flags.0 & LLKHF_UP.0) != 0;
                    let ext = (k.flags.0 & LLKHF_EXTENDED.0) != 0;
                    let vk = (k.vkCode & 0xFFFF) as u16;
                    let sc = (k.scanCode & 0xFF) as u16;

                    if [VK_CONTROL.0, VK_LCONTROL.0, VK_RCONTROL.0].contains(&vk) {
                        CTRL_DOWN.store(!up, Ordering::Relaxed);
                    }
                    if [VK_MENU.0, VK_LMENU.0, VK_RMENU.0].contains(&vk) {
                        ALT_DOWN.store(!up, Ordering::Relaxed);
                    }

                    // Raccourcis locaux pour basculer plein écran <-> fenêtré :
                    // Ctrl+Alt+Pause, Ctrl+Alt+Home ou Ctrl+Alt+F11
                    let is_fs_combo =
                        (vk == VK_CANCEL.0 || vk == VK_PAUSE.0 || vk == VK_HOME.0 || vk == VK_F11.0)
                            && CTRL_DOWN.load(Ordering::Relaxed)
                            && ALT_DOWN.load(Ordering::Relaxed);
                    if is_fs_combo {
                        if !up {
                            TOGGLE_FS_REQ.store(true, Ordering::Relaxed);
                        }
                        return LRESULT(1);
                    }

                    // Si l'utilisateur a décoché la capture des touches système (Win / Alt+Tab),
                    // seules Win et Alt+Tab restent locales — toutes les autres frappes vont au PC distant !
                    if !CAPTURE_SYS_KEYS.load(Ordering::Relaxed) {
                        let is_win = vk == VK_LWIN.0 || vk == VK_RWIN.0;
                        let is_alt_tab = vk == VK_TAB.0 && ALT_DOWN.load(Ordering::Relaxed);
                        if is_win || is_alt_tab {
                            return CallNextHookEx(None, code, wp, lp);
                        }
                    }

                    if let Some(slot) = KEY_SENDER.get() {
                        if let Some(ref sender) = *slot.lock().unwrap() {
                            let mut m = Vec::with_capacity(7);
                            m.push(KEY);
                            m.extend_from_slice(&vk.to_le_bytes());
                            m.extend_from_slice(&sc.to_le_bytes());
                            m.push(ext as u8);
                            m.push((!up) as u8);
                            let _ = sender.send_ctrl(m);
                        }
                    }
                    return LRESULT(1);
                }
            }
        }
    }
    CallNextHookEx(None, code, wp, lp)
}

pub fn connect_session(
    signal_server: &str,
    host_key_hex: &str,
    totp_code: &str,
    initial_quality: QualityParams,
    egui_ctx: eframe::egui::Context,
    on_status: impl Fn(&str),
) -> Result<ActiveSession> {
    net::enable_high_precision_timer();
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
        bail!("Code 2FA refusé par le poste distant.");
    }

    let _ = link.send_ctrl(initial_quality.encode());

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
            if msg.first() == Some(&FRAME) {
                // Tout le décodage JPEG SIMD / LZ4 se fait en parallèle HORS du verrou !
                if let Ok(parsed) = decode_frame_parallel(&msg) {
                    {
                        let mut guard = frame_v.lock().unwrap();
                        if guard.w != parsed.w || guard.h != parsed.h {
                            guard.w = parsed.w;
                            guard.h = parsed.h;
                            guard.rgba = vec![255u8; parsed.w * parsed.h * 4];
                        }
                        guard.mon_sel = parsed.mon_sel;
                        guard.cursor = parsed.cursor;
                        let stride = parsed.w;
                        for rect in parsed.rects {
                            for row in 0..rect.h {
                                let dst_i = ((rect.y + row) * stride + rect.x) * 4;
                                let src_i = row * rect.w * 4;
                                guard.rgba[dst_i..dst_i + rect.w * 4]
                                    .copy_from_slice(&rect.rgba[src_i..src_i + rect.w * 4]);
                            }
                        }
                        guard.generation = guard.generation.wrapping_add(1);
                    }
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

pub fn send_win_key(sender: &P2pSender) {
    send_combo(sender, &[(VK_LWIN.0, 0x5B, true)]);
}

pub fn send_show_desktop(sender: &P2pSender) {
    send_combo(sender, &[(VK_LWIN.0, 0x5B, true), (VK_D.0, 0x20, false)]);
}

fn send_combo(sender: &P2pSender, keys: &[(u16, u16, bool)]) {
    for &(vk, sc, ext) in keys {
        let mut m = Vec::with_capacity(7);
        m.push(KEY);
        m.extend_from_slice(&vk.to_le_bytes());
        m.extend_from_slice(&sc.to_le_bytes());
        m.push(ext as u8);
        m.push(1);
        let _ = sender.send_ctrl(m);
    }
    for &(vk, sc, ext) in keys.iter().rev() {
        let mut m = Vec::with_capacity(7);
        m.push(KEY);
        m.extend_from_slice(&vk.to_le_bytes());
        m.extend_from_slice(&sc.to_le_bytes());
        m.push(ext as u8);
        m.push(0);
        let _ = sender.send_ctrl(m);
    }
}

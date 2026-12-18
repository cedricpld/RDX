//! Service Host (PC partagé / école) : signalisation UDP, hole punching P2P,
//! authentification mutuelle Noise_KK + TOTP 2FA, capture DXGI 8/10/12-bit + encodage
//! parallèle Hybride 60/120 FPS et injection fidèle clavier (VK + ScanCode) / souris.
use crate::{
    capture::{list_monitors, CapturedSurface, MultiCapturer},
    clipboard::ClipboardSync,
    codec::FrameEncoder,
    config,
    net::{self, P2pLink},
    proto::*,
};
use anyhow::{bail, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use totp_lite::{totp_custom, Sha1};
use windows::Win32::Foundation::RECT;
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;

#[derive(Clone, Default)]
pub struct HostState {
    pub status: String,
    pub in_session: bool,
    pub fps: f32,
    pub mbps: f32,
    pub path_label: String,
}

pub struct HostHandle {
    stop: Arc<AtomicBool>,
    pub state: Arc<Mutex<HostState>>,
}

impl HostHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
    pub fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }
}

impl Drop for HostHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

pub fn spawn_background(initial_monitor: u8) -> Result<HostHandle> {
    let c = config::load();
    let signal = config::signal_server(&c);
    let peers = config::load_authorized_peers(&c);
    let mut authorized_keys = Vec::new();
    for p in &peers {
        if let Ok(k) = config::parse_key32(&p.key) {
            authorized_keys.push(k);
        }
    }
    if authorized_keys.is_empty() && !config::is_allow_any_2fa(&c) {
        bail!("Ajoute d'abord au moins un poste autorisé (ou active 'Autoriser tout poste avec 2FA').");
    }
    let (my_priv, my_pub, _) = config::ensure_identity()?;
    let totp_secret = config::load_secret("totp.secret")
        .map_err(|_| anyhow::anyhow!("Génère d'abord la clé 2FA (TOTP) sur ce poste."))?;

    let stop = Arc::new(AtomicBool::new(false));
    let state = Arc::new(Mutex::new(HostState {
        status: "Initialisation…".into(),
        ..Default::default()
    }));

    let stop_w = stop.clone();
    let state_w = state.clone();

    std::thread::spawn(move || {
        net::enable_high_precision_timer();
        host_loop(&signal, &my_priv, &my_pub, &authorized_keys, &totp_secret, initial_monitor, &stop_w, &state_w);
    });

    Ok(HostHandle { stop, state })
}

pub fn run_cli(initial_monitor: u8) -> Result<()> {
    let h = spawn_background(initial_monitor)?;
    let mut last_msg = String::new();
    while !h.is_stopped() {
        {
            let st = h.state.lock().unwrap();
            if st.status != last_msg {
                println!("[host] {}", st.status);
                last_msg = st.status.clone();
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Ok(())
}

fn set_status(state: &Mutex<HostState>, msg: impl Into<String>, in_session: bool) {
    let mut s = state.lock().unwrap();
    s.status = msg.into();
    s.in_session = in_session;
    if !in_session {
        s.fps = 0.0;
        s.mbps = 0.0;
        s.path_label.clear();
    }
}

#[allow(clippy::too_many_arguments)]
fn host_loop(
    signal: &str,
    my_priv: &[u8],
    my_pub: &[u8; 32],
    authorized_viewers: &[[u8; 32]],
    totp_secret: &[u8],
    initial_monitor: u8,
    stop: &AtomicBool,
    state: &Mutex<HostState>,
) {
    let mut last_totp_step = 0u64;
    let mut fails = 0u32;

    while !stop.load(Ordering::Relaxed) {
        let res = net::wait_for_viewer(signal, my_priv, my_pub, authorized_viewers, stop, |msg| {
            set_status(state, msg, false);
        });
        match res {
            Ok(Some(link)) => {
                let label = link.path_label.clone();
                {
                    let mut st = state.lock().unwrap();
                    st.path_label = label.clone();
                    st.status = format!("Vérification 2FA ({label})…");
                }
                match run_session(link, totp_secret, &mut last_totp_step, initial_monitor, stop, state) {
                    Ok(()) => {
                        fails = 0;
                        set_status(state, "En veille — prêt pour une connexion autorisée", false);
                    }
                    Err(e) => {
                        let msg = format!("{e:#}");
                        if msg.contains("TOTP") {
                            fails += 1;
                        }
                        set_status(state, format!("Session fermée : {msg}"), false);
                    }
                }
                if fails >= 3 {
                    for rem in (1..=300).rev() {
                        if stop.load(Ordering::Relaxed) {
                            return;
                        }
                        set_status(state, format!("Protection 2FA : pause de sécurité ({rem} s)"), false);
                        std::thread::sleep(Duration::from_secs(1));
                    }
                    fails = 0;
                }
            }
            Ok(None) => break,
            Err(e) => {
                set_status(state, format!("Signalisation en attente ({e:#})…"), false);
                for _ in 0..30 {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
    set_status(state, "Partage désactivé", false);
}

fn check_totp(secret: &[u8], code: &str, last_step: &mut u64) -> bool {
    let cleaned: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    if cleaned.len() != 6 {
        return false;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    for d in [0i64, -1, 1] {
        let t = (now as i64 + d * 30) as u64;
        let step = t / 30;
        if step > *last_step && totp_custom::<Sha1>(30, 6, secret, t) == cleaned {
            *last_step = step;
            return true;
        }
    }
    false
}

fn run_session(
    link: P2pLink,
    totp_secret: &[u8],
    last_step: &mut u64,
    initial_monitor: u8,
    stop: &AtomicBool,
    state: &Mutex<HostState>,
) -> Result<()> {
    let auth_msg = link
        .rx_ctrl
        .recv_timeout(Duration::from_secs(12))
        .map_err(|_| anyhow::anyhow!("Délai 2FA dépassé"))?;
    let ok = auth_msg.first() == Some(&AUTH)
        && check_totp(
            totp_secret,
            std::str::from_utf8(&auth_msg[1..]).unwrap_or(""),
            last_step,
        );
    link.send_ctrl(vec![AUTH_OK, ok as u8])?;
    if !ok {
        std::thread::sleep(Duration::from_millis(120));
        bail!("Code TOTP invalide ou déjà utilisé");
    }

    let mut monitors = list_monitors().unwrap_or_default();
    let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "rdx-host".into());
    link.send_ctrl(encode_monitors_with_host(&hostname, &monitors))?;

    let mut cur_mon = initial_monitor;
    let mut qparams = QualityParams::default();
    let mut cap: Option<MultiCapturer> = Some(MultiCapturer::new(cur_mon, qparams.depth)?);
    let mut surface = CapturedSurface::default();
    let mut encoder = FrameEncoder::default();
    let mut clip_sync = ClipboardSync::default();
    let mut last_clip_poll = Instant::now();
    let mut force_full = true;
    let mut had_recent_frame = false;

    set_status(state, format!("Session active — {}", link.path_label), true);
    let mut stats_t0 = Instant::now();
    let (mut frames, mut bytes) = (0u32, 0usize);
    let mut last_mon_check = Instant::now();
    let mut next_frame_at = Instant::now();

    while !stop.load(Ordering::Relaxed) && link.telemetry.connected.load(Ordering::Relaxed) {
        let desk = cap.as_ref().map(|c| c.desk).unwrap_or_default();
        // 1. Traitement immédiat de TOUS les messages clavier/souris/contrôle (zéro attente)
        let mut latest_mouse: Option<(u16, u16)> = None;
        while let Ok(ctrl) = link.rx_ctrl.try_recv() {
            match ctrl.first().copied() {
                Some(SELECT_MONITOR) if ctrl.len() >= 2 => {
                    let wanted = ctrl[1];
                    if wanted != cur_mon {
                        // Libère impérativement l'ancienne duplication DXGI AVANT d'ouvrir Tous les écrans
                        // (Windows interdit 2 IDXGIOutputDuplication simultanées sur la même sortie !)
                        cap = None;
                        if let Ok(new_cap) = MultiCapturer::new(wanted, qparams.depth) {
                            cur_mon = new_cap.selection;
                            cap = Some(new_cap);
                        } else if let Ok(fallback) = MultiCapturer::new(cur_mon, qparams.depth) {
                            cap = Some(fallback);
                        }
                        encoder.reset();
                        force_full = true;
                    }
                }
                Some(SET_QUALITY) => {
                    if let Some(new_q) = QualityParams::decode(&ctrl) {
                        let depth_changed = new_q.depth != qparams.depth;
                        let codec_changed = new_q.codec != qparams.codec;
                        qparams = new_q;
                        if depth_changed {
                            let want_deep = matches!(qparams.depth, BitDepth::Bpc10 | BitDepth::Bpc12);
                            if cap.as_ref().map(|c| c.deep_mode) != Some(want_deep) {
                                cap = None;
                                if let Ok(new_cap) = MultiCapturer::new(cur_mon, qparams.depth) {
                                    cap = Some(new_cap);
                                }
                            }
                        }
                        if depth_changed || codec_changed {
                            encoder.reset();
                            force_full = true;
                        }
                    }
                }
                Some(CLIP_TEXT | CLIP_IMAGE | CLIP_FILES) => {
                    let _ = clip_sync.apply_remote_packet(&ctrl);
                }
                Some(MOUSE_MOVE) if ctrl.len() >= 5 => {
                    let nx = u16::from_le_bytes([ctrl[1], ctrl[2]]);
                    let ny = u16::from_le_bytes([ctrl[3], ctrl[4]]);
                    latest_mouse = Some((nx, ny));
                }
                _ => {
                    if let Some((nx, ny)) = latest_mouse.take() {
                        inject_mouse_move(nx, ny, desk);
                    }
                    if let Ok(Some(reply_pkt)) = inject_input(&ctrl, desk) {
                        let _ = link.send_ctrl(reply_pkt);
                    }
                }
            }
        }
        if let Some((nx, ny)) = latest_mouse.take() {
            inject_mouse_move(nx, ny, desk);
        }

        // 1b. Synchronisation presse-papiers sortante (Host -> Viewer) toutes les 260 ms
        if last_clip_poll.elapsed() >= Duration::from_millis(260) {
            if let Some(clip_pkt) = clip_sync.poll_local_change() {
                let _ = link.send_ctrl(clip_pkt);
            }
            last_clip_poll = Instant::now();
        }

        // 1c. Synchronisation forme du curseur Windows (flèche, main, texte, redimensionnement…)
        if let Some(shape) = poll_cursor_shape_change() {
            let _ = link.send_ctrl(vec![CURSOR_SHAPE, shape]);
        }

        // 2. Détection à chaud d'ajout/retrait/rotation d'écran
        if last_mon_check.elapsed() > Duration::from_secs(3) {
            if let Ok(new_list) = list_monitors() {
                let changed = new_list.len() != monitors.len()
                    || new_list.iter().zip(&monitors).any(|(a, b)| a.w != b.w || a.h != b.h || a.x != b.x || a.y != b.y);
                if changed {
                    monitors = new_list;
                    let _ = link.send_ctrl(encode_monitors_with_host(&hostname, &monitors));
                    cap = None;
                    if let Ok(new_cap) = MultiCapturer::new(cur_mon, qparams.depth) {
                        cap = Some(new_cap);
                        encoder.reset();
                        force_full = true;
                    }
                }
            }
            last_mon_check = Instant::now();
        }

        // 3. Cadencement précis (1 ms timer actif) + contrôle de congestion souple
        let now = Instant::now();
        if now < next_frame_at {
            std::thread::sleep(Duration::from_millis(1));
            continue;
        }
        let in_flight = link.telemetry.video_in_flight.load(Ordering::Relaxed);
        if in_flight > 420 {
            std::thread::sleep(Duration::from_millis(1));
            continue;
        }

        let mut effective_q = qparams;
        if in_flight > 220 && effective_q.codec != CodecMode::Lossless {
            effective_q.quality = effective_q.quality.saturating_sub(18).max(38);
        } else if in_flight > 110 && effective_q.codec != CodecMode::Lossless {
            effective_q.quality = effective_q.quality.saturating_sub(8).max(45);
        }

        let Some(ref mut c) = cap else {
            std::thread::sleep(Duration::from_millis(80));
            if let Ok(new_cap) = MultiCapturer::new(cur_mon, qparams.depth) {
                cap = Some(new_cap);
                encoder.reset();
                force_full = true;
            }
            continue;
        };

        let grab_res = c.frame(2, &mut surface);
        let new_pixels = match grab_res {
            Ok(updated) => updated,
            Err(_) => {
                cap = None;
                switch_to_input_desktop();
                std::thread::sleep(Duration::from_millis(80));
                if let Ok(new_cap) = MultiCapturer::new(cur_mon, qparams.depth) {
                    cap = Some(new_cap);
                    encoder.reset();
                    force_full = true;
                }
                continue;
            }
        };

        if !new_pixels && !force_full && !(qparams.codec == CodecMode::Hybrid && had_recent_frame) {
            continue;
        }

        let frame_interval = Duration::from_micros(1_000_000 / (qparams.max_fps as u64).max(15));
        next_frame_at = Instant::now() + frame_interval;

        let (cx, cy) = c.cursor_norm();
        if let Some(pkt) = encoder.encode(&surface, effective_q, c.selection, cx, cy, force_full) {
            bytes += pkt.len();
            frames += 1;
            link.send_video(pkt)?;
            force_full = false;
            had_recent_frame = true;
        } else if !new_pixels {
            had_recent_frame = false;
        }

        if stats_t0.elapsed() >= Duration::from_secs(1) {
            let dt = stats_t0.elapsed().as_secs_f32();
            let mut st = state.lock().unwrap();
            st.fps = frames as f32 / dt;
            st.mbps = (bytes as f32 * 8.0 / 1_000_000.0) / dt;
            frames = 0;
            bytes = 0;
            stats_t0 = Instant::now();
        }
    }

    release_modifiers();
    Ok(())
}

fn send_input(i: INPUT) {
    unsafe {
        let _ = SendInput(&[i], std::mem::size_of::<INPUT>() as i32);
    }
}

fn mouse_input(dx: i32, dy: i32, data: i32, flags: MOUSE_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: data as u32,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn inject_mouse_move(nx: u16, ny: u16, desk: RECT) {
    let (nx, ny) = (nx as i64, ny as i64);
    let (vx, vy, vw, vh) = unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN) as i64,
            GetSystemMetrics(SM_YVIRTUALSCREEN) as i64,
            GetSystemMetrics(SM_CXVIRTUALSCREEN) as i64,
            GetSystemMetrics(SM_CYVIRTUALSCREEN) as i64,
        )
    };
    let dw = (desk.right - desk.left - 1).max(1) as i64;
    let dh = (desk.bottom - desk.top - 1).max(1) as i64;
    let px = desk.left as i64 + (nx * dw) / 65535;
    let py = desk.top as i64 + (ny * dh) / 65535;
    let ax = (((px - vx) * 65535) / (vw - 1).max(1)) as i32;
    let ay = (((py - vy) * 65535) / (vh - 1).max(1)) as i32;
    send_input(mouse_input(
        ax,
        ay,
        0,
        MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
    ));
}

fn inject_input(m: &[u8], desk: RECT) -> Result<Option<Vec<u8>>> {
    let mut r = Rd::new(m);
    let mut out_pkt = None;
    match r.u8()? {
        MOUSE_MOVE => {
            inject_mouse_move(r.u16()?, r.u16()?, desk);
        }
        MOUSE_BTN => {
            let (b, down) = (r.u8()?, r.u8()? != 0);
            let (flags, data) = match (b, down) {
                (0, true) => (MOUSEEVENTF_LEFTDOWN, 0),
                (0, false) => (MOUSEEVENTF_LEFTUP, 0),
                (1, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                (1, false) => (MOUSEEVENTF_RIGHTUP, 0),
                (2, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                (2, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                (3, true) => (MOUSEEVENTF_XDOWN, 1),
                (3, false) => (MOUSEEVENTF_XUP, 1),
                (4, true) => (MOUSEEVENTF_XDOWN, 2),
                (4, false) => (MOUSEEVENTF_XUP, 2),
                _ => return Ok(None),
            };
            send_input(mouse_input(0, 0, data, flags));
        }
        WHEEL => {
            let (dx, dy) = (r.i16()? as i32, r.i16()? as i32);
            if dy != 0 {
                send_input(mouse_input(0, 0, dy, MOUSEEVENTF_WHEEL));
            }
            if dx != 0 {
                send_input(mouse_input(0, 0, dx, MOUSEEVENTF_HWHEEL));
            }
        }
        KEY => {
            let (mut vk, sc, ext, down) = (r.u16()?, r.u16()?, r.u8()? != 0, r.u8()? != 0);
            if vk == 0 && sc != 0 {
                let full_sc = if ext { 0xE000 | (sc as u32) } else { sc as u32 };
                vk = unsafe { MapVirtualKeyW(full_sc, MAPVK_VSC_TO_VK_EX) as u16 };
            }
            // En mode service SYSTEM (--host-agent), SendInput a les privilèges pour déclencher
            // le sélecteur natif Windows 11 (avec aperçus). En mode portable, on utilise le HUD RDX.
            static IS_SYSTEM_AGENT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            let is_system = *IS_SYSTEM_AGENT.get_or_init(|| {
                std::env::args().any(|a| a == "--host-agent")
            });
            if !is_system {
                let (consumed, osd_pkt) = handle_host_alt_tab(vk, down);
                out_pkt = osd_pkt;
                if consumed {
                    return Ok(out_pkt);
                }
            }
            let mut flags = KEYBD_EVENT_FLAGS(0);
            if vk == 0 {
                flags |= KEYEVENTF_SCANCODE;
            }
            if ext {
                flags |= KEYEVENTF_EXTENDEDKEY;
            }
            if !down {
                flags |= KEYEVENTF_KEYUP;
            }
            send_input(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(vk),
                        wScan: sc,
                        dwFlags: flags,
                        time: 0,
                        dwExtraInfo: 0x5244_5831, // tag "RDX1" pour éviter toute boucle en test local
                    },
                },
            });
        }
        _ => {}
    }
    Ok(out_pkt)
}

fn poll_cursor_shape_change() -> Option<u8> {
    use std::sync::atomic::{AtomicU8, Ordering as AOrd};
    use std::sync::OnceLock;
    use windows::Win32::UI::WindowsAndMessaging::{
        GetCursorInfo, LoadCursorW, CURSORINFO, IDC_APPSTARTING, IDC_ARROW, IDC_CROSS, IDC_HAND,
        IDC_IBEAM, IDC_NO, IDC_SIZEALL, IDC_SIZENESW, IDC_SIZENS, IDC_SIZENWSE, IDC_SIZEWE,
        IDC_WAIT,
    };

    static STD_CURSORS: OnceLock<[(isize, u8); 12]> = OnceLock::new();
    static LAST_SHAPE: AtomicU8 = AtomicU8::new(255);

    let table = STD_CURSORS.get_or_init(|| unsafe {
        let load = |id| LoadCursorW(None, id).map(|h| h.0 as isize).unwrap_or(0);
        [
            (load(IDC_ARROW), 0),
            (load(IDC_IBEAM), 1),
            (load(IDC_HAND), 2),
            (load(IDC_SIZEWE), 3),
            (load(IDC_SIZENS), 4),
            (load(IDC_SIZENWSE), 5),
            (load(IDC_SIZENESW), 6),
            (load(IDC_SIZEALL), 7),
            (load(IDC_WAIT), 8),
            (load(IDC_APPSTARTING), 8),
            (load(IDC_NO), 9),
            (load(IDC_CROSS), 10),
        ]
    });

    let mut ci = CURSORINFO {
        cbSize: std::mem::size_of::<CURSORINFO>() as u32,
        ..Default::default()
    };
    if unsafe { GetCursorInfo(&mut ci) }.is_err() {
        return None;
    }
    let hc = ci.hCursor.0 as isize;
    let shape = table.iter().find(|&&(h, _)| h != 0 && h == hc).map(|&(_, id)| id).unwrap_or(0);
    let prev = LAST_SHAPE.swap(shape, AOrd::Relaxed);
    if prev != shape {
        Some(shape)
    } else {
        None
    }
}

#[link(name = "dwmapi")]
extern "system" {
    fn DwmGetWindowAttribute(
        hwnd: *mut core::ffi::c_void,
        dwAttribute: u32,
        pvAttribute: *mut core::ffi::c_void,
        cbAttribute: u32,
    ) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn AttachThreadInput(idAttach: u32, idAttachTo: u32, fAttach: i32) -> i32;
}

#[derive(Default)]
struct AltTabCycle {
    hwnds: Vec<isize>,
    titles: Vec<String>,
    sel: usize,
    cycling: bool,
}

unsafe fn force_activate_window(target: windows::Win32::Foundation::HWND) {
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, GetForegroundWindow, GetWindowThreadProcessId, IsIconic, IsWindow,
        SetForegroundWindow, ShowWindow, SwitchToThisWindow, SW_RESTORE,
    };
    if !IsWindow(target).as_bool() {
        return;
    }
    if IsIconic(target).as_bool() {
        let _ = ShowWindow(target, SW_RESTORE);
    }
    let my_tid = GetCurrentThreadId();
    let fg = GetForegroundWindow();
    let fg_tid = if !fg.0.is_null() {
        GetWindowThreadProcessId(fg, None)
    } else {
        0
    };
    let target_tid = GetWindowThreadProcessId(target, None);
    if fg_tid != 0 && fg_tid != my_tid {
        let _ = AttachThreadInput(my_tid, fg_tid, 1);
    }
    if target_tid != 0 && target_tid != my_tid && target_tid != fg_tid {
        let _ = AttachThreadInput(my_tid, target_tid, 1);
    }
    let _ = BringWindowToTop(target);
    let _ = SetForegroundWindow(target);
    SwitchToThisWindow(target, true);
    if target_tid != 0 && target_tid != my_tid && target_tid != fg_tid {
        let _ = AttachThreadInput(my_tid, target_tid, 0);
    }
    if fg_tid != 0 && fg_tid != my_tid {
        let _ = AttachThreadInput(my_tid, fg_tid, 0);
    }
}

/// Sélecteur `Alt+Tab` distant complet (sans droits admin) :
/// - Exclut les fenêtres UWP fantômes (`DWMWA_CLOAKED = 14`) et inclut les fenêtres minimisées (`IsIconic`).
/// - Envoie un HUD visuel `ALTTAB_OSD` au Viewer pendant qu'`Alt` est maintenu (permet `Tab` / `Shift+Tab` multiples).
/// - Active la fenêtre choisie dès le relâchement d'`Alt` via `AttachThreadInput` + `SetForegroundWindow`.
fn handle_host_alt_tab(vk: u16, down: bool) -> (bool, Option<Vec<u8>>) {
    use std::sync::atomic::{AtomicBool, Ordering as AOrd};
    use std::sync::{Mutex, OnceLock};
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM, RECT};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetShellWindow, GetWindow, GetWindowLongW, GetWindowRect,
        GetWindowTextLengthW, GetWindowTextW, IsIconic, IsWindowVisible, GWL_EXSTYLE, GW_OWNER,
        WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
    };

    static ALT_HELD: AtomicBool = AtomicBool::new(false);
    static SHIFT_HELD: AtomicBool = AtomicBool::new(false);
    static CYCLE: OnceLock<Mutex<AltTabCycle>> = OnceLock::new();

    if vk == VK_LMENU.0 || vk == VK_RMENU.0 || vk == VK_MENU.0 {
        ALT_HELD.store(down, AOrd::Relaxed);
        if !down {
            let mut close_osd = None;
            if let Some(m) = CYCLE.get() {
                if let Ok(mut g) = m.lock() {
                    if g.cycling && !g.hwnds.is_empty() {
                        let target = g.hwnds[g.sel.min(g.hwnds.len() - 1)];
                        unsafe {
                            force_activate_window(HWND(target as *mut _));
                        }
                        close_osd = Some(encode_alttab_osd(None));
                    }
                    g.hwnds.clear();
                    g.titles.clear();
                    g.sel = 0;
                    g.cycling = false;
                }
            }
            return (false, close_osd);
        }
        return (false, None); // laisse Alt passer pour Alt+F4, Alt+Espace, etc.
    }
    if vk == VK_LSHIFT.0 || vk == VK_RSHIFT.0 || vk == VK_SHIFT.0 {
        SHIFT_HELD.store(down, AOrd::Relaxed);
        return (false, None);
    }
    if vk == VK_TAB.0 && ALT_HELD.load(AOrd::Relaxed) {
        let mut osd_pkt = None;
        if down {
            let m = CYCLE.get_or_init(|| Mutex::new(AltTabCycle::default()));
            if let Ok(mut g) = m.lock() {
                if !g.cycling || g.hwnds.is_empty() {
                    unsafe extern "system" fn enum_cb(hwnd: HWND, lp: LPARAM) -> BOOL {
                        if hwnd == GetShellWindow() || !IsWindowVisible(hwnd).as_bool() {
                            return BOOL(1);
                        }
                        let tlen = GetWindowTextLengthW(hwnd);
                        if tlen <= 0 {
                            return BOOL(1);
                        }
                        let mut cloaked: u32 = 0;
                        let _ = DwmGetWindowAttribute(
                            hwnd.0,
                            14, // DWMWA_CLOAKED
                            &mut cloaked as *mut u32 as *mut _,
                            4,
                        );
                        if cloaked != 0 {
                            return BOOL(1);
                        }
                        let ex = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
                        let has_owner = GetWindow(hwnd, GW_OWNER).map(|h| !h.0.is_null()).unwrap_or(false);
                        if (ex & WS_EX_TOOLWINDOW.0) == 0 && (ex & WS_EX_NOACTIVATE.0) == 0 && !has_owner {
                            let iconic = IsIconic(hwnd).as_bool();
                            let mut size_ok = iconic;
                            if !iconic {
                                let mut r = RECT::default();
                                if GetWindowRect(hwnd, &mut r).is_ok() {
                                    size_ok = (r.right - r.left) > 40 && (r.bottom - r.top) > 40;
                                }
                            }
                            if size_ok {
                                let mut buf = vec![0u16; (tlen as usize) + 2];
                                let n = GetWindowTextW(hwnd, &mut buf);
                                let title = String::from_utf16_lossy(&buf[..n.max(0) as usize])
                                    .trim()
                                    .to_string();
                                if !title.is_empty() && title != "Program Manager" {
                                    let out = &mut *(lp.0 as *mut Vec<(isize, String)>);
                                    out.push((hwnd.0 as isize, title));
                                }
                            }
                        }
                        BOOL(1)
                    }
                    let mut pairs: Vec<(isize, String)> = Vec::new();
                    unsafe {
                        let _ = EnumWindows(
                            Some(enum_cb),
                            LPARAM(&mut pairs as *mut Vec<(isize, String)> as isize),
                        );
                    }
                    g.hwnds = pairs.iter().map(|(h, _)| *h).collect();
                    g.titles = pairs.into_iter().map(|(_, t)| t).collect();
                    g.sel = 0;
                    g.cycling = true;
                }
                if !g.hwnds.is_empty() {
                    if g.hwnds.len() > 1 {
                        if SHIFT_HELD.load(AOrd::Relaxed) {
                            g.sel = if g.sel == 0 { g.hwnds.len() - 1 } else { g.sel - 1 };
                        } else {
                            g.sel = (g.sel + 1) % g.hwnds.len();
                        }
                    }
                    osd_pkt = Some(encode_alttab_osd(Some((g.sel, &g.titles))));
                }
            }
        }
        return (true, osd_pkt);
    }
    (false, None)
}

fn switch_to_input_desktop() {
    #[link(name = "user32")]
    extern "system" {
        fn OpenInputDesktop(dwFlags: u32, fInherit: i32, dwDesiredAccess: u32) -> *mut core::ffi::c_void;
        fn SetThreadDesktop(hDesktop: *mut core::ffi::c_void) -> i32;
        fn CloseDesktop(hDesktop: *mut core::ffi::c_void) -> i32;
    }
    unsafe {
        let hdesk = OpenInputDesktop(0, 0, 0x01FF);
        if !hdesk.is_null() {
            let _ = SetThreadDesktop(hdesk);
            let _ = CloseDesktop(hdesk);
        }
    }
}

fn release_modifiers() {
    let mods: &[(u16, u16, bool)] = &[
        (VK_LCONTROL.0, 0x1D, false),
        (VK_RCONTROL.0, 0x1D, true),
        (VK_LSHIFT.0, 0x2A, false),
        (VK_RSHIFT.0, 0x36, false),
        (VK_LMENU.0, 0x38, false),
        (VK_RMENU.0, 0x38, true),
        (VK_LWIN.0, 0x5B, true),
        (VK_RWIN.0, 0x5C, true),
    ];
    for &(vk, sc, ext) in mods {
        let mut flags = KEYEVENTF_KEYUP;
        if ext {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        send_input(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(vk),
                    wScan: sc,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
    }
}

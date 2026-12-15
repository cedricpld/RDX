//! Service Host (PC partagé / école) : signalisation UDP, hole punching P2P,
//! authentification mutuelle Noise_KK + TOTP 2FA, capture DXGI 8/10/12-bit + encodage
//! parallèle Hybride 60/120 FPS et injection fidèle clavier (VK + ScanCode) / souris.
use crate::{
    capture::{list_monitors, CapturedSurface, MultiCapturer},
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
    let viewer_hex = config::get(&c, "viewer_key")
        .map_err(|_| anyhow::anyhow!("Renseigne d'abord la clé publique du poste autorisé."))?;
    let viewer_pub = config::parse_key32(&viewer_hex)?;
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
        host_loop(&signal, &my_priv, &my_pub, &viewer_pub, &totp_secret, initial_monitor, &stop_w, &state_w);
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
    viewer_pub: &[u8; 32],
    totp_secret: &[u8],
    initial_monitor: u8,
    stop: &AtomicBool,
    state: &Mutex<HostState>,
) {
    let mut last_totp_step = 0u64;
    let mut fails = 0u32;

    while !stop.load(Ordering::Relaxed) {
        let res = net::wait_for_viewer(signal, my_priv, my_pub, viewer_pub, stop, |msg| {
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
    link.send_ctrl(encode_monitors(&monitors))?;

    let mut cur_mon = initial_monitor;
    let mut qparams = QualityParams::default();
    let mut cap = MultiCapturer::new(cur_mon, qparams.depth)?;
    let mut surface = CapturedSurface::default();
    let mut encoder = FrameEncoder::default();
    let mut force_full = true;
    let mut had_recent_frame = false;

    set_status(state, format!("Session active — {}", link.path_label), true);
    let mut stats_t0 = Instant::now();
    let (mut frames, mut bytes) = (0u32, 0usize);
    let mut last_mon_check = Instant::now();
    let mut next_frame_at = Instant::now();

    while !stop.load(Ordering::Relaxed) && link.telemetry.connected.load(Ordering::Relaxed) {
        // 1. Traitement immédiat de TOUS les messages clavier/souris/contrôle (zéro attente)
        let mut latest_mouse: Option<(u16, u16)> = None;
        while let Ok(ctrl) = link.rx_ctrl.try_recv() {
            match ctrl.first().copied() {
                Some(SELECT_MONITOR) if ctrl.len() >= 2 => {
                    let wanted = ctrl[1];
                    if wanted != cur_mon {
                        if let Ok(new_cap) = MultiCapturer::new(wanted, qparams.depth) {
                            cur_mon = new_cap.selection;
                            cap = new_cap;
                            encoder.reset();
                            force_full = true;
                        }
                    }
                }
                Some(SET_QUALITY) => {
                    if let Some(new_q) = QualityParams::decode(&ctrl) {
                        let depth_changed = new_q.depth != qparams.depth;
                        let codec_changed = new_q.codec != qparams.codec;
                        qparams = new_q;
                        if depth_changed {
                            let want_deep = matches!(qparams.depth, BitDepth::Bpc10 | BitDepth::Bpc12);
                            if want_deep != cap.deep_mode {
                                if let Ok(new_cap) = MultiCapturer::new(cur_mon, qparams.depth) {
                                    cap = new_cap;
                                }
                            }
                        }
                        if depth_changed || codec_changed {
                            encoder.reset();
                            force_full = true;
                        }
                    }
                }
                Some(MOUSE_MOVE) if ctrl.len() >= 5 => {
                    // Coalescence des déplacements souris consécutifs, mais injection immédiate avant tout clic !
                    let nx = u16::from_le_bytes([ctrl[1], ctrl[2]]);
                    let ny = u16::from_le_bytes([ctrl[3], ctrl[4]]);
                    latest_mouse = Some((nx, ny));
                }
                _ => {
                    if let Some((nx, ny)) = latest_mouse.take() {
                        inject_mouse_move(nx, ny, cap.desk);
                    }
                    let _ = inject_input(&ctrl, cap.desk);
                }
            }
        }
        if let Some((nx, ny)) = latest_mouse.take() {
            inject_mouse_move(nx, ny, cap.desk);
        }

        // 2. Détection à chaud d'ajout/retrait/rotation d'écran
        if last_mon_check.elapsed() > Duration::from_secs(3) {
            if let Ok(new_list) = list_monitors() {
                let changed = new_list.len() != monitors.len()
                    || new_list.iter().zip(&monitors).any(|(a, b)| a.w != b.w || a.h != b.h || a.x != b.x || a.y != b.y);
                if changed {
                    monitors = new_list;
                    let _ = link.send_ctrl(encode_monitors(&monitors));
                    if let Ok(new_cap) = MultiCapturer::new(cur_mon, qparams.depth) {
                        cap = new_cap;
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

        // Si le réseau commence à charger, on abaisse temporairement la qualité DCT pour garder 60 FPS fluides !
        let mut effective_q = qparams;
        if in_flight > 220 && effective_q.codec != CodecMode::Lossless {
            effective_q.quality = effective_q.quality.saturating_sub(18).max(38);
        } else if in_flight > 110 && effective_q.codec != CodecMode::Lossless {
            effective_q.quality = effective_q.quality.saturating_sub(8).max(45);
        }

        let grab_res = cap.frame(2, &mut surface);
        let new_pixels = match grab_res {
            Ok(updated) => updated,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(80));
                if let Ok(new_cap) = MultiCapturer::new(cur_mon, qparams.depth) {
                    cap = new_cap;
                    encoder.reset();
                    force_full = true;
                }
                continue;
            }
        };

        // En mode Hybride, même si aucun nouveau pixel n'a bougé sur ce tick,
        // l'encodeur peut avoir des tuiles stabilisées à raffiner en Sans Perte !
        if !new_pixels && !force_full && !(qparams.codec == CodecMode::Hybrid && had_recent_frame) {
            continue;
        }

        let frame_interval = Duration::from_micros(1_000_000 / (qparams.max_fps as u64).max(15));
        next_frame_at = Instant::now() + frame_interval;

        let (cx, cy) = cap.cursor_norm();
        if let Some(pkt) = encoder.encode(&surface, effective_q, cap.selection, cx, cy, force_full) {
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

fn inject_input(m: &[u8], desk: RECT) -> Result<()> {
    let mut r = Rd::new(m);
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
                _ => return Ok(()),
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
                        dwExtraInfo: 0,
                    },
                },
            });
        }
        _ => {}
    }
    Ok(())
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

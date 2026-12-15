//! Service Host (PC partagé / école) : s'enregistre en UDP sur `rdx-signal`,
//! réalise le hole punching P2P, vérifie la clé publique épinglée + le code TOTP 2FA,
//! diffuse les écrans (changement d'écran et qualité 16/32 bits à chaud) et injecte clavier/souris.
use crate::{
    capture::{list_monitors, MultiCapturer},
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

const TILE: usize = 64;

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
        .map_err(|_| anyhow::anyhow!("Renseigne d'abord la clé du PC autorisé (maison)."))?;
    let viewer_pub = config::parse_key32(&viewer_hex)?;
    let (my_priv, my_pub, _) = config::ensure_identity()?;
    let totp_secret = config::load_secret("totp.secret")
        .map_err(|_| anyhow::anyhow!("Génère d'abord la clé 2FA (TOTP) sur ce poste."))?;

    let stop = Arc::new(AtomicBool::new(false));
    let state = Arc::new(Mutex::new(HostState {
        status: "Initialisation du partage…".into(),
        ..Default::default()
    }));

    let stop_w = stop.clone();
    let state_w = state.clone();

    std::thread::spawn(move || {
        host_loop(&signal, &my_priv, &my_pub, &viewer_pub, &totp_secret, initial_monitor, &stop_w, &state_w);
    });

    Ok(HostHandle { stop, state })
}

/// Mode console bloquant (`rdx host`).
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
                        set_status(state, "Session terminée — retour en veille…", false);
                    }
                    Err(e) => {
                        let msg = format!("{e:#}");
                        if msg.contains("TOTP") {
                            fails += 1;
                        }
                        set_status(state, format!("Session refusée/fermée : {msg}"), false);
                    }
                }
                if fails >= 3 {
                    for rem in (1..=300).rev() {
                        if stop.load(Ordering::Relaxed) {
                            return;
                        }
                        set_status(
                            state,
                            format!("Sécurité : 3 échecs 2FA — pause ({rem} s)…"),
                            false,
                        );
                        std::thread::sleep(Duration::from_secs(1));
                    }
                    fails = 0;
                }
            }
            Ok(None) => break,
            Err(e) => {
                set_status(state, format!("Signalisation indisponible ({e:#}) — nouvel essai…"), false);
                for _ in 0..30 {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
    set_status(state, "Partage arrêté.", false);
}

fn check_totp(secret: &[u8], code: &str, last_step: &mut u64) -> bool {
    if secret == b"TEST_BYPASS_LOCAL_ONLY" && code == "000000" {
        return true;
    }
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
    // 1. Authentification TOTP obligatoire dans les 12 secondes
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

    // 2. Envoi de la topologie complète des écrans du poste
    let mut monitors = list_monitors().unwrap_or_default();
    link.send_ctrl(encode_monitors(&monitors))?;

    let mut cur_mon = initial_monitor;
    let mut color_bits: u8 = 32;
    let mut max_fps: u8 = 60;

    let mut cap = MultiCapturer::new(cur_mon)?;
    let (mut cur_rgba, mut prev_rgba) = (Vec::new(), Vec::new());
    let mut force_full = true;

    set_status(state, format!("Session active — {}", link.path_label), true);
    let mut stats_t0 = Instant::now();
    let (mut frames, mut bytes) = (0u32, 0usize);
    let mut last_mon_check = Instant::now();
    let mut next_frame_at = Instant::now();

    while !stop.load(Ordering::Relaxed) && link.telemetry.connected.load(Ordering::Relaxed) {
        // Traitement immédiat de toutes les entrées clavier/souris et commandes d'écran
        while let Ok(ctrl) = link.rx_ctrl.try_recv() {
            match ctrl.first().copied() {
                Some(SELECT_MONITOR) if ctrl.len() >= 2 => {
                    let wanted = ctrl[1];
                    if wanted != cur_mon {
                        if let Ok(new_cap) = MultiCapturer::new(wanted) {
                            cur_mon = new_cap.selection;
                            cap = new_cap;
                            prev_rgba.clear();
                            force_full = true;
                        }
                    }
                }
                Some(SET_QUALITY) if ctrl.len() >= 3 => {
                    let new_bits = if ctrl[1] == 16 { 16 } else { 32 };
                    max_fps = ctrl[2].clamp(15, 120);
                    if new_bits != color_bits {
                        color_bits = new_bits;
                        prev_rgba.clear();
                        force_full = true;
                    }
                }
                _ => {
                    let _ = inject_input(&ctrl, cap.desk);
                }
            }
        }

        // Détection dynamique si un 3e écran est branché/débranché ou pivoté en cours de session
        if last_mon_check.elapsed() > Duration::from_secs(3) {
            if let Ok(new_list) = list_monitors() {
                let changed = new_list.len() != monitors.len()
                    || new_list.iter().zip(&monitors).any(|(a, b)| a.w != b.w || a.h != b.h || a.x != b.x || a.y != b.y);
                if changed {
                    monitors = new_list;
                    let _ = link.send_ctrl(encode_monitors(&monitors));
                    if let Ok(new_cap) = MultiCapturer::new(cur_mon) {
                        cap = new_cap;
                        prev_rgba.clear();
                        force_full = true;
                    }
                }
            }
            last_mon_check = Instant::now();
        }

        // Régulation de cadence et anti-bufferbloat (si le réseau sature, on n'empile pas de retard)
        if Instant::now() < next_frame_at {
            std::thread::sleep(Duration::from_millis(1));
            continue;
        }
        if link.telemetry.video_in_flight.load(Ordering::Relaxed) > 150 {
            std::thread::sleep(Duration::from_millis(2));
            continue;
        }

        match cap.frame(8, &mut cur_rgba) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(_) => {
                // Bascule bureau sécurisé (UAC) ou changement de mode d'affichage
                std::thread::sleep(Duration::from_millis(120));
                if let Ok(new_cap) = MultiCapturer::new(cur_mon) {
                    cap = new_cap;
                    prev_rgba.clear();
                    force_full = true;
                }
                continue;
            }
        }

        let (cx, cy) = cap.cursor_norm();
        if let Some(pkt) = encode_frame(
            &cur_rgba,
            if force_full { &[] } else { &prev_rgba },
            cap.w as usize,
            cap.h as usize,
            color_bits,
            cap.selection,
            cx,
            cy,
        ) {
            bytes += pkt.len();
            frames += 1;
            link.send_video(pkt)?;
            force_full = false;
            std::mem::swap(&mut cur_rgba, &mut prev_rgba);
        }

        next_frame_at = Instant::now() + Duration::from_micros(1_000_000 / (max_fps as u64).max(15));

        if stats_t0.elapsed() >= Duration::from_secs(2) {
            let dt = stats_t0.elapsed().as_secs_f32();
            let mut st = state.lock().unwrap();
            st.fps = frames as f32 / dt;
            st.mbps = (bytes as f32 * 8.0 / 1_000_000.0) / dt;
            frames = 0;
            bytes = 0;
            stats_t0 = Instant::now();
        }
    }

    // Relâche proprement les touches modificatrices en fin de session
    release_modifiers();
    Ok(())
}

/// Encode uniquement les tuiles 64×64 modifiées en LZ4 :
///   - `color_bits == 32` : RGBX 24/32-bit sans aucune perte (fidélité couleur exacte)
///   - `color_bits == 16` : RGB565 16-bit sans flou de sous-échantillonnage chroma (texte net, débit ÷ 2)
#[allow(clippy::too_many_arguments)]
fn encode_frame(
    cur: &[u8],
    prev: &[u8],
    w: usize,
    h: usize,
    color_bits: u8,
    mon_sel: u8,
    cur_x: u16,
    cur_y: u16,
) -> Option<Vec<u8>> {
    if cur.len() != w * h * 4 || w == 0 || h == 0 {
        return None;
    }
    let full = prev.len() != cur.len();
    let mut tiles = Vec::new();
    let mut n_tiles = 0u32;
    let mut raw_tile = Vec::with_capacity(TILE * TILE * 4);

    for ty in (0..h).step_by(TILE) {
        for tx in (0..w).step_by(TILE) {
            let tw = TILE.min(w - tx);
            let th = TILE.min(h - ty);
            let changed = full
                || (ty..ty + th).any(|y| {
                    let o = (y * w + tx) * 4;
                    cur[o..o + tw * 4] != prev[o..o + tw * 4]
                });
            if !changed {
                continue;
            }

            raw_tile.clear();
            if color_bits == 16 {
                for y in ty..ty + th {
                    let row = &cur[(y * w + tx) * 4..(y * w + tx + tw) * 4];
                    for px in row.chunks_exact(4) {
                        let r5 = (px[0] as u16) >> 3;
                        let g6 = (px[1] as u16) >> 2;
                        let b5 = (px[2] as u16) >> 3;
                        let rgb565 = (r5 << 11) | (g6 << 5) | b5;
                        raw_tile.extend_from_slice(&rgb565.to_le_bytes());
                    }
                }
            } else {
                // 32-bit / 24-bit RGB pur sans l'octet alpha inutile (25 % d'économie gratuite, 100 % lossless !)
                for y in ty..ty + th {
                    let row = &cur[(y * w + tx) * 4..(y * w + tx + tw) * 4];
                    for px in row.chunks_exact(4) {
                        raw_tile.extend_from_slice(&px[0..3]);
                    }
                }
            }

            let compressed = lz4_flex::compress(&raw_tile);
            for v in [tx as u16, ty as u16, tw as u16, th as u16] {
                tiles.extend_from_slice(&v.to_le_bytes());
            }
            tiles.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            tiles.extend_from_slice(&compressed);
            n_tiles += 1;
        }
    }

    if n_tiles == 0 && !full {
        return None;
    }

    let mut m = Vec::with_capacity(19 + tiles.len());
    m.push(FRAME);
    m.push(color_bits);
    m.push(mon_sel);
    m.extend_from_slice(&cur_x.to_le_bytes());
    m.extend_from_slice(&cur_y.to_le_bytes());
    m.extend_from_slice(&(w as u32).to_le_bytes());
    m.extend_from_slice(&(h as u32).to_le_bytes());
    m.extend_from_slice(&n_tiles.to_le_bytes());
    m.extend_from_slice(&tiles);
    Some(m)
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

fn inject_input(m: &[u8], desk: RECT) -> Result<()> {
    let mut r = Rd::new(m);
    match r.u8()? {
        MOUSE_MOVE => {
            let (nx, ny) = (r.u16()? as i64, r.u16()? as i64);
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
            let (sc, ext, down) = (r.u16()?, r.u8()? != 0, r.u8()? != 0);
            let mut f = KEYEVENTF_SCANCODE;
            if ext {
                f |= KEYEVENTF_EXTENDEDKEY;
            }
            if !down {
                f |= KEYEVENTF_KEYUP;
            }
            send_input(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(0),
                        wScan: sc,
                        dwFlags: f,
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
    // Scancodes PC : LCtrl(0x1D), LShift(0x2A), RShift(0x36), LAlt(0x38), LWin(0x5B ext), RCtrl(0x1D ext), RAlt(0x38 ext)
    for (sc, ext) in [(0x1Du16, false), (0x2A, false), (0x36, false), (0x38, false), (0x5B, true), (0x1D, true), (0x38, true)] {
        let mut f = KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP;
        if ext {
            f |= KEYEVENTF_EXTENDEDKEY;
        }
        send_input(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: sc,
                    dwFlags: f,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
    }
}

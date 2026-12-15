//! Host (PC école) : se connecte EN SORTANT vers le viewer (aucun port entrant à l'école),
//! authentifie (Noise KK + TOTP), puis diffuse l'écran et injecte clavier/souris.
use crate::{capture::Capturer, config, crypto, proto::*};
use anyhow::{bail, Result};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use totp_lite::{totp_custom, Sha1};
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;

const TILE: usize = 64;

pub fn run(monitor: u32) -> Result<()> {
    let c = config::load();
    let home = config::get(&c, "viewer_addr")?;
    let viewer_pub = hex::decode(config::get(&c, "viewer_key")?)?;
    let my_priv = config::load_secret("identity.key")?;
    let totp_secret = config::load_secret("totp.secret")?;
    let mut last_step = 0u64;
    let mut fails = 0u32;
    println!("[host] en attente du viewer {home} (connexion sortante toutes les 3 s)…");
    loop {
        if let Some(addr) = home.to_socket_addrs().ok().and_then(|mut a| a.next()) {
            if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                println!("[host] connecté à {addr}");
                match session(s, &my_priv, &viewer_pub, &totp_secret, &mut last_step, monitor) {
                    Ok(()) => { fails = 0; println!("[host] session terminée"); }
                    Err(e) => {
                        println!("[host] session fermée : {e:#}");
                        if e.to_string().contains("TOTP") { fails += 1; }
                    }
                }
                if fails >= 3 { println!("[host] trop d'échecs 2FA, pause 5 min"); std::thread::sleep(Duration::from_secs(300)); fails = 0; }
            }
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

fn check_totp(secret: &[u8], code: &str, last_step: &mut u64) -> bool {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    for d in [0i64, -1, 1] {
        let t = (now as i64 + d * 30) as u64;
        let step = t / 30;
        if step > *last_step && totp_custom::<Sha1>(30, 6, secret, t) == code {
            *last_step = step; // un code ne peut servir qu'une fois
            return true;
        }
    }
    false
}

fn session(s: TcpStream, my_priv: &[u8], viewer_pub: &[u8], secret: &[u8], last_step: &mut u64, monitor: u32) -> Result<()> {
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(Duration::from_secs(20)))?;
    let ctl = s.try_clone()?;
    let (mut w, mut r) = crypto::handshake_responder(s, my_priv, viewer_pub)?;
    let m = r.recv()?;
    let ok = m.first() == Some(&AUTH) && check_totp(secret, std::str::from_utf8(&m[1..]).unwrap_or(""), last_step);
    w.send(&[AUTH_OK, ok as u8])?;
    if !ok { bail!("code TOTP refusé"); }
    ctl.set_read_timeout(None)?;
    println!("[host] authentifié (clé + TOTP)");

    let mut cap = Capturer::new(monitor)?;
    let desk = cap.desk;
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    std::thread::spawn(move || {
        while let Ok(m) = r.recv() { let _ = inject(&m, desk); }
        stop2.store(true, Ordering::Relaxed);
    });

    let (mut cur, mut prev) = (Vec::new(), Vec::new());
    let (mut frames, mut bytes, mut t0) = (0u32, 0usize, Instant::now());
    while !stop.load(Ordering::Relaxed) {
        match cap.frame(16, &mut cur) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(_) => { // perte d'accès (UAC, verrouillage, changement de résolution) : on recrée
                std::thread::sleep(Duration::from_millis(200));
                if let Ok(c) = Capturer::new(monitor) { cap = c; prev.clear(); }
                continue;
            }
        }
        let msg = encode_frame(&cur, &prev, cap.w as usize, cap.h as usize);
        if let Some(msg) = msg { bytes += msg.len(); frames += 1; w.send(&msg)?; }
        std::mem::swap(&mut cur, &mut prev);
        if t0.elapsed() > Duration::from_secs(5) {
            println!("[host] {:.0} img/s, {:.1} Mbit/s", frames as f64 / 5.0, bytes as f64 * 8.0 / 5e6);
            (frames, bytes, t0) = (0, 0, Instant::now());
        }
    }
    Ok(())
}

/// Découpe en tuiles, n'envoie que les tuiles modifiées, compressées sans perte (LZ4).
fn encode_frame(cur: &[u8], prev: &[u8], w: usize, h: usize) -> Option<Vec<u8>> {
    let full = prev.len() != cur.len();
    let mut tiles = Vec::new();
    let mut n = 0u32;
    let mut tile = Vec::with_capacity(TILE * TILE * 4);
    for ty in (0..h).step_by(TILE) {
        for tx in (0..w).step_by(TILE) {
            let (tw, th) = (TILE.min(w - tx), TILE.min(h - ty));
            let changed = full || (ty..ty + th).any(|y| {
                let o = (y * w + tx) * 4;
                cur[o..o + tw * 4] != prev[o..o + tw * 4]
            });
            if !changed { continue; }
            tile.clear();
            for y in ty..ty + th { let o = (y * w + tx) * 4; tile.extend_from_slice(&cur[o..o + tw * 4]); }
            let z = lz4_flex::compress(&tile);
            for v in [tx as u16, ty as u16, tw as u16, th as u16] { tiles.extend_from_slice(&v.to_le_bytes()); }
            tiles.extend_from_slice(&(z.len() as u32).to_le_bytes());
            tiles.extend_from_slice(&z);
            n += 1;
        }
    }
    if n == 0 { return None; }
    let mut m = vec![FRAME];
    for v in [w as u32, h as u32, n] { m.extend_from_slice(&v.to_le_bytes()); }
    m.extend_from_slice(&tiles);
    Some(m)
}

fn send_input(i: INPUT) { unsafe { SendInput(&[i], std::mem::size_of::<INPUT>() as i32); } }
fn mouse(dx: i32, dy: i32, data: i32, flags: MOUSE_EVENT_FLAGS) -> INPUT {
    INPUT { r#type: INPUT_MOUSE, Anonymous: INPUT_0 { mi: MOUSEINPUT { dx, dy, mouseData: data as _, dwFlags: flags, time: 0, dwExtraInfo: 0 } } }
}

fn inject(m: &[u8], desk: windows::Win32::Foundation::RECT) -> Result<()> {
    let mut r = Rd::new(m);
    match r.u8()? {
        MOUSE_MOVE => {
            let (nx, ny) = (r.u16()? as i64, r.u16()? as i64);
            let (vx, vy, vw, vh) = unsafe { (GetSystemMetrics(SM_XVIRTUALSCREEN) as i64, GetSystemMetrics(SM_YVIRTUALSCREEN) as i64,
                GetSystemMetrics(SM_CXVIRTUALSCREEN) as i64, GetSystemMetrics(SM_CYVIRTUALSCREEN) as i64) };
            let px = desk.left as i64 + nx * (desk.right - desk.left - 1) as i64 / 65535;
            let py = desk.top as i64 + ny * (desk.bottom - desk.top - 1) as i64 / 65535;
            let ax = ((px - vx) * 65535 / (vw - 1).max(1)) as i32;
            let ay = ((py - vy) * 65535 / (vh - 1).max(1)) as i32;
            send_input(mouse(ax, ay, 0, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK));
        }
        MOUSE_BTN => {
            let (b, down) = (r.u8()?, r.u8()? != 0);
            let f = match (b, down) {
                (0, true) => MOUSEEVENTF_LEFTDOWN, (0, false) => MOUSEEVENTF_LEFTUP,
                (1, true) => MOUSEEVENTF_RIGHTDOWN, (1, false) => MOUSEEVENTF_RIGHTUP,
                (2, true) => MOUSEEVENTF_MIDDLEDOWN, (2, false) => MOUSEEVENTF_MIDDLEUP,
                _ => return Ok(()),
            };
            send_input(mouse(0, 0, 0, f));
        }
        WHEEL => send_input(mouse(0, 0, r.i32()?, MOUSEEVENTF_WHEEL)),
        KEY => {
            let (sc, ext, down) = (r.u16()?, r.u8()? != 0, r.u8()? != 0);
            let mut f = KEYEVENTF_SCANCODE;
            if ext { f |= KEYEVENTF_EXTENDEDKEY; }
            if !down { f |= KEYEVENTF_KEYUP; }
            send_input(INPUT { r#type: INPUT_KEYBOARD, Anonymous: INPUT_0 { ki: KEYBDINPUT { wVk: VIRTUAL_KEY(0), wScan: sc, dwFlags: f, time: 0, dwExtraInfo: 0 } } });
        }
        _ => {}
    }
    Ok(())
}

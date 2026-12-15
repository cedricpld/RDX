//! Viewer (PC maison) : écoute, attend le host, authentifie, affiche en plein écran,
//! capture TOUT le clavier (touche Windows, Alt+Tab…) via un hook bas niveau (sans admin).
//! Ctrl+Alt+Pause : bascule plein écran / fenêtré (comme RDP).
use crate::{config, crypto, proto::*};
use anyhow::{bail, Result};
use std::net::TcpListener;
use std::num::NonZeroU32;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{VK_CANCEL, VK_CONTROL, VK_LCONTROL, VK_LMENU, VK_MENU, VK_PAUSE, VK_RCONTROL, VK_RMENU};
use windows::Win32::UI::WindowsAndMessaging::*;
use winit::application::ApplicationHandler;
use winit::event::{ElementState, MouseButton, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, EventLoop, EventLoopProxy};
use winit::window::{Fullscreen, Window, WindowId};

#[derive(Default)]
struct FrameBuf { w: usize, h: usize, px: Vec<u32> }
enum UserEv { Frame, Toggle, Closed }

static HWND_VAL: AtomicIsize = AtomicIsize::new(0);
static CTRL: AtomicBool = AtomicBool::new(false);
static ALT: AtomicBool = AtomicBool::new(false);
static TX: OnceLock<Sender<Vec<u8>>> = OnceLock::new();
static PROXY: OnceLock<Mutex<EventLoopProxy<UserEv>>> = OnceLock::new();

pub fn run(windowed: bool) -> Result<()> {
    let c = config::load();
    let port: u16 = c.get("listen_port").and_then(|p| p.parse().ok()).unwrap_or(47800);
    let host_pub = hex::decode(config::get(&c, "host_key")?)?;
    let my_priv = config::load_secret("identity.key")?;

    let mut code = String::new();
    println!("Code 2FA (application d'authentification) : ");
    std::io::stdin().read_line(&mut code)?;
    let code = code.trim().to_string();

    let l = TcpListener::bind(("0.0.0.0", port))?;
    println!("[viewer] en écoute sur le port {port}, en attente du PC école…");
    let (s, addr) = l.accept()?;
    drop(l); // plus aucun port ouvert après la connexion
    println!("[viewer] connexion de {addr}");
    s.set_nodelay(true)?;
    let (mut w, mut r) = crypto::handshake_initiator(s, &my_priv, &host_pub)?;
    let mut m = vec![AUTH];
    m.extend_from_slice(code.as_bytes());
    w.send(&m)?;
    if r.recv()? != [AUTH_OK, 1] { bail!("2FA refusée par le host"); }
    println!("[viewer] authentifié. Ctrl+Alt+Pause = plein écran on/off.");

    let el = EventLoop::<UserEv>::with_user_event().build()?;
    let proxy = el.create_proxy();
    let _ = PROXY.set(Mutex::new(el.create_proxy()));
    let frame = Arc::new(Mutex::new(FrameBuf::default()));
    let (tx, rx) = channel::<Vec<u8>>();
    let _ = TX.set(tx.clone());

    std::thread::spawn(move || { while let Ok(m) = rx.recv() { if w.send(&m).is_err() { break; } } });
    let f2 = frame.clone();
    std::thread::spawn(move || {
        while let Ok(m) = r.recv() {
            if m.first() == Some(&FRAME) && apply_frame(&m, &f2).is_ok() { let _ = proxy.send_event(UserEv::Frame); }
        }
        let _ = proxy.send_event(UserEv::Closed);
    });

    let mut app = App { window: None, surface: None, frame, tx, fullscreen: !windowed, view: (0, 0, 1, 1) };
    el.run_app(&mut app)?;
    Ok(())
}

fn apply_frame(m: &[u8], fb: &Mutex<FrameBuf>) -> Result<()> {
    let mut r = Rd::new(&m[1..]);
    let (w, h, n) = (r.u32()? as usize, r.u32()? as usize, r.u32()?);
    let mut fb = fb.lock().unwrap();
    if fb.w != w || fb.h != h { *fb = FrameBuf { w, h, px: vec![0; w * h] }; }
    for _ in 0..n {
        let (x, y, tw, th) = (r.u16()? as usize, r.u16()? as usize, r.u16()? as usize, r.u16()? as usize);
        let len = r.u32()? as usize;
        if x + tw > w || y + th > h { bail!("tuile hors cadre"); }
        let raw = lz4_flex::decompress(r.bytes(len)?, tw * th * 4)?;
        for row in 0..th {
            let dst = (y + row) * w + x;
            for col in 0..tw {
                let o = (row * tw + col) * 4;
                fb.px[dst + col] = u32::from_le_bytes([raw[o], raw[o + 1], raw[o + 2], 0]);
            }
        }
    }
    Ok(())
}

struct App {
    window: Option<Rc<Window>>,
    surface: Option<softbuffer::Surface<Rc<Window>, Rc<Window>>>,
    frame: Arc<Mutex<FrameBuf>>,
    tx: Sender<Vec<u8>>,
    fullscreen: bool,
    view: (i32, i32, i32, i32),
}

impl ApplicationHandler<UserEv> for App {
    fn resumed(&mut self, el: &ActiveEventLoop) {
        let mut a = Window::default_attributes().with_title("RDX");
        if self.fullscreen { a = a.with_fullscreen(Some(Fullscreen::Borderless(None))); }
        let win = Rc::new(el.create_window(a).unwrap());
        if let Ok(raw_window_handle::RawWindowHandle::Win32(h)) = raw_window_handle::HasWindowHandle::window_handle(&*win).map(|h| h.as_raw()) {
            HWND_VAL.store(h.hwnd.get(), Ordering::Relaxed);
        }
        let ctx = softbuffer::Context::new(win.clone()).unwrap();
        self.surface = Some(softbuffer::Surface::new(&ctx, win.clone()).unwrap());
        unsafe { let _ = SetWindowsHookExW(WH_KEYBOARD_LL, Some(kb_proc), GetModuleHandleW(None).unwrap(), 0); }
        self.window = Some(win);
    }

    fn user_event(&mut self, el: &ActiveEventLoop, e: UserEv) {
        let Some(win) = &self.window else { return };
        match e {
            UserEv::Frame => win.request_redraw(),
            UserEv::Toggle => {
                self.fullscreen = !self.fullscreen;
                win.set_fullscreen(self.fullscreen.then_some(Fullscreen::Borderless(None)));
            }
            UserEv::Closed => { println!("[viewer] connexion perdue"); el.exit(); }
        }
    }

    fn window_event(&mut self, el: &ActiveEventLoop, _: WindowId, ev: WindowEvent) {
        match ev {
            WindowEvent::CloseRequested => el.exit(),
            WindowEvent::RedrawRequested => self.draw(),
            WindowEvent::CursorMoved { position, .. } => {
                let (ox, oy, vw, vh) = self.view;
                let nx = (((position.x as i32 - ox) as f64 / vw as f64).clamp(0.0, 1.0) * 65535.0) as u16;
                let ny = (((position.y as i32 - oy) as f64 / vh as f64).clamp(0.0, 1.0) * 65535.0) as u16;
                let mut m = vec![MOUSE_MOVE];
                m.extend_from_slice(&nx.to_le_bytes());
                m.extend_from_slice(&ny.to_le_bytes());
                let _ = self.tx.send(m);
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let b = match button { MouseButton::Left => 0, MouseButton::Right => 1, MouseButton::Middle => 2, _ => return };
                let _ = self.tx.send(vec![MOUSE_BTN, b, (state == ElementState::Pressed) as u8]);
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let d = match delta { MouseScrollDelta::LineDelta(_, y) => (y * 120.0) as i32, MouseScrollDelta::PixelDelta(p) => p.y as i32 };
                let mut m = vec![WHEEL];
                m.extend_from_slice(&d.to_le_bytes());
                let _ = self.tx.send(m);
            }
            _ => {}
        }
    }
}

impl App {
    fn draw(&mut self) {
        let (Some(win), Some(surf)) = (&self.window, &mut self.surface) else { return };
        let sz = win.inner_size();
        let (Some(ww), Some(wh)) = (NonZeroU32::new(sz.width), NonZeroU32::new(sz.height)) else { return };
        let _ = surf.resize(ww, wh);
        let Ok(mut buf) = surf.buffer_mut() else { return };
        let fb = self.frame.lock().unwrap();
        let (ww, wh) = (sz.width as usize, sz.height as usize);
        buf.fill(0);
        if fb.w > 0 {
            // ajustement en conservant le ratio (1:1 si même résolution => aucune perte)
            let s = (ww as f64 / fb.w as f64).min(wh as f64 / fb.h as f64);
            let (vw, vh) = (((fb.w as f64 * s) as usize).max(1), ((fb.h as f64 * s) as usize).max(1));
            let (ox, oy) = ((ww - vw) / 2, (wh - vh) / 2);
            self.view = (ox as i32, oy as i32, vw as i32, vh as i32);
            let xmap: Vec<usize> = (0..vw).map(|x| x * fb.w / vw).collect();
            for y in 0..vh {
                let sy = y * fb.h / vh;
                let src = &fb.px[sy * fb.w..(sy + 1) * fb.w];
                let dst = &mut buf[(oy + y) * ww + ox..(oy + y) * ww + ox + vw];
                for (d, &sx) in dst.iter_mut().zip(&xmap) { *d = src[sx]; }
            }
        }
        drop(fb);
        let _ = buf.present();
    }
}

unsafe extern "system" fn kb_proc(code: i32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        let k = &*(lp.0 as *const KBDLLHOOKSTRUCT);
        let hwnd = HWND_VAL.load(Ordering::Relaxed);
        let injected = (k.flags.0 & LLKHF_INJECTED.0) != 0;
        if hwnd != 0 && GetForegroundWindow().0 as isize == hwnd && !injected {
            let up = (k.flags.0 & LLKHF_UP.0) != 0;
            let ext = (k.flags.0 & LLKHF_EXTENDED.0) != 0;
            let vk = k.vkCode as u16;
            if [VK_CONTROL.0, VK_LCONTROL.0, VK_RCONTROL.0].contains(&vk) { CTRL.store(!up, Ordering::Relaxed); }
            if [VK_MENU.0, VK_LMENU.0, VK_RMENU.0].contains(&vk) { ALT.store(!up, Ordering::Relaxed); }
            if (vk == VK_CANCEL.0 || vk == VK_PAUSE.0) && CTRL.load(Ordering::Relaxed) && ALT.load(Ordering::Relaxed) {
                if !up { if let Some(p) = PROXY.get() { let _ = p.lock().unwrap().send_event(UserEv::Toggle); } }
                return LRESULT(1);
            }
            if let Some(tx) = TX.get() {
                let mut m = vec![KEY];
                m.extend_from_slice(&(k.scanCode as u16).to_le_bytes());
                m.push(ext as u8);
                m.push(!up as u8);
                let _ = tx.send(m);
            }
            return LRESULT(1); // avalé localement : Win, Alt+Tab… partent au PC distant
        }
    }
    CallNextHookEx(None, code, wp, lp)
}

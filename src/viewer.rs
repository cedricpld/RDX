//! Session Viewer P2P :
//!   1. Capture clavier double-couche inratable :
//!      - Couche 1 : Thread Win32 dédié exclusivement à `WH_KEYBOARD_LL` + `GetMessageW`
//!        (ne subit jamais le timeout 300 ms d'OpenGL/UI -> capture `Alt+Tab`, `Win`, raccourcis, texte).
//!      - Couche 2 : Sous-classement `WndProc` (`WM_KEYDOWN` / `WM_SYSKEYDOWN`) sur le `HWND` RDX
//!        en secours automatique si un antivirus/anti-cheat bloque les hooks globaux.
//!   2. Synchronisation bidirectionnelle du presse-papiers (Texte, Images, Fichiers légers <= 10 Mo).
//!   3. Décodage vidéo parallèle (`rayon` + SIMD).
use crate::{
    clipboard::ClipboardSync,
    codec::decode_frame_parallel,
    config,
    net::{self, P2pSender},
    proto::*,
    tray,
};
use anyhow::{bail, Result};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{
    GetCurrentProcessId, GetCurrentThread, GetCurrentThreadId, SetThreadPriority,
    THREAD_PRIORITY_HIGHEST,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    VK_CANCEL, VK_CONTROL, VK_D, VK_F11, VK_HOME, VK_LCONTROL, VK_LMENU, VK_LWIN, VK_MENU,
    VK_PAUSE, VK_RCONTROL, VK_RMENU, VK_RWIN, VK_TAB, RegisterHotKey, UnregisterHotKey, MOD_ALT,
    MOD_SHIFT,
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
    pub remote_hostname: Arc<Mutex<String>>,
    pub clipboard_enabled: Arc<AtomicBool>,
    pub remote_cursor_shape: Arc<AtomicU8>,
    pub alttab_osd: Arc<Mutex<Option<(usize, Vec<String>)>>>,
    pub fps: Arc<AtomicU32>,
    stop_clip: Arc<AtomicBool>,
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.stop_clip.store(true, Ordering::Relaxed);
        set_session_keyboard(false, true, None);
        self.sender.close();
    }
}

static MY_PID: AtomicU32 = AtomicU32::new(0);
static SESSION_ACTIVE: AtomicBool = AtomicBool::new(false);
static CAPTURE_SYS_KEYS: AtomicBool = AtomicBool::new(true);
static TOGGLE_FS_REQ: AtomicBool = AtomicBool::new(false);
static CTRL_DOWN: AtomicBool = AtomicBool::new(false);
static ALT_DOWN: AtomicBool = AtomicBool::new(false);
static WIN_DOWN: AtomicBool = AtomicBool::new(false);
static HOOK_ACTIVE: AtomicBool = AtomicBool::new(false);
static HOOK_HITS: AtomicU32 = AtomicU32::new(0);
static HOOK_SWALLOWED: AtomicU32 = AtomicU32::new(0);
static WND_HITS: AtomicU32 = AtomicU32::new(0);
static HOOK_DIAG: AtomicU32 = AtomicU32::new(0);
static LAST_FG_PID: AtomicU32 = AtomicU32::new(0);
static DEV_MODE: AtomicBool = AtomicBool::new(false);
static RECENT_EVENTS: OnceLock<Mutex<std::collections::VecDeque<String>>> = OnceLock::new();
static LOG_QUEUE: OnceLock<mpsc::SyncSender<String>> = OnceLock::new();

pub fn set_dev_mode(enabled: bool) {
    DEV_MODE.store(enabled, Ordering::Relaxed);
}

pub fn recent_debug_events() -> Vec<String> {
    RECENT_EVENTS
        .get()
        .and_then(|m| m.lock().ok())
        .map(|q| q.iter().cloned().collect())
        .unwrap_or_default()
}

pub fn debug_log_path() -> std::path::PathBuf {
    config::dir().join("debug.log")
}

fn push_dev_event(line: String) {
    if !DEV_MODE.load(Ordering::Relaxed) {
        return;
    }
    if let Some(q) = LOG_QUEUE.get() {
        let _ = q.try_send(line);
    }
}

/// Relâche les modificateurs locaux (Alt, Ctrl, Win) si Windows les croit encore enfoncés
/// (empêche le bug d'Alt bloqué virtuellement sur le PC local après perte de focus / fin de session).
pub fn release_local_modifiers() {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT,
        KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, VIRTUAL_KEY,
    };
    let mods: &[(u16, u16, bool)] = &[
        (VK_LMENU.0, 0x38, false),
        (VK_RMENU.0, 0x38, true),
        (VK_LCONTROL.0, 0x1D, false),
        (VK_RCONTROL.0, 0x1D, true),
        (VK_LWIN.0, 0x5B, true),
        (VK_RWIN.0, 0x5C, true),
    ];
    let mut to_release = Vec::new();
    for &(vk, sc, ext) in mods {
        let state = unsafe { GetAsyncKeyState(vk as i32) };
        if (state as u16 & 0x8000) != 0 {
            let mut flags = KEYEVENTF_KEYUP;
            if ext {
                flags |= KEYEVENTF_EXTENDEDKEY;
            }
            to_release.push(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(vk),
                        wScan: sc,
                        dwFlags: flags,
                        time: 0,
                        dwExtraInfo: RDX_INJECTED_TAG,
                    },
                },
            });
        }
    }
    if !to_release.is_empty() {
        unsafe {
            SendInput(&to_release, std::mem::size_of::<INPUT>() as i32);
        }
    }
}
static HOOK_TID: AtomicU32 = AtomicU32::new(0);
static KEY_SENDER: OnceLock<Mutex<Option<P2pSender>>> = OnceLock::new();
static KEY_QUEUE: OnceLock<mpsc::SyncSender<KeyEvent>> = OnceLock::new();
static HOOK_THREAD_STARTED: AtomicBool = AtomicBool::new(false);
static SUBCLASSED_HWND: AtomicIsize = AtomicIsize::new(0);
static ORIG_WNDPROC: AtomicIsize = AtomicIsize::new(0);
static MAIN_HOOK: AtomicIsize = AtomicIsize::new(0);

const WM_RDX_REHOOK: u32 = WM_APP + 11;
const WM_RDX_UNHOOK: u32 = WM_APP + 12;
const WM_RDX_GRAB_ON: u32 = WM_APP + 13;
const WM_RDX_GRAB_OFF: u32 = WM_APP + 14;
static GRAB_STATE: AtomicBool = AtomicBool::new(false);
static WINDOW_FOCUSED: AtomicBool = AtomicBool::new(false);
static FULLSCREEN_ACTIVE: AtomicBool = AtomicBool::new(false);
static FORCE_MINE: AtomicBool = AtomicBool::new(false);
static ALT_CHORD: AtomicBool = AtomicBool::new(false);

/// Appelé à chaque frame : met à jour l'état focus utilisé par le hook clavier
/// et replace notre hook `WH_KEYBOARD_LL` tout en haut de la chaîne Windows à chaque prise de focus.
pub fn set_window_focused(focused: bool, fullscreen: bool) {
    let _prev = WINDOW_FOCUSED.swap(focused, Ordering::Relaxed);
    FULLSCREEN_ACTIVE.store(fullscreen, Ordering::Relaxed);
    let _ = GRAB_STATE.swap(false, Ordering::Relaxed);
}

/// Force le focus Win32 sur la fenêtre RDX (utile après passage en plein écran).
pub fn focus_main_window() {
    let hwnd = SUBCLASSED_HWND.load(Ordering::Relaxed);
    if hwnd != 0 {
        unsafe {
            let _ = SetForegroundWindow(HWND(hwnd as *mut _));
        }
    }
}

#[derive(Clone, Copy)]
struct KeyEvent {
    vk: u16,
    sc: u16,
    ext: bool,
    down: bool,
}

/// Position physique exacte du curseur dans l'espace virtuel multi-écrans (supporte X/Y négatifs).
pub fn cursor_screen_pos_px() -> Option<(i32, i32)> {
    let mut pt = POINT::default();
    unsafe {
        if GetCursorPos(&mut pt).is_ok() {
            Some((pt.x, pt.y))
        } else {
            None
        }
    }
}

pub fn hook_stats() -> (bool, u32, u32, u32, bool, u32, u32, u32) {
    (
        HOOK_ACTIVE.load(Ordering::Relaxed),
        HOOK_HITS.load(Ordering::Relaxed),
        HOOK_SWALLOWED.load(Ordering::Relaxed),
        HOOK_DIAG.load(Ordering::Relaxed),
        WINDOW_FOCUSED.load(Ordering::Relaxed),
        LAST_FG_PID.load(Ordering::Relaxed),
        MY_PID.load(Ordering::Relaxed),
        WND_HITS.load(Ordering::Relaxed),
    )
}

#[link(name = "user32")]
extern "system" {
    fn SetWindowLongPtrW(hWnd: *mut core::ffi::c_void, nIndex: i32, dwNewLong: isize) -> isize;
    fn CallWindowProcW(
        lpPrevWndFunc: isize,
        hWnd: *mut core::ffi::c_void,
        Msg: u32,
        wParam: usize,
        lParam: isize,
    ) -> isize;
}

const GWLP_WNDPROC_IDX: i32 = -4;
const RDX_INJECTED_TAG: usize = 0x5244_5831;

/// Démarre :
/// 1. Un thread forwarder `rdx-kb-tx` qui lit la file lock-free `KEY_QUEUE` et envoie sur le réseau.
/// 2. Un thread Win32 `rdx-kb-hook` (`THREAD_PRIORITY_HIGHEST` + `GetMessageW` pur) qui installe
///    un `WH_KEYBOARD_LL` tout neuf au début de chaque session (et le libère proprement en fin de session).
///    Ainsi, le hook n'est JAMAIS invalidé par une mise en veille / UAC / timeout OpenGL, et se trouve
///    toujours en tête de la chaîne Windows 11 pour intercepter `Alt+Tab`, `Win`, `Win+Shift+S`, etc.
pub fn start_keyboard_subsystem() {
    let pid = unsafe { GetCurrentProcessId() };
    MY_PID.store(pid, Ordering::Relaxed);
    if !HOOK_THREAD_STARTED.swap(true, Ordering::Relaxed) {
        let (tx, rx) = mpsc::sync_channel::<KeyEvent>(512);
        let _ = KEY_QUEUE.set(tx);
        let _ = RECENT_EVENTS.set(Mutex::new(std::collections::VecDeque::with_capacity(8)));

        // Thread logger asynchrone (0 I/O dans kb_hook_proc)
        let (ltx, lrx) = mpsc::sync_channel::<String>(256);
        let _ = LOG_QUEUE.set(ltx);
        std::thread::Builder::new()
            .name("rdx-dev-log".into())
            .spawn(move || {
                use std::io::Write;
                let path = debug_log_path();
                let mut file = std::fs::File::create(&path).ok();
                while let Ok(line) = lrx.recv() {
                    if let Some(m) = RECENT_EVENTS.get() {
                        if let Ok(mut q) = m.lock() {
                            if q.len() >= 6 {
                                q.pop_front();
                            }
                            q.push_back(line.clone());
                        }
                    }
                    if let Some(ref mut f) = file {
                        let _ = writeln!(f, "{line}");
                        let _ = f.flush();
                    }
                }
            })
            .ok();

        // Thread forwarder réseau (seul endroit qui touche au Mutex `KEY_SENDER`)
        std::thread::Builder::new()
            .name("rdx-kb-tx".into())
            .spawn(move || {
                while let Ok(ev) = rx.recv() {
                    if let Some(slot) = KEY_SENDER.get() {
                        if let Ok(guard) = slot.lock() {
                            if let Some(ref sender) = *guard {
                                let mut m = Vec::with_capacity(7);
                                m.push(KEY);
                                m.extend_from_slice(&ev.vk.to_le_bytes());
                                m.extend_from_slice(&ev.sc.to_le_bytes());
                                m.push(ev.ext as u8);
                                m.push(ev.down as u8);
                                let _ = sender.send_ctrl(m);
                            }
                        }
                    }
                }
            })
            .expect("thread forwarder clavier");

        std::thread::Builder::new()
            .name("rdx-kb-hook".into())
            .spawn(move || unsafe {
                let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
                // Force la création de la file de messages Win32 avant de publier HOOK_TID
                let mut msg = MSG::default();
                let _ = PeekMessageW(&mut msg, None, WM_USER, WM_USER, PM_NOREMOVE);
                HOOK_TID.store(GetCurrentThreadId(), Ordering::Release);

                let mut current_hook: Option<HHOOK> = None;
                let install_hook = |cur: &mut Option<HHOOK>| {
                    if let Some(h) = cur.take() {
                        let _ = UnhookWindowsHookEx(h);
                    }
                    let hmod = GetModuleHandleW(None).unwrap_or_default();
                    let res = SetWindowsHookExW(WH_KEYBOARD_LL, Some(kb_hook_proc), hmod, 0)
                        .or_else(|_| SetWindowsHookExW(WH_KEYBOARD_LL, Some(kb_hook_proc), None, 0));
                    match res {
                        Ok(h) => {
                            *cur = Some(h);
                            HOOK_ACTIVE.store(true, Ordering::Relaxed);
                            push_dev_event("HOOK_INSTALL ok=1".into());
                        }
                        Err(e) => {
                            HOOK_ACTIVE.store(false, Ordering::Relaxed);
                            push_dev_event(format!("HOOK_INSTALL ok=0 err={e:?}"));
                        }
                    }
                };

                // Si une session était déjà demandée avant la fin du démarrage du thread
                if SESSION_ACTIVE.load(Ordering::Relaxed) {
                    install_hook(&mut current_hook);
                }

                while GetMessageW(&mut msg, None, 0, 0).into() {
                    match msg.message {
                        WM_RDX_REHOOK => {
                            install_hook(&mut current_hook);
                        }
                        WM_RDX_UNHOOK => {
                            if let Some(h) = current_hook.take() {
                                let _ = UnhookWindowsHookEx(h);
                            }
                            HOOK_ACTIVE.store(false, Ordering::Relaxed);
                            for id in 1..=3 {
                                let _ = UnregisterHotKey(None, id);
                            }
                        }
                        WM_RDX_GRAB_ON => {
                            let _ = RegisterHotKey(None, 1, MOD_ALT, VK_TAB.0 as u32);
                            let _ = RegisterHotKey(None, 2, MOD_ALT | MOD_SHIFT, VK_TAB.0 as u32);
                            let _ = RegisterHotKey(None, 3, MOD_ALT, 0x1B);
                        }
                        WM_RDX_GRAB_OFF => {
                            for id in 1..=3 {
                                let _ = UnregisterHotKey(None, id);
                            }
                        }
                        WM_HOTKEY => {
                            // Alt (et Shift) ont déjà été transmis : on envoie Tab / Échap au distant.
                            let (vk, sc) = if msg.wParam.0 == 3 { (0x1Bu16, 0x01u16) } else { (VK_TAB.0, 0x0Fu16) };
                            if let Some(q) = KEY_QUEUE.get() {
                                let _ = q.try_send(KeyEvent { vk: VK_LMENU.0, sc: 0x38, ext: false, down: true });
                                let _ = q.try_send(KeyEvent { vk, sc, ext: false, down: true });
                                let _ = q.try_send(KeyEvent { vk, sc, ext: false, down: false });
                            }
                            HOOK_SWALLOWED.fetch_add(1, Ordering::Relaxed);
                        }
                        _ => {
                            let _ = TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                    }
                }
            })
            .expect("thread hook clavier");
    }
}

unsafe fn install_main_hook() {
    let prev = MAIN_HOOK.swap(0, Ordering::Relaxed);
    if prev != 0 {
        let _ = UnhookWindowsHookEx(HHOOK(prev as *mut _));
    }
    let hmod = GetModuleHandleW(None).unwrap_or_default();
    let res = SetWindowsHookExW(WH_KEYBOARD_LL, Some(kb_hook_proc), hmod, 0)
        .or_else(|_| SetWindowsHookExW(WH_KEYBOARD_LL, Some(kb_hook_proc), None, 0));
    match res {
        Ok(h) => {
            MAIN_HOOK.store(h.0 as isize, Ordering::Relaxed);
            HOOK_ACTIVE.store(true, Ordering::Relaxed);
            push_dev_event(format!("HOOK_INSTALL_MAIN ok=1 tid={}", GetCurrentThreadId()));
        }
        Err(e) => {
            HOOK_ACTIVE.store(false, Ordering::Relaxed);
            push_dev_event(format!("HOOK_INSTALL_MAIN ok=0 err={e:?}"));
        }
    }
}

unsafe fn uninstall_main_hook() {
    let prev = MAIN_HOOK.swap(0, Ordering::Relaxed);
    if prev != 0 {
        let _ = UnhookWindowsHookEx(HHOOK(prev as *mut _));
    }
    HOOK_ACTIVE.store(false, Ordering::Relaxed);
}

#[allow(dead_code)]
fn post_hook_cmd(msg: u32) {
    let hwnd = SUBCLASSED_HWND.load(Ordering::Relaxed);
    if hwnd != 0 {
        unsafe {
            let _ = PostMessageW(HWND(hwnd as *mut _), msg, WPARAM(0), LPARAM(0));
        }
        return;
    }
    let tid = HOOK_TID.load(Ordering::Acquire);
    if tid != 0 {
        unsafe {
            let _ = PostThreadMessageW(tid, msg, WPARAM(0), LPARAM(0));
        }
    }
}

/// Enregistre le `HWND` principal (pour le Tray) et installe la sous-classe `WndProc` de secours
/// au cas où un anti-cheat local bloquerait `WH_KEYBOARD_LL`.
pub fn attach_window_hwnd(hwnd_val: isize) {
    if hwnd_val == 0 {
        return;
    }
    tray::register_main_hwnd(hwnd_val);
    let prev_hwnd = SUBCLASSED_HWND.load(Ordering::Relaxed);
    if prev_hwnd != hwnd_val {
        unsafe {
            let old_proc = SetWindowLongPtrW(
                hwnd_val as *mut _,
                GWLP_WNDPROC_IDX,
                subclass_wnd_proc as *const () as usize as isize,
            );
            if old_proc != 0 {
                ORIG_WNDPROC.store(old_proc, Ordering::Relaxed);
                SUBCLASSED_HWND.store(hwnd_val, Ordering::Relaxed);
                push_dev_event(format!("HWND_ATTACH hwnd=0x{hwnd_val:X}"));
            }
        }
    }
}

pub fn sync_foreground_hwnd() {
    unsafe {
        let fg = GetForegroundWindow();
        if !fg.0.is_null() {
            let mut pid = 0u32;
            GetWindowThreadProcessId(fg, Some(&mut pid));
            if pid != 0 && pid == MY_PID.load(Ordering::Relaxed) {
                attach_window_hwnd(fg.0 as isize);
            }
        }
    }
}

static HELPER_PARENT_PID: AtomicU32 = AtomicU32::new(0);
static HELPER_TX: OnceLock<mpsc::SyncSender<[u8; 6]>> = OnceLock::new();
static HELPER_CHILD: OnceLock<Mutex<Option<(std::process::Child, std::process::ChildStdin)>>> =
    OnceLock::new();

/// Processus enfant dédié `remdx.exe --kb-hook <parent_pid> <cap_sys>` :
/// isole `WH_KEYBOARD_LL` hors du processus `eframe`/`winit`/OpenGL afin que Windows appelle
/// toujours le hook lorsque la fenêtre RemDX est au premier plan (`fg_pid == parent_pid != hook_pid`).
pub fn run_kb_hook_helper(parent_pid: u32, cap_sys: bool) {
    use std::io::{Read, Write};
    HELPER_PARENT_PID.store(parent_pid, Ordering::Relaxed);
    CAPTURE_SYS_KEYS.store(cap_sys, Ordering::Relaxed);

    let (tx, rx) = mpsc::sync_channel::<[u8; 6]>(512);
    let _ = HELPER_TX.set(tx);

    // Thread writer stdout (0 I/O dans helper_kb_hook_proc)
    std::thread::spawn(move || {
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        while let Ok(pkt) = rx.recv() {
            if out.write_all(&pkt).is_err() || out.flush().is_err() {
                break;
            }
        }
    });

    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
        let mut msg = MSG::default();
        let _ = PeekMessageW(&mut msg, None, WM_USER, WM_USER, PM_NOREMOVE);
        let hook_tid = GetCurrentThreadId();

        // Thread contrôle stdin : met à jour cap_sys ou quitte proprement dès la fin du parent (EOF)
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin();
            let mut buf = [0u8; 1];
            loop {
                match stdin.read(&mut buf) {
                    Ok(1) => match buf[0] {
                        b'1' => CAPTURE_SYS_KEYS.store(true, Ordering::Relaxed),
                        b'0' => CAPTURE_SYS_KEYS.store(false, Ordering::Relaxed),
                        _ => {}
                    },
                    _ => {
                        let _ = PostThreadMessageW(hook_tid, WM_QUIT, WPARAM(0), LPARAM(0));
                        break;
                    }
                }
            }
        });

        let hmod = GetModuleHandleW(None).unwrap_or_default();
        let hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(helper_kb_hook_proc), hmod, 0)
            .or_else(|_| SetWindowsHookExW(WH_KEYBOARD_LL, Some(helper_kb_hook_proc), None, 0));
        if let Ok(h) = hook {
            while GetMessageW(&mut msg, None, 0, 0).into() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            let _ = UnhookWindowsHookEx(h);
        }
    }
}

unsafe extern "system" fn helper_kb_hook_proc(code: i32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if code != HC_ACTION as i32 {
        return CallNextHookEx(None, code, wp, lp);
    }
    let k = &*(lp.0 as *const KBDLLHOOKSTRUCT);
    if k.dwExtraInfo == RDX_INJECTED_TAG {
        return CallNextHookEx(None, code, wp, lp);
    }
    let fg = GetForegroundWindow();
    let mut fg_pid = 0u32;
    if !fg.0.is_null() {
        GetWindowThreadProcessId(fg, Some(&mut fg_pid));
    }
    let parent_pid = HELPER_PARENT_PID.load(Ordering::Relaxed);
    if fg_pid == 0 || fg_pid != parent_pid {
        return CallNextHookEx(None, code, wp, lp);
    }

    let up = (k.flags.0 & LLKHF_UP.0) != 0
        || wp.0 as u32 == WM_KEYUP
        || wp.0 as u32 == WM_SYSKEYUP;
    let ext = (k.flags.0 & LLKHF_EXTENDED.0) != 0;
    if (k.flags.0 & LLKHF_ALTDOWN.0) != 0 {
        ALT_DOWN.store(true, Ordering::Relaxed);
    }
    let vk = (k.vkCode & 0xFFFF) as u16;
    let sc = (k.scanCode & 0xFF) as u16;
    let down = !up;

    if [VK_CONTROL.0, VK_LCONTROL.0, VK_RCONTROL.0].contains(&vk) {
        CTRL_DOWN.store(down, Ordering::Relaxed);
    }
    if [VK_MENU.0, VK_LMENU.0, VK_RMENU.0].contains(&vk) {
        ALT_DOWN.store(down, Ordering::Relaxed);
    }
    if vk == VK_LWIN.0 || vk == VK_RWIN.0 {
        WIN_DOWN.store(down, Ordering::Relaxed);
    }

    let is_fs_combo = (vk == VK_CANCEL.0 || vk == VK_PAUSE.0 || vk == VK_HOME.0 || vk == VK_F11.0)
        && CTRL_DOWN.load(Ordering::Relaxed)
        && ALT_DOWN.load(Ordering::Relaxed);
    if is_fs_combo {
        if down {
            if let Some(tx) = HELPER_TX.get() {
                let _ = tx.try_send([0xFF, 0xFF, 0, 0, 0, 1]);
            }
        }
        return LRESULT(1);
    }

    if !CAPTURE_SYS_KEYS.load(Ordering::Relaxed) && is_system_shortcut(vk) {
        return CallNextHookEx(None, code, wp, lp);
    }

    if let Some(tx) = HELPER_TX.get() {
        let vk_b = vk.to_le_bytes();
        let sc_b = sc.to_le_bytes();
        let _ = tx.try_send([vk_b[0], vk_b[1], sc_b[0], sc_b[1], ext as u8, down as u8]);
        return LRESULT(1);
    }
    CallNextHookEx(None, code, wp, lp)
}

fn start_helper_process(cap_sys: bool) {
    use std::io::{Read, Write};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let slot = HELPER_CHILD.get_or_init(|| Mutex::new(None));
    let mut guard = slot.lock().unwrap();
    if let Some((_, ref mut stdin)) = *guard {
        let b = if cap_sys { b'1' } else { b'0' };
        if stdin.write_all(&[b]).is_ok() && stdin.flush().is_ok() {
            return;
        }
    }
    *guard = None;

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return,
    };
    let pid = MY_PID.load(Ordering::Relaxed);
    let mut child = match Command::new(exe)
        .args(["--kb-hook", &pid.to_string(), if cap_sys { "1" } else { "0" }])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            HOOK_ACTIVE.store(false, Ordering::Relaxed);
            push_dev_event(format!("HELPER_SPAWN err={e}"));
            return;
        }
    };
    let helper_pid = child.id();
    let stdin = match child.stdin.take() {
        Some(s) => s,
        None => return,
    };
    let mut stdout = match child.stdout.take() {
        Some(s) => s,
        None => return,
    };
    *guard = Some((child, stdin));
    HOOK_ACTIVE.store(true, Ordering::Relaxed);
    push_dev_event(format!("HELPER_SPAWN ok=1 pid={helper_pid}"));

    std::thread::Builder::new()
        .name("rdx-kb-helper-rx".into())
        .spawn(move || {
            let mut pkt = [0u8; 6];
            while stdout.read_exact(&mut pkt).is_ok() {
                let vk = u16::from_le_bytes([pkt[0], pkt[1]]);
                let sc = u16::from_le_bytes([pkt[2], pkt[3]]);
                let ext = pkt[4] != 0;
                let down = pkt[5] != 0;
                HOOK_HITS.fetch_add(1, Ordering::Relaxed);
                HOOK_SWALLOWED.fetch_add(1, Ordering::Relaxed);
                HOOK_DIAG.store(9, Ordering::Relaxed);
                if vk == 0xFFFF {
                    TOGGLE_FS_REQ.store(true, Ordering::Relaxed);
                    continue;
                }
                if DEV_MODE.load(Ordering::Relaxed) {
                    push_dev_event(format!(
                        "HELPER_SWALLOW vk=0x{vk:02X} {}",
                        if down { "DN" } else { "UP" }
                    ));
                }
                if let Some(q) = KEY_QUEUE.get() {
                    let _ = q.try_send(KeyEvent { vk, sc, ext, down });
                }
            }
            HOOK_ACTIVE.store(false, Ordering::Relaxed);
        })
        .ok();
}

fn stop_helper_process() {
    if let Some(slot) = HELPER_CHILD.get() {
        if let Ok(mut guard) = slot.lock() {
            if let Some((mut child, stdin)) = guard.take() {
                drop(stdin);
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    HOOK_ACTIVE.store(false, Ordering::Relaxed);
}

pub fn set_session_keyboard(session_active: bool, capture_sys_keys: bool, sender: Option<P2pSender>) {
    let slot = KEY_SENDER.get_or_init(|| Mutex::new(None));
    *slot.lock().unwrap() = sender;
    CAPTURE_SYS_KEYS.store(capture_sys_keys, Ordering::Relaxed);
    let _was_active = SESSION_ACTIVE.swap(session_active, Ordering::Relaxed);
    if session_active {
        push_dev_event(format!("SESSION_START cap_sys={}", capture_sys_keys as u8));
        start_helper_process(capture_sys_keys);
    } else {
        push_dev_event("SESSION_END".into());
        stop_helper_process();
        GRAB_STATE.store(false, Ordering::Relaxed);
        WINDOW_FOCUSED.store(false, Ordering::Relaxed);
        FULLSCREEN_ACTIVE.store(false, Ordering::Relaxed);
        ALT_CHORD.store(false, Ordering::Relaxed);
        CTRL_DOWN.store(false, Ordering::Relaxed);
        ALT_DOWN.store(false, Ordering::Relaxed);
        WIN_DOWN.store(false, Ordering::Relaxed);
        release_local_modifiers();
    }
}

#[allow(dead_code)]
pub fn is_ll_hook_active() -> bool {
    HOOK_ACTIVE.load(Ordering::Relaxed)
}

/// Indique si cette touche fait partie d'un raccourci système Windows (qui doit rester local
/// quand `CAPTURE_SYS_KEYS == false`, et partir exclusivement au distant quand `CAPTURE_SYS_KEYS == true`).
fn is_system_shortcut(vk: u16) -> bool {
    let is_win_key = vk == VK_LWIN.0 || vk == VK_RWIN.0;
    let win_held = WIN_DOWN.load(Ordering::Relaxed);
    let alt_held = ALT_DOWN.load(Ordering::Relaxed);
    let ctrl_held = CTRL_DOWN.load(Ordering::Relaxed);
    // Win, Win+*, Alt+Tab, Alt+Espace, Alt+F4, Ctrl+Shift+Echap, Ctrl+C/V/X/etc.
    is_win_key
        || win_held
        || (alt_held && (vk == VK_TAB.0 || vk == 0x20 || vk == 0x73 || vk == 0x1B))
        || (ctrl_held && vk != VK_LCONTROL.0 && vk != VK_RCONTROL.0 && vk != VK_CONTROL.0)
}

pub fn take_fullscreen_hotkey() -> bool {
    TOGGLE_FS_REQ.swap(false, Ordering::Relaxed)
}

fn dispatch_key_event(vk: u16, sc: u16, ext: bool, down: bool) -> bool {
    if [VK_CONTROL.0, VK_LCONTROL.0, VK_RCONTROL.0].contains(&vk) {
        CTRL_DOWN.store(down, Ordering::Relaxed);
    }
    if [VK_MENU.0, VK_LMENU.0, VK_RMENU.0].contains(&vk) {
        ALT_DOWN.store(down, Ordering::Relaxed);
    }
    if vk == VK_LWIN.0 || vk == VK_RWIN.0 {
        WIN_DOWN.store(down, Ordering::Relaxed);
    }

    let is_fs_combo = (vk == VK_CANCEL.0 || vk == VK_PAUSE.0 || vk == VK_HOME.0 || vk == VK_F11.0)
        && CTRL_DOWN.load(Ordering::Relaxed)
        && ALT_DOWN.load(Ordering::Relaxed);
    if is_fs_combo {
        if down {
            TOGGLE_FS_REQ.store(true, Ordering::Relaxed);
        }
        return true; // consommé localement pour basculer le plein écran
    }

    // Quand la capture des raccourcis système est DÉSACTIVÉE :
    // seule la saisie simple (texte, espace, flèches…) part au distant ;
    // les raccourcis système restent 100 % sur le PC local et ne sont JAMAIS envoyés au distant.
    if !CAPTURE_SYS_KEYS.load(Ordering::Relaxed) && is_system_shortcut(vk) {
        return false;
    }

    // Envoi 100 % lock-free (< 1 µs) vers le thread `rdx-kb-tx` : impossible de bloquer `WH_KEYBOARD_LL` !
    if let Some(q) = KEY_QUEUE.get() {
        let _ = q.try_send(KeyEvent { vk, sc, ext, down });
        return true;
    }
    false
}

/// Couche 1 : Hook clavier bas niveau sur thread dédié `THREAD_PRIORITY_HIGHEST` (0 mutex, < 2 µs).
/// Intercepte `Alt+Tab`, `Win`, `Win+Shift+S`, `Ctrl+Shift+Échap`, etc. avant le Shell Windows 11.
unsafe extern "system" fn kb_hook_proc(code: i32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    HOOK_HITS.fetch_add(1, Ordering::Relaxed);
    if code != HC_ACTION as i32 {
        HOOK_DIAG.store(1, Ordering::Relaxed);
        push_dev_event(format!("SKIP(d=1) code={code}"));
        return CallNextHookEx(None, code, wp, lp);
    }
    if !SESSION_ACTIVE.load(Ordering::Relaxed) {
        HOOK_DIAG.store(2, Ordering::Relaxed);
        return CallNextHookEx(None, code, wp, lp);
    }
    let k = &*(lp.0 as *const KBDLLHOOKSTRUCT);
    // N'ignore QUE nos propres injections RDX (pas PowerToys/utilitaires clavier qui mettent LLKHF_INJECTED)
    if k.dwExtraInfo == RDX_INJECTED_TAG {
        HOOK_DIAG.store(3, Ordering::Relaxed);
        push_dev_event(format!("SKIP(d=3) vk=0x{:02X} extra=0x{:X} flags=0x{:X}", k.vkCode & 0xFFFF, k.dwExtraInfo, k.flags.0));
        return CallNextHookEx(None, code, wp, lp);
    }

    let sub_hwnd = SUBCLASSED_HWND.load(Ordering::Relaxed);
    let fg = GetForegroundWindow();
    let mut fg_pid = 0u32;
    if !fg.0.is_null() {
        GetWindowThreadProcessId(fg, Some(&mut fg_pid));
        LAST_FG_PID.store(fg_pid, Ordering::Relaxed);
    }
    let my_pid = MY_PID.load(Ordering::Relaxed);
    let is_my_window = WINDOW_FOCUSED.load(Ordering::Relaxed)
        || FORCE_MINE.load(Ordering::Relaxed)
        || (sub_hwnd != 0 && fg.0 as isize == sub_hwnd)
        || (fg_pid != 0 && fg_pid == my_pid);
    if !is_my_window {
        HOOK_DIAG.store(4, Ordering::Relaxed);
        if DEV_MODE.load(Ordering::Relaxed) {
            let vk = (k.vkCode & 0xFFFF) as u16;
            let up = (k.flags.0 & LLKHF_UP.0) != 0;
            push_dev_event(format!(
                "PASS(d=4) vk=0x{vk:02X} {} f={} fg={fg_pid} me={my_pid}",
                if up { "UP" } else { "DN" },
                WINDOW_FOCUSED.load(Ordering::Relaxed) as u8,
            ));
        }
        return CallNextHookEx(None, code, wp, lp);
    }

    let up = (k.flags.0 & LLKHF_UP.0) != 0
        || wp.0 as u32 == WM_KEYUP
        || wp.0 as u32 == WM_SYSKEYUP;
    let ext = (k.flags.0 & LLKHF_EXTENDED.0) != 0;
    if (k.flags.0 & LLKHF_ALTDOWN.0) != 0 {
        ALT_DOWN.store(true, Ordering::Relaxed);
    }
    let vk = (k.vkCode & 0xFFFF) as u16;
    let sc = (k.scanCode & 0xFF) as u16;

    if dispatch_key_event(vk, sc, ext, !up) {
        HOOK_SWALLOWED.fetch_add(1, Ordering::Relaxed);
        HOOK_DIAG.store(9, Ordering::Relaxed);
        if DEV_MODE.load(Ordering::Relaxed) {
            push_dev_event(format!(
                "SWALLOW(d=9) vk=0x{vk:02X} {} alt={} f={} fg={fg_pid}",
                if up { "UP" } else { "DN" },
                ALT_DOWN.load(Ordering::Relaxed) as u8,
                WINDOW_FOCUSED.load(Ordering::Relaxed) as u8,
            ));
        }
        // LRESULT(1) empêche l'exécution locale (Win, Alt+Tab, Ctrl+Shift+Echap, etc.)
        return LRESULT(1);
    }
    HOOK_DIAG.store(5, Ordering::Relaxed);
    if DEV_MODE.load(Ordering::Relaxed) {
        push_dev_event(format!(
            "PASS(d=5) vk=0x{vk:02X} {} sys={}",
            if up { "UP" } else { "DN" },
            CAPTURE_SYS_KEYS.load(Ordering::Relaxed) as u8
        ));
    }
    CallNextHookEx(None, code, wp, lp)
}

/// Couche 2 (Secours si `WH_KEYBOARD_LL` est bloqué par un antivirus/anti-cheat) :
/// Suit aussi instantanément `WM_SETFOCUS` / `WM_KILLFOCUS` / `WM_ACTIVATE` pour replacer le hook en tête de chaîne.
unsafe extern "system" fn subclass_wnd_proc(
    hwnd: *mut core::ffi::c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    match msg {
        WM_RDX_REHOOK => {
            install_main_hook();
            return 0;
        }
        WM_RDX_UNHOOK => {
            uninstall_main_hook();
            return 0;
        }
        WM_SETFOCUS => {
            let prev = WINDOW_FOCUSED.swap(true, Ordering::Relaxed);
            push_dev_event(format!("WM_SETFOCUS prev={}", prev as u8));
        }
        WM_KILLFOCUS => {
            WINDOW_FOCUSED.store(false, Ordering::Relaxed);
            push_dev_event("WM_KILLFOCUS".into());
            release_local_modifiers();
        }
        WM_ACTIVATE => {
            let active = (wp & 0xFFFF) != 0;
            let prev = WINDOW_FOCUSED.swap(active, Ordering::Relaxed);
            push_dev_event(format!("WM_ACTIVATE active={} prev={}", active as u8, prev as u8));
            if !active {
                release_local_modifiers();
            }
        }
        _ => {}
    }
    if SESSION_ACTIVE.load(Ordering::Relaxed) {
        match msg {
            WM_KEYDOWN | WM_SYSKEYDOWN | WM_KEYUP | WM_SYSKEYUP => {
                let down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
                let vk = (wp & 0xFFFF) as u16;
                let sc = ((lp >> 16) & 0xFF) as u16;
                let ext = ((lp >> 24) & 1) != 0;
                WND_HITS.fetch_add(1, Ordering::Relaxed);
                if DEV_MODE.load(Ordering::Relaxed) {
                    push_dev_event(format!(
                        "WNDPROC vk=0x{vk:02X} {} f={} hits={}",
                        if down { "DN" } else { "UP" },
                        WINDOW_FOCUSED.load(Ordering::Relaxed) as u8,
                        HOOK_HITS.load(Ordering::Relaxed),
                    ));
                }
                if dispatch_key_event(vk, sc, ext, down) {
                    return 0;
                }
            }
            _ => {}
        }
    }
    let orig = ORIG_WNDPROC.load(Ordering::Relaxed);
    if orig != 0 {
        CallWindowProcW(orig, hwnd, msg, wp, lp)
    } else {
        DefWindowProcW(HWND(hwnd), msg, WPARAM(wp), LPARAM(lp)).0
    }
}

pub fn connect_session(
    signal_server: &str,
    host_key_hex: &str,
    totp_code: &str,
    initial_quality: QualityParams,
    initial_clipboard_sync: bool,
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
    let remote_hostname = Arc::new(Mutex::new(String::from("poste-distant")));
    let clipboard_enabled = Arc::new(AtomicBool::new(initial_clipboard_sync));
    let stop_clip = Arc::new(AtomicBool::new(false));
    let remote_cursor_shape = Arc::new(AtomicU8::new(0));
    let alttab_osd: Arc<Mutex<Option<(usize, Vec<String>)>>> = Arc::new(Mutex::new(None));
    let fps = Arc::new(AtomicU32::new(0));
    let clip_sync = Arc::new(Mutex::new(ClipboardSync::default()));

    // Thread presse-papiers sortant (PC local -> PC distant : texte, images, fichiers <= 10 Mo)
    {
        let clip_w = clip_sync.clone();
        let clip_on = clipboard_enabled.clone();
        let stop_c = stop_clip.clone();
        let snd_c = sender.clone();
        std::thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) && snd_c.telemetry.connected.load(Ordering::Relaxed) {
                if clip_on.load(Ordering::Relaxed) {
                    let pkt = clip_w.lock().unwrap().poll_local_change();
                    if let Some(p) = pkt {
                        let _ = snd_c.send_ctrl(p);
                    }
                }
                std::thread::sleep(Duration::from_millis(260));
            }
        });
    }

    // Thread contrôle entrant (topologie écrans + nom de machine + presse-papiers distant)
    {
        let mons_c = monitors.clone();
        let host_c = remote_hostname.clone();
        let clip_r = clip_sync;
        let clip_on = clipboard_enabled.clone();
        let cur_shape_c = remote_cursor_shape.clone();
        let alttab_c = alttab_osd.clone();
        let ctx_c = egui_ctx.clone();
        std::thread::spawn(move || {
            while let Ok(msg) = rx_ctrl.recv() {
                match msg.first().copied() {
                    Some(MONITORS_LIST) => {
                        if let Ok((hname, list)) = decode_monitors_with_host(&msg) {
                            if !hname.is_empty() {
                                *host_c.lock().unwrap() = hname.to_lowercase();
                            }
                            *mons_c.lock().unwrap() = list;
                            ctx_c.request_repaint();
                        }
                    }
                    Some(CLIP_TEXT | CLIP_IMAGE | CLIP_FILES) => {
                        if clip_on.load(Ordering::Relaxed) {
                            let _ = clip_r.lock().unwrap().apply_remote_packet(&msg);
                        }
                    }
                    Some(CURSOR_SHAPE) if msg.len() >= 2 => {
                        cur_shape_c.store(msg[1], Ordering::Relaxed);
                        ctx_c.request_repaint();
                    }
                    Some(ALTTAB_OSD) => {
                        if let Ok(state) = decode_alttab_osd(&msg) {
                            push_dev_event(match &state {
                                Some((sel, t)) => format!("ALTTAB_OSD sel={sel} count={}", t.len()),
                                None => "ALTTAB_OSD close".into(),
                            });
                            *alttab_c.lock().unwrap() = state;
                            ctx_c.request_repaint();
                        }
                    }
                    _ => {}
                }
            }
        });
    }

    // Thread décodage vidéo parallèle
    let frame_v = frame.clone();
    let fps_v = fps.clone();
    let ctx_v = egui_ctx;
    std::thread::spawn(move || {
        let mut count = 0u32;
        let mut t0 = Instant::now();
        while let Ok(msg) = rx_video.recv() {
            if msg.first() == Some(&FRAME) {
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
        remote_hostname,
        clipboard_enabled,
        remote_cursor_shape,
        alttab_osd,
        fps,
        stop_clip,
    })
}

pub fn send_win_key(sender: &P2pSender) {
    send_combo(sender, &[(VK_LWIN.0, 0x5B, true)]);
}

pub fn send_show_desktop(sender: &P2pSender) {
    send_combo(sender, &[(VK_LWIN.0, 0x5B, true), (VK_D.0, 0x20, false)]);
}

/// Relâche tous les modificateurs (Ctrl, Alt, Shift, Win) côté distant pour éviter tout blocage
/// (ex. Ctrl/Win coincé provoquant des clics molette fantômes après perte de focus).
pub fn release_remote_modifiers(sender: &P2pSender) {
    CTRL_DOWN.store(false, Ordering::Relaxed);
    ALT_DOWN.store(false, Ordering::Relaxed);
    let mods: &[(u16, u16, bool)] = &[
        (VK_LCONTROL.0, 0x1D, false),
        (VK_RCONTROL.0, 0x1D, true),
        (VK_LMENU.0, 0x38, false),
        (VK_RMENU.0, 0x38, true),
        (VK_LWIN.0, 0x5B, true),
        (VK_RWIN.0, 0x5C, true),
    ];
    for &(vk, sc, ext) in mods {
        let mut m = Vec::with_capacity(7);
        m.push(KEY);
        m.extend_from_slice(&vk.to_le_bytes());
        m.extend_from_slice(&sc.to_le_bytes());
        m.push(ext as u8);
        m.push(0); // KEYUP
        let _ = sender.send_ctrl(m);
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alt_tab_is_swallowed() {
        use windows::Win32::UI::Input::KeyboardAndMouse::*;
        start_keyboard_subsystem();
        std::thread::sleep(Duration::from_millis(80));
        FORCE_MINE.store(true, Ordering::Relaxed);
        set_session_keyboard(true, true, None);
        std::thread::sleep(Duration::from_millis(150));
        let before = HOOK_SWALLOWED.load(Ordering::Relaxed);
        let k = |vk: u16, sc: u16, up: bool| INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 { ki: KEYBDINPUT { wVk: VIRTUAL_KEY(vk), wScan: sc, dwFlags: if up { KEYEVENTF_KEYUP } else { KEYBD_EVENT_FLAGS(0) }, time: 0, dwExtraInfo: 0 } },
        };
        unsafe {
            SendInput(&[k(0xA4, 0x38, false), k(0x09, 0x0F, false), k(0x09, 0x0F, true), k(0xA4, 0x38, true)], std::mem::size_of::<INPUT>() as i32);
        }
        std::thread::sleep(Duration::from_millis(200));
        let sw = HOOK_SWALLOWED.load(Ordering::Relaxed) - before;
        set_session_keyboard(false, true, None);
        FORCE_MINE.store(false, Ordering::Relaxed);
        println!("Alt+Tab swallowed events: {sw}/4");
        assert_eq!(sw, 4);
    }

    #[test]
    fn wh_keyboard_ll_installs_ok() {
        use windows::Win32::UI::Input::KeyboardAndMouse::{SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, VIRTUAL_KEY};
        start_keyboard_subsystem();
        std::thread::sleep(Duration::from_millis(80));
        // Simule l'entrée en session (installe un hook frais)
        set_session_keyboard(true, true, None);
        std::thread::sleep(Duration::from_millis(120));
        assert!(is_ll_hook_active(), "SetWindowsHookExW(WH_KEYBOARD_LL) a échoué !");
        let before = HOOK_HITS.load(Ordering::Relaxed);
        unsafe {
            let inp = INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT { wVk: VIRTUAL_KEY(0x87), wScan: 0, dwFlags: KEYEVENTF_KEYUP, time: 0, dwExtraInfo: 0 },
                },
            };
            SendInput(&[inp], std::mem::size_of::<INPUT>() as i32);
        }
        std::thread::sleep(Duration::from_millis(120));
        let after = HOOK_HITS.load(Ordering::Relaxed);
        set_session_keyboard(false, true, None);
        std::thread::sleep(Duration::from_millis(80));
        println!("WH_KEYBOARD_LL hits: before={before}, after={after}");
        assert!(after > before, "kb_hook_proc n'a jamais été appelé !");
        assert!(!is_ll_hook_active(), "WH_KEYBOARD_LL aurait dû être désinstallé hors session !");
    }
}

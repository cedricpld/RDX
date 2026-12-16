//! Icône dans la zone de notification Windows (System Tray) sans droits admin.
//! Menu clic droit sobre et complet (sans répétition de « RDX »).
use crate::icon;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, Ordering};
use std::sync::Arc;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::*;

const WM_TRAY: u32 = WM_USER + 42;
pub const WM_SHOW_EXISTING: u32 = WM_USER + 43;
const ID_OPEN: usize = 1001;
const ID_TOGGLE_HOST: usize = 1002;
const ID_COPY_KEY: usize = 1003;
const ID_QUIT: usize = 1004;
const ID_CHECK_UPDATE: usize = 1005;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    None = 0,
    Restore = 1,
    ToggleHost = 2,
    CopyKey = 3,
    Quit = 4,
    CheckUpdate = 5,
}

static MAIN_HWND: AtomicIsize = AtomicIsize::new(0);
static HOST_ACTIVE: AtomicBool = AtomicBool::new(false);
static LANG_EN: AtomicBool = AtomicBool::new(false);
static PENDING_ACTION: AtomicU8 = AtomicU8::new(0);

pub fn set_english(en: bool) {
    LANG_EN.store(en, Ordering::Relaxed);
}

pub fn register_main_hwnd(hwnd: isize) {
    MAIN_HWND.store(hwnd, Ordering::Relaxed);
}

pub fn set_host_active(active: bool) {
    HOST_ACTIVE.store(active, Ordering::Relaxed);
}

pub fn hide_main_window() {
    let h = MAIN_HWND.load(Ordering::Relaxed);
    if h != 0 {
        unsafe {
            let _ = ShowWindow(HWND(h as *mut _), SW_HIDE);
        }
    }
}

pub fn restore_main_window() {
    let h = MAIN_HWND.load(Ordering::Relaxed);
    if h != 0 {
        unsafe {
            let hwnd = HWND(h as *mut _);
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = ShowWindow(hwnd, SW_RESTORE);
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

pub fn take_action() -> TrayAction {
    match PENDING_ACTION.swap(0, Ordering::Relaxed) {
        1 => TrayAction::Restore,
        2 => TrayAction::ToggleHost,
        3 => TrayAction::CopyKey,
        4 => TrayAction::Quit,
        5 => TrayAction::CheckUpdate,
        _ => TrayAction::None,
    }
}

pub struct TrayGuard {
    tray_hwnd: Arc<AtomicIsize>,
}

impl Drop for TrayGuard {
    fn drop(&mut self) {
        let h = self.tray_hwnd.load(Ordering::Relaxed);
        if h != 0 {
            unsafe {
                let _ = PostMessageW(HWND(h as *mut _), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
        }
    }
}

pub fn spawn_tray() -> TrayGuard {
    let tray_hwnd = Arc::new(AtomicIsize::new(0));
    let th = tray_hwnd.clone();

    std::thread::spawn(move || unsafe {
        let hinst = GetModuleHandleW(None).unwrap_or_default();
        let class_name = w!("RDXTrayHiddenClass");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(tray_wnd_proc),
            hInstance: hinst.into(),
            lpszClassName: class_name,
            ..Default::default()
        };
        let _ = RegisterClassW(&wc);

        let Ok(hwnd) = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            class_name,
            w!("RDX Tray"),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            None,
            None,
            hinst,
            None,
        ) else {
            return;
        };
        th.store(hwnd.0 as isize, Ordering::Relaxed);

        let hicon = icon::create_hicon(32);
        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: 1,
            uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
            uCallbackMessage: WM_TRAY,
            hIcon: hicon,
            ..Default::default()
        };
        let tip: Vec<u16> = "RDX — Bureau distant P2P\0".encode_utf16().collect();
        let n = tip.len().min(nid.szTip.len());
        nid.szTip[..n].copy_from_slice(&tip[..n]);
        let _ = Shell_NotifyIconW(NIM_ADD, &nid);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).into() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        if !hicon.is_invalid() {
            let _ = DestroyIcon(hicon);
        }
    });

    TrayGuard { tray_hwnd }
}

/// Réveille l'instance déjà active (fenêtrée ou dans le Tray) si elle existe.
pub fn notify_existing_instance() {
    unsafe {
        if let Ok(hwnd) = FindWindowW(w!("RDXTrayHiddenClass"), PCWSTR::null()) {
            if !hwnd.0.is_null() {
                let _ = PostMessageW(hwnd, WM_SHOW_EXISTING, WPARAM(0), LPARAM(0));
            }
        }
    }
}

unsafe extern "system" fn tray_wnd_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_SHOW_EXISTING => {
            PENDING_ACTION.store(TrayAction::Restore as u8, Ordering::Relaxed);
            restore_main_window();
            LRESULT(0)
        }
        WM_TRAY => {
            let ev = (lp.0 & 0xFFFF) as u32;
            if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
                PENDING_ACTION.store(TrayAction::Restore as u8, Ordering::Relaxed);
                restore_main_window();
            } else if ev == WM_RBUTTONUP {
                if let Ok(menu) = CreatePopupMenu() {
                    let en = LANG_EN.load(Ordering::Relaxed);
                    let open_lbl = if en { w!("Open") } else { w!("Ouvrir") };
                    let toggle_lbl = match (HOST_ACTIVE.load(Ordering::Relaxed), en) {
                        (true, true) => w!("Stop sharing"),
                        (true, false) => w!("Arrêter le partage"),
                        (false, true) => w!("Start sharing"),
                        (false, false) => w!("Activer le partage"),
                    };
                    let copy_lbl = if en { w!("Copy my public key") } else { w!("Copier ma clé publique") };
                    let upd_lbl = if en { w!("Check for updates") } else { w!("Vérifier les mises à jour") };
                    let quit_lbl = if en { w!("Quit") } else { w!("Quitter") };
                    let _ = AppendMenuW(menu, MF_STRING, ID_OPEN, PCWSTR(open_lbl.as_ptr()));
                    let _ = AppendMenuW(menu, MF_STRING, ID_TOGGLE_HOST, PCWSTR(toggle_lbl.as_ptr()));
                    let _ = AppendMenuW(menu, MF_STRING, ID_COPY_KEY, PCWSTR(copy_lbl.as_ptr()));
                    let _ = AppendMenuW(menu, MF_STRING, ID_CHECK_UPDATE, PCWSTR(upd_lbl.as_ptr()));
                    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
                    let _ = AppendMenuW(menu, MF_STRING, ID_QUIT, PCWSTR(quit_lbl.as_ptr()));

                    let mut pt = POINT::default();
                    let _ = GetCursorPos(&mut pt);
                    let _ = SetForegroundWindow(hwnd);
                    let cmd = TrackPopupMenu(
                        menu,
                        TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                        pt.x,
                        pt.y,
                        0,
                        hwnd,
                        None,
                    );
                    let _ = DestroyMenu(menu);
                    match cmd.0 as usize {
                        ID_OPEN => {
                            PENDING_ACTION.store(TrayAction::Restore as u8, Ordering::Relaxed);
                            restore_main_window();
                        }
                        ID_TOGGLE_HOST => {
                            PENDING_ACTION.store(TrayAction::ToggleHost as u8, Ordering::Relaxed);
                        }
                        ID_COPY_KEY => {
                            PENDING_ACTION.store(TrayAction::CopyKey as u8, Ordering::Relaxed);
                        }
                        ID_CHECK_UPDATE => {
                            PENDING_ACTION.store(TrayAction::CheckUpdate as u8, Ordering::Relaxed);
                            restore_main_window();
                        }
                        ID_QUIT => {
                            PENDING_ACTION.store(TrayAction::Quit as u8, Ordering::Relaxed);
                            restore_main_window();
                        }
                        _ => {}
                    }
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

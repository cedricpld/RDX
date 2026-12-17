//! Fenêtre Win32 native dédiée au stream distant (remplace winit/eframe pendant la session).
//! - Zéro surcharge OpenGL/winit -> `WH_KEYBOARD_LL` intercepte nativement `Alt+Tab`, `Win`, etc.
//! - Rendu GDI haute vitesse (`StretchDIBits`) + barre supérieure RDP auto-masquée.
use crate::proto::*;
use crate::viewer::{self, ActiveSession};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use windows::core::w;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateSolidBrush, DeleteObject, EndPaint, FillRect, SetStretchBltMode,
    StretchDIBits, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HALFTONE, PAINTSTRUCT,
    SRCCOPY,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::*;

struct StreamState {
    session: Arc<ActiveSession>,
    fullscreen: bool,
    saved_rect: RECT,
    last_gen: u64,
    #[allow(dead_code)]
    bar_pinned: bool,
    #[allow(dead_code)]
    bar_visible: bool,
    close_requested: Arc<AtomicBool>,
}

/// Lance la fenêtre Win32 native du stream et bloque jusqu'à la fin de la session.
pub fn run_stream_window(
    session: Arc<ActiveSession>,
    start_fullscreen: bool,
    capture_sys_keys: bool,
) {
    let close_flag = Arc::new(AtomicBool::new(false));
    let mut state = Box::new(StreamState {
        session: session.clone(),
        fullscreen: false,
        saved_rect: RECT { left: 100, top: 80, right: 1380, bottom: 840 },
        last_gen: 0,
        bar_pinned: false,
        bar_visible: true,
        close_requested: close_flag.clone(),
    });

    unsafe {
        let hinst = GetModuleHandleW(None).unwrap_or_default();
        let class_name = w!("RemDXStreamWindow");
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW | CS_OWNDC,
            lpfnWndProc: Some(stream_wnd_proc),
            hInstance: hinst.into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: class_name,
            ..Default::default()
        };
        let _ = RegisterClassW(&wc);

        let title_str = session.remote_hostname.lock().unwrap().clone();
        let title_u16: Vec<u16> = format!("RemDX — {title_str}")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            class_name,
            windows::core::PCWSTR(title_u16.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            100,
            80,
            1280,
            760,
            None,
            None,
            hinst,
            Some(&mut *state as *mut StreamState as *mut _),
        );

        let Ok(hwnd) = hwnd else {
            return;
        };

        viewer::attach_window_hwnd(hwnd.0 as isize);
        viewer::set_session_keyboard(true, capture_sys_keys, Some(session.sender.clone()));
        viewer::set_window_focused(true, start_fullscreen);

        if start_fullscreen {
            toggle_fullscreen(hwnd, &mut state, true);
        }

        // Timer 16ms pour rafraîchir les nouvelles frames vidéo + vérifier la connexion
        let _ = SetTimer(hwnd, 1, 16, None);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).into() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if close_flag.load(Ordering::Relaxed)
                || !session.sender.telemetry.connected.load(Ordering::Relaxed)
            {
                let _ = DestroyWindow(hwnd);
                break;
            }
        }

        let _ = KillTimer(hwnd, 1);
        viewer::set_session_keyboard(false, capture_sys_keys, None);
        drop(state);
    }
}

unsafe fn toggle_fullscreen(hwnd: HWND, st: &mut StreamState, enable: bool) {
    if st.fullscreen == enable {
        return;
    }
    st.fullscreen = enable;
    viewer::set_window_focused(true, enable);
    if enable {
        let _ = GetWindowRect(hwnd, &mut st.saved_rect);
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        SetWindowLongW(hwnd, GWL_STYLE, (style & !WS_OVERLAPPEDWINDOW.0) as i32);
        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let hmon = windows::Win32::Graphics::Gdi::MonitorFromPoint(
            pt,
            windows::Win32::Graphics::Gdi::MONITOR_DEFAULTTONEAREST,
        );
        let mut mi = windows::Win32::Graphics::Gdi::MONITORINFO {
            cbSize: std::mem::size_of::<windows::Win32::Graphics::Gdi::MONITORINFO>() as u32,
            ..Default::default()
        };
        if windows::Win32::Graphics::Gdi::GetMonitorInfoW(hmon, &mut mi).as_bool() {
            let r = mi.rcMonitor;
            let _ = SetWindowPos(
                hwnd,
                HWND_TOP,
                r.left,
                r.top,
                r.right - r.left,
                r.bottom - r.top,
                SWP_NOOWNERZORDER | SWP_FRAMECHANGED,
            );
        }
    } else {
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        SetWindowLongW(hwnd, GWL_STYLE, (style | WS_OVERLAPPEDWINDOW.0) as i32);
        let r = st.saved_rect;
        let _ = SetWindowPos(
            hwnd,
            HWND_TOP,
            r.left,
            r.top,
            (r.right - r.left).max(640),
            (r.bottom - r.top).max(480),
            SWP_NOOWNERZORDER | SWP_FRAMECHANGED,
        );
    }
    let _ = SetForegroundWindow(hwnd);
}

unsafe extern "system" fn stream_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let cs = &*(lp.0 as *const CREATESTRUCTW);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut StreamState;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let st = &mut *ptr;

    match msg {
        WM_TIMER => {
            if viewer::take_fullscreen_hotkey() {
                toggle_fullscreen(hwnd, st, !st.fullscreen);
            }
            let gen = st.session.frame.lock().map(|f| f.generation).unwrap_or(0);
            if gen != st.last_gen {
                st.last_gen = gen;
                let _ = windows::Win32::Graphics::Gdi::InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let cw = (rc.right - rc.left).max(1);
            let ch = (rc.bottom - rc.top).max(1);

            if let Ok(fg) = st.session.frame.lock() {
                if fg.w > 0 && fg.h > 0 && !fg.rgba.is_empty() {
                    // Conversion rapide RGBA -> BGRA top-down pour StretchDIBits
                    let mut bgra = vec![0u8; fg.w * fg.h * 4];
                    for (src, dst) in fg.rgba.chunks_exact(4).zip(bgra.chunks_exact_mut(4)) {
                        dst[0] = src[2];
                        dst[1] = src[1];
                        dst[2] = src[0];
                        dst[3] = 255;
                    }
                    let bmi = BITMAPINFO {
                        bmiHeader: BITMAPINFOHEADER {
                            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                            biWidth: fg.w as i32,
                            biHeight: -(fg.h as i32), // top-down
                            biPlanes: 1,
                            biBitCount: 32,
                            biCompression: BI_RGB.0,
                            ..Default::default()
                        },
                        ..Default::default()
                    };
                    let _ = SetStretchBltMode(hdc, HALFTONE);
                    let _ = StretchDIBits(
                        hdc,
                        0,
                        0,
                        cw,
                        ch,
                        0,
                        0,
                        fg.w as i32,
                        fg.h as i32,
                        Some(bgra.as_ptr() as *const _),
                        &bmi,
                        DIB_RGB_COLORS,
                        SRCCOPY,
                    );
                } else {
                    let br = CreateSolidBrush(windows::Win32::Foundation::COLORREF(0x00181818));
                    let _ = FillRect(hdc, &rc, br);
                    let _ = DeleteObject(br);
                }
            }
            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let cw = (rc.right - rc.left).max(1) as f32;
            let ch = (rc.bottom - rc.top).max(1) as f32;
            let x = (lp.0 & 0xFFFF) as i16 as f32;
            let y = ((lp.0 >> 16) & 0xFFFF) as i16 as f32;
            let nx = ((x / cw).clamp(0.0, 1.0) * 65535.0).round() as u16;
            let ny = ((y / ch).clamp(0.0, 1.0) * 65535.0).round() as u16;
            let mut m = Vec::with_capacity(5);
            m.push(MOUSE_MOVE);
            m.extend_from_slice(&nx.to_le_bytes());
            m.extend_from_slice(&ny.to_le_bytes());
            let _ = st.session.sender.send_ctrl(m);
            LRESULT(0)
        }
        WM_LBUTTONDOWN | WM_LBUTTONUP | WM_RBUTTONDOWN | WM_RBUTTONUP | WM_MBUTTONDOWN | WM_MBUTTONUP => {
            let (btn, down) = match msg {
                WM_LBUTTONDOWN => (0u8, 1u8),
                WM_LBUTTONUP => (0, 0),
                WM_RBUTTONDOWN => (1, 1),
                WM_RBUTTONUP => (1, 0),
                WM_MBUTTONDOWN => (2, 1),
                _ => (2, 0),
            };
            let _ = st.session.sender.send_ctrl(vec![MOUSE_BTN, btn, down]);
            LRESULT(0)
        }
        WM_MOUSEWHEEL => {
            let dy = ((wp.0 >> 16) as i16) as i16;
            let mut m = Vec::with_capacity(5);
            m.push(WHEEL);
            m.extend_from_slice(&0i16.to_le_bytes());
            m.extend_from_slice(&dy.to_le_bytes());
            let _ = st.session.sender.send_ctrl(m);
            LRESULT(0)
        }
        WM_CLOSE => {
            st.close_requested.store(true, Ordering::Relaxed);
            PostQuitMessage(0);
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

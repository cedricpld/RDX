//! Rendu vectoriel de `assets/icon.svg` vers RGBA (UI, fenêtre, icône Tray Win32).
use eframe::egui;
use windows::Win32::Graphics::Gdi::{CreateBitmap, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS};
use windows::Win32::UI::WindowsAndMessaging::{CreateIconIndirect, HICON, ICONINFO};

pub const SVG_BYTES: &[u8] = include_bytes!("../assets/icon.svg");

/// Rend `assets/icon.svg` en RGBA droit (non prémultiplié) à la taille `size × size`.
pub fn render_rgba(size: u32) -> Vec<u8> {
    let opt = resvg::usvg::Options::default();
    let tree = resvg::usvg::Tree::from_data(SVG_BYTES, &opt).expect("icon.svg valide");
    let mut pix = resvg::tiny_skia::Pixmap::new(size, size).expect("pixmap");
    let sx = size as f32 / tree.size().width();
    let sy = size as f32 / tree.size().height();
    resvg::render(&tree, resvg::tiny_skia::Transform::from_scale(sx, sy), &mut pix.as_mut());
    let mut out = pix.take();
    for px in out.chunks_exact_mut(4) {
        let a = px[3] as u32;
        if a > 0 && a < 255 {
            px[0] = ((px[0] as u32 * 255) / a).min(255) as u8;
            px[1] = ((px[1] as u32 * 255) / a).min(255) as u8;
            px[2] = ((px[2] as u32 * 255) / a).min(255) as u8;
        }
    }
    out
}

pub fn window_icon() -> egui::IconData {
    let size = 64;
    egui::IconData {
        rgba: render_rgba(size),
        width: size,
        height: size,
    }
}

pub fn color_image(size: u32) -> egui::ColorImage {
    let rgba = render_rgba(size);
    egui::ColorImage::from_rgba_unmultiplied([size as usize, size as usize], &rgba)
}

/// Crée un `HICON` Win32 32-bit alpha à partir de `assets/icon.svg` pour la zone de notification (Tray).
pub fn create_hicon(size: u32) -> HICON {
    let rgba = render_rgba(size);
    unsafe {
        let hdc = CreateCompatibleDC(None);
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: size as i32,
                biHeight: -(size as i32), // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
        let Ok(hbm_color) = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &mut bits, None, 0) else {
            let _ = DeleteDC(hdc);
            return HICON::default();
        };
        if !bits.is_null() {
            let dst = std::slice::from_raw_parts_mut(bits as *mut u8, (size * size * 4) as usize);
            for (d, s) in dst.chunks_exact_mut(4).zip(rgba.chunks_exact(4)) {
                d[0] = s[2]; // B
                d[1] = s[1]; // G
                d[2] = s[0]; // R
                d[3] = s[3]; // A
            }
        }
        let mask_bytes = vec![0u8; (((size + 15) / 16) * 2 * size) as usize];
        let hbm_mask = CreateBitmap(size as i32, size as i32, 1, 1, Some(mask_bytes.as_ptr() as *const _));
        let ii = ICONINFO {
            fIcon: true.into(),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: hbm_mask,
            hbmColor: hbm_color,
        };
        let icon = CreateIconIndirect(&ii).unwrap_or_default();
        let _ = DeleteObject(hbm_mask);
        let _ = DeleteObject(hbm_color);
        let _ = DeleteDC(hdc);
        icon
    }
}

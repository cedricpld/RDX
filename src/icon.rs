//! Rendu vectoriel de `assets/icon.svg` et bibliothèque d'icônes vectorielles Lucide (lucide.dev)
//! rendues en haute définition via `resvg` (aucun caractère Unicode manquant possible).
use eframe::egui::{self, Color32, TextureHandle, TextureOptions, Vec2};
use std::collections::HashMap;
use windows::Win32::Graphics::Gdi::{
    CreateBitmap, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
};
use windows::Win32::UI::WindowsAndMessaging::{CreateIconIndirect, HICON, ICONINFO};

pub const SVG_BYTES: &[u8] = include_bytes!("../assets/icon.svg");

pub fn render_svg_rgba(svg_bytes: &[u8], size: u32) -> Vec<u8> {
    let opt = resvg::usvg::Options::default();
    let tree = resvg::usvg::Tree::from_data(svg_bytes, &opt).expect("SVG valide");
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

pub fn render_rgba(size: u32) -> Vec<u8> {
    render_svg_rgba(SVG_BYTES, size)
}

pub fn window_icon() -> egui::IconData {
    let size = 64;
    egui::IconData {
        rgba: render_rgba(size),
        width: size,
        height: size,
    }
}

#[allow(dead_code)]
pub fn color_image(size: u32) -> egui::ColorImage {
    let rgba = render_rgba(size);
    egui::ColorImage::from_rgba_unmultiplied([size as usize, size as usize], &rgba)
}

pub fn create_hicon(size: u32) -> HICON {
    let rgba = render_rgba(size);
    unsafe {
        let hdc = CreateCompatibleDC(None);
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: size as i32,
                biHeight: -(size as i32),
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
                d[0] = s[2];
                d[1] = s[1];
                d[2] = s[0];
                d[3] = s[3];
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

// ======================= ICÔNES VECTORIELLES LUCIDE (lucide.dev) =======================

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Lucide {
    Monitor,
    ArrowUpRight,
    Copy,
    Check,
    Clipboard,
    ClipboardPaste,
    ShieldCheck,
    Lock,
    Signal,
    QrCode,
    RefreshCw,
    SlidersHorizontal,
    ChevronRight,
    ChevronDown,
    Maximize2,
    Fullscreen,
    RestoreWin,
    Scaling,
    Minus,
    X,
    Pin,
    PinOff,
    Keyboard,
    Layers,
    EyeOff,
    Power,
}

impl Lucide {
    pub fn render_hi_rgba(self, px_size: u32) -> Vec<u8> {
        let full_svg = format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="{px_size}" height="{px_size}" fill="none" stroke="#FFFFFF" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round">{}</svg>"##,
            self.inner_svg()
        );
        render_svg_rgba(full_svg.as_bytes(), px_size)
    }

    fn inner_svg(self) -> &'static str {
        match self {
            Lucide::Monitor => {
                r#"<rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/>"#
            }
            Lucide::ArrowUpRight => {
                r#"<path d="M7 7h10v10"/><path d="M7 17 17 7"/>"#
            }
            Lucide::Copy => {
                r#"<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>"#
            }
            Lucide::Check => {
                r#"<path d="M20 6 9 17l-5-5"/>"#
            }
            Lucide::Clipboard => {
                r#"<rect width="8" height="4" x="8" y="2" rx="1" ry="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>"#
            }
            Lucide::ClipboardPaste => {
                r#"<path d="M15 2H9a1 1 0 0 0-1 1v2c0 .6.4 1 1 1h6c.6 0 1-.4 1-1V3c0-.6-.4-1-1-1Z"/><path d="M8 4H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2M16 4h2a2 2 0 0 1 2 2v2M11 14h10"/><path d="m17 10 4 4-4 4"/>"#
            }
            Lucide::ShieldCheck => {
                r#"<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>"#
            }
            Lucide::Lock => {
                r#"<rect width="14" height="10" x="5" y="11" rx="2" ry="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/><circle cx="12" cy="16" r="1"/>"#
            }
            Lucide::Signal => {
                r#"<line x1="4" x2="4" y1="19" y2="16" stroke-width="2.4"/><line x1="9" x2="9" y1="19" y2="13" stroke-width="2.4"/><line x1="14" x2="14" y1="19" y2="9" stroke-width="2.4"/><line x1="19" x2="19" y1="19" y2="5" stroke-width="2.4"/>"#
            }
            Lucide::QrCode => {
                r#"<rect width="5" height="5" x="3" y="3" rx="1"/><rect width="5" height="5" x="16" y="3" rx="1"/><rect width="5" height="5" x="3" y="16" rx="1"/><path d="M21 16h-3a2 2 0 0 0-2 2v3"/><path d="M21 21v.01"/><path d="M12 7v3a2 2 0 0 1-2 2H7"/><path d="M3 12h.01"/><path d="M12 3h.01"/><path d="M12 16v.01"/><path d="M16 12h1"/><path d="M21 12v.01"/><path d="M12 21v-1"/>"#
            }
            Lucide::RefreshCw => {
                r#"<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>"#
            }
            Lucide::SlidersHorizontal => {
                r#"<line x1="21" x2="14" y1="4" y2="4"/><line x1="10" x2="3" y1="4" y2="4"/><line x1="21" x2="12" y1="12" y2="12"/><line x1="8" x2="3" y1="12" y2="12"/><line x1="21" x2="16" y1="20" y2="20"/><line x1="12" x2="3" y1="20" y2="20"/><line x1="14" x2="14" y1="2" y2="6"/><line x1="8" x2="8" y1="10" y2="14"/><line x1="16" x2="16" y1="18" y2="22"/>"#
            }
            Lucide::ChevronRight => r#"<path d="m9 18 6-6-6-6"/>"#,
            Lucide::ChevronDown => r#"<path d="m6 9 6 6 6-6"/>"#,
            Lucide::Maximize2 => {
                r#"<rect width="14" height="14" x="5" y="5" rx="1.5"/>"#
            }
            Lucide::Fullscreen => {
                r#"<path d="M8 3H5a2 2 0 0 0-2 2v3"/><path d="M21 8V5a2 2 0 0 0-2-2h-3"/><path d="M16 21h3a2 2 0 0 0 2-2v-3"/><path d="M3 16v3a2 2 0 0 0 2 2h3"/>"#
            }
            Lucide::RestoreWin => {
                r#"<rect width="11" height="11" x="4" y="9" rx="1.5"/><path d="M8 9V6.5A1.5 1.5 0 0 1 9.5 5h8A1.5 1.5 0 0 1 19 6.5v8a1.5 1.5 0 0 1-1.5 1.5H15"/>"#
            }
            Lucide::Scaling => {
                r#"<path d="M12 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M14 15H9v-5"/><path d="M16 3h5v5"/><path d="M21 3 9 15"/>"#
            }
            Lucide::Minus => r#"<path d="M5 12h14"/>"#,
            Lucide::X => r#"<path d="M18 6 6 18"/><path d="m6 6 12 12"/>"#,
            Lucide::Pin => {
                r#"<path d="m16 3 5 5-2 2-2.5-.5-4 4 .5 4.5-2 2-4-4-4.5 4.5"/><path d="m11 12-4-4 2-2 4.5.5 4-4-.5-2.5z"/>"#
            }
            Lucide::PinOff => {
                r#"<path d="M12 17v5"/><path d="M15 9.34V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H7.89"/><path d="m2 2 20 20"/><path d="M9 9v1.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h11"/>"#
            }
            Lucide::Keyboard => {
                r#"<path d="M10 8h.01"/><path d="M12 12h.01"/><path d="M14 8h.01"/><path d="M16 12h.01"/><path d="M18 8h.01"/><path d="M6 8h.01"/><path d="M7 16h10"/><path d="M8 12h.01"/><rect width="20" height="16" x="2" y="4" rx="2"/>"#
            }
            Lucide::Layers => {
                r#"<path d="m12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83Z"/><path d="m22 17.65-9.17 4.16a2 2 0 0 1-1.66 0L2 17.65"/><path d="m22 12.65-9.17 4.16a2 2 0 0 1-1.66 0L2 12.65"/>"#
            }
            Lucide::EyeOff => {
                r#"<path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49"/><path d="M14.084 14.158a3 3 0 0 1-4.242-4.242"/><path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143"/><path d="m2 2 20 20"/>"#
            }
            Lucide::Power => {
                r#"<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/>"#
            }
        }
    }
}

#[derive(Default)]
pub struct IconCache {
    map: HashMap<Lucide, TextureHandle>,
}

impl IconCache {
    pub fn get(&mut self, ctx: &egui::Context, ic: Lucide) -> TextureHandle {
        self.map
            .entry(ic)
            .or_insert_with(|| {
                let rgba = ic.render_hi_rgba(48);
                let img = egui::ColorImage::from_rgba_unmultiplied([48, 48], &rgba);
                ctx.load_texture(format!("lucide_{ic:?}"), img, TextureOptions::LINEAR)
            })
            .clone()
    }

    #[allow(dead_code)]
    pub fn image(&mut self, ctx: &egui::Context, ic: Lucide, size: f32, tint: Color32) -> egui::Image<'static> {
        let tex = self.get(ctx, ic);
        egui::Image::new((tex.id(), Vec2::splat(size))).tint(tint)
    }
}

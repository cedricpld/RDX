//! Capture DXGI Desktop Duplication haute performance (8-bit BGRA, 10-bit R10G10B10A2 et 16-bit FP16 HDR),
//! compatible toutes résolutions, ratios et orientations (Paysage, Portrait 90°/270°, 180°).
use crate::proto::{BitDepth, MonitorDesc, MON_ALL};
use anyhow::{anyhow, bail, Result};
use windows::core::Interface;
use windows::Win32::Foundation::{HMODULE, POINT, RECT};
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;
use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;

const D3D_DRIVER_TYPE_UNKNOWN_FOR_ADAPTER: windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE =
    windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE(0);

/// Surface capturée : `rgba8` est toujours rempli (pour diff SIMD ultra-rapide et DCT mouvement),
/// et `rgb12` (`0..=4095` par canal R,G,B) est rempli lorsque le mode 10-bit ou 12-bit est actif.
#[derive(Default)]
pub struct CapturedSurface {
    pub w: usize,
    pub h: usize,
    pub rgba8: Vec<u8>,
    pub rgb12: Vec<u16>, // longueur = w * h * 3 si deep_color actif, sinon vide
}

pub fn list_monitors() -> Result<Vec<MonitorDesc>> {
    unsafe {
        let f: IDXGIFactory1 = CreateDXGIFactory1()?;
        let mut list = Vec::new();
        let mut a = 0;
        let mut idx = 0u8;
        while let Ok(ad) = f.EnumAdapters1(a) {
            let mut o = 0;
            while let Ok(out) = ad.EnumOutputs(o) {
                let d = out.GetDesc()?;
                let r = d.DesktopCoordinates;
                let w = (r.right - r.left).max(0) as u32;
                let h = (r.bottom - r.top).max(0) as u32;
                if w > 0 && h > 0 {
                    let name = String::from_utf16_lossy(&d.DeviceName)
                        .trim_end_matches('\0')
                        .trim_start_matches(r"\\.\")
                        .to_string();
                    list.push(MonitorDesc {
                        id: idx,
                        name,
                        x: r.left,
                        y: r.top,
                        w,
                        h,
                        portrait: h > w,
                    });
                    idx = idx.saturating_add(1);
                }
                o += 1;
            }
            a += 1;
        }
        Ok(list)
    }
}

struct SingleDup {
    dev: ID3D11Device,
    ctx: ID3D11DeviceContext,
    dup: IDXGIOutputDuplication,
    staging: Option<(u32, u32, DXGI_FORMAT, ID3D11Texture2D)>,
    rotation: DXGI_MODE_ROTATION,
    pub desk: RECT,
    pub w: u32,
    pub h: u32,
    cache8: Vec<u8>,
    cache12: Vec<u16>,
}

impl SingleDup {
    fn open(global_index: u8, want_deep: bool) -> Result<Self> {
        unsafe {
            let f: IDXGIFactory1 = CreateDXGIFactory1()?;
            let mut cur_idx = 0u8;
            let mut target: Option<(IDXGIAdapter1, IDXGIOutput)> = None;
            let mut a = 0;
            'outer: while let Ok(ad) = f.EnumAdapters1(a) {
                let mut o = 0;
                while let Ok(out) = ad.EnumOutputs(o) {
                    let d = out.GetDesc()?;
                    let r = d.DesktopCoordinates;
                    if r.right > r.left && r.bottom > r.top {
                        if cur_idx == global_index {
                            target = Some((ad.clone(), out));
                            break 'outer;
                        }
                        cur_idx = cur_idx.saturating_add(1);
                    }
                    o += 1;
                }
                a += 1;
            }
            let (adapter, output) = target.ok_or_else(|| anyhow!("écran {global_index} introuvable"))?;

            let mut dev = None;
            let mut ctx = None;
            D3D11CreateDevice(
                &adapter,
                D3D_DRIVER_TYPE_UNKNOWN_FOR_ADAPTER,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut dev),
                None,
                Some(&mut ctx),
            )?;
            let dev = dev.unwrap();
            let ctx = ctx.unwrap();
            let desc = output.GetDesc()?;
            let desk = desc.DesktopCoordinates;
            let w = (desk.right - desk.left) as u32;
            let h = (desk.bottom - desk.top) as u32;

            // Si 10-bit ou 12-bit demandé, on négocie les formats WCG/HDR natifs via IDXGIOutput5::DuplicateOutput1
            let dup = if want_deep {
                if let Ok(out5) = output.cast::<IDXGIOutput5>() {
                    let fmts = [
                        DXGI_FORMAT_R10G10B10A2_UNORM,
                        DXGI_FORMAT_R16G16B16A16_FLOAT,
                        DXGI_FORMAT_B8G8R8A8_UNORM,
                    ];
                    out5.DuplicateOutput1(&dev, 0, &fmts)
                        .or_else(|_| output.cast::<IDXGIOutput1>()?.DuplicateOutput(&dev))?
                } else {
                    output.cast::<IDXGIOutput1>()?.DuplicateOutput(&dev)?
                }
            } else {
                output.cast::<IDXGIOutput1>()?.DuplicateOutput(&dev)?
            };

            let dd = dup.GetDesc();
            let rotation = dd.Rotation;

            Ok(Self {
                dev,
                ctx,
                dup,
                staging: None,
                rotation,
                desk,
                w,
                h,
                cache8: vec![0u8; (w as usize) * (h as usize) * 4],
                cache12: Vec::new(),
            })
        }
    }

    fn grab(&mut self, timeout_ms: u32, want_deep: bool) -> Result<bool> {
        unsafe {
            let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut res: Option<IDXGIResource> = None;
            if let Err(e) = self.dup.AcquireNextFrame(timeout_ms, &mut info, &mut res) {
                if e.code() == DXGI_ERROR_WAIT_TIMEOUT {
                    return Ok(false);
                }
                return Err(e.into());
            }
            if info.LastPresentTime == 0 {
                let _ = self.dup.ReleaseFrame();
                return Ok(false);
            }
            let tex: ID3D11Texture2D = match res.unwrap().cast() {
                Ok(t) => t,
                Err(e) => {
                    let _ = self.dup.ReleaseFrame();
                    return Err(e.into());
                }
            };
            let mut td = D3D11_TEXTURE2D_DESC::default();
            tex.GetDesc(&mut td);
            let (tw, th, tfmt) = (td.Width, td.Height, td.Format);

            let need_new = match &self.staging {
                Some((sw, sh, sf, _)) => *sw != tw || *sh != th || *sf != tfmt,
                None => true,
            };
            if need_new {
                let sd = D3D11_TEXTURE2D_DESC {
                    Width: tw,
                    Height: th,
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: tfmt,
                    SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                    Usage: D3D11_USAGE_STAGING,
                    BindFlags: 0,
                    CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                    MiscFlags: 0,
                };
                let mut st = None;
                if let Err(e) = self.dev.CreateTexture2D(&sd, None, Some(&mut st)) {
                    let _ = self.dup.ReleaseFrame();
                    return Err(e.into());
                }
                self.staging = Some((tw, th, tfmt, st.unwrap()));
            }

            let st_tex = &self.staging.as_ref().unwrap().3;
            self.ctx.CopyResource(st_tex, &tex);
            let _ = self.dup.ReleaseFrame();

            let mut map = D3D11_MAPPED_SUBRESOURCE::default();
            self.ctx.Map(st_tex, 0, D3D11_MAP_READ, 0, Some(&mut map))?;
            let pitch = map.RowPitch as usize;
            let src = std::slice::from_raw_parts(map.pData as *const u8, pitch * th as usize);

            let (dw, dh) = (self.w as usize, self.h as usize);
            self.cache8.resize(dw * dh * 4, 0);
            if want_deep {
                self.cache12.resize(dw * dh * 3, 0);
            } else {
                self.cache12.clear();
            }

            let bpp = if tfmt == DXGI_FORMAT_R16G16B16A16_FLOAT { 8usize } else { 4usize };

            // Chemin ultra-rapide Paysage standard 8-bit BGRA (cas 95 % des écrans)
            if tfmt == DXGI_FORMAT_B8G8R8A8_UNORM
                && tw == self.w
                && th == self.h
                && self.rotation != DXGI_MODE_ROTATION_ROTATE180
                && !want_deep
            {
                for y in 0..dh {
                    let srow = &src[y * pitch..y * pitch + dw * 4];
                    let drow = &mut self.cache8[y * dw * 4..(y + 1) * dw * 4];
                    for (d, s) in drow.chunks_exact_mut(4).zip(srow.chunks_exact(4)) {
                        d[0] = s[2];
                        d[1] = s[1];
                        d[2] = s[0];
                        d[3] = 255;
                    }
                }
            } else {
                for dy in 0..dh {
                    for dx in 0..dw {
                        let (sx, sy) = map_rotated_coords(dx, dy, dw, dh, tw as usize, th as usize, self.rotation);
                        let si = sy * pitch + sx * bpp;
                        let (r12, g12, b12) = sample_pixel_12bit(src, si, tfmt);
                        let di8 = (dy * dw + dx) * 4;
                        self.cache8[di8] = (r12 >> 4) as u8;
                        self.cache8[di8 + 1] = (g12 >> 4) as u8;
                        self.cache8[di8 + 2] = (b12 >> 4) as u8;
                        self.cache8[di8 + 3] = 255;
                        if want_deep {
                            let di12 = (dy * dw + dx) * 3;
                            self.cache12[di12] = r12;
                            self.cache12[di12 + 1] = g12;
                            self.cache12[di12 + 2] = b12;
                        }
                    }
                }
            }

            self.ctx.Unmap(st_tex, 0);
            Ok(true)
        }
    }
}

#[inline(always)]
fn map_rotated_coords(
    dx: usize,
    dy: usize,
    dw: usize,
    dh: usize,
    tw: usize,
    th: usize,
    rot: DXGI_MODE_ROTATION,
) -> (usize, usize) {
    if tw == dw && th == dh {
        if rot == DXGI_MODE_ROTATION_ROTATE180 {
            (tw - 1 - dx, th - 1 - dy)
        } else {
            (dx, dy)
        }
    } else if tw == dh && th == dw {
        if rot == DXGI_MODE_ROTATION_ROTATE270 {
            (tw - 1 - dy, dx)
        } else {
            (dy, th - 1 - dx)
        }
    } else {
        (dx * tw / dw.max(1), dy * th / dh.max(1))
    }
}

/// Convertit un pixel source (`B8G8R8A8`, `R10G10B10A2` ou `R16G16B16A16_FLOAT` linéaire scRGB)
/// en composantes sRGB 12 bits (`0..=4095`) parfaitement symétriques.
#[inline(always)]
fn sample_pixel_12bit(src: &[u8], si: usize, fmt: DXGI_FORMAT) -> (u16, u16, u16) {
    if fmt == DXGI_FORMAT_R10G10B10A2_UNORM {
        let p = u32::from_le_bytes([src[si], src[si + 1], src[si + 2], src[si + 3]]);
        let r10 = (p & 0x3FF) as u16;
        let g10 = ((p >> 10) & 0x3FF) as u16;
        let b10 = ((p >> 20) & 0x3FF) as u16;
        ((r10 << 2) | (r10 >> 8), (g10 << 2) | (g10 >> 8), (b10 << 2) | (b10 >> 8))
    } else if fmt == DXGI_FORMAT_R16G16B16A16_FLOAT {
        let r = f16_to_srgb12(u16::from_le_bytes([src[si], src[si + 1]]));
        let g = f16_to_srgb12(u16::from_le_bytes([src[si + 2], src[si + 3]]));
        let b = f16_to_srgb12(u16::from_le_bytes([src[si + 4], src[si + 5]]));
        (r, g, b)
    } else {
        let b = src[si] as u16;
        let g = src[si + 1] as u16;
        let r = src[si + 2] as u16;
        ((r << 4) | (r >> 4), (g << 4) | (g >> 4), (b << 4) | (b >> 4))
    }
}

#[inline(always)]
fn f16_to_srgb12(h: u16) -> u16 {
    let sign = (h >> 15) & 1;
    if sign != 0 {
        return 0;
    }
    let exp = ((h >> 10) & 0x1F) as i32;
    let mant = (h & 0x3FF) as f32;
    let lin = if exp == 0 {
        (mant / 1024.0) * (2.0f32).powi(-14)
    } else if exp == 31 {
        1.0
    } else {
        (1.0 + mant / 1024.0) * (2.0f32).powi(exp - 15)
    };
    let c = lin.clamp(0.0, 1.0);
    let srgb = if c <= 0.0031308 {
        c * 12.92
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    };
    (srgb * 4095.0 + 0.5).clamp(0.0, 4095.0) as u16
}

pub struct MultiCapturer {
    dups: Vec<SingleDup>,
    pub desk: RECT,
    pub w: u32,
    pub h: u32,
    pub selection: u8,
    pub deep_mode: bool,
    first: bool,
}

impl MultiCapturer {
    pub fn new(selection: u8, depth: BitDepth) -> Result<Self> {
        let want_deep = matches!(depth, BitDepth::Bpc10 | BitDepth::Bpc12);
        let monitors = list_monitors()?;
        if monitors.is_empty() {
            bail!("aucun écran détecté");
        }
        if selection == MON_ALL && monitors.len() > 1 {
            let mut dups = Vec::new();
            let (mut left, mut top, mut right, mut bottom) = (i32::MAX, i32::MAX, i32::MIN, i32::MIN);
            for m in &monitors {
                if let Ok(d) = SingleDup::open(m.id, want_deep) {
                    left = left.min(d.desk.left);
                    top = top.min(d.desk.top);
                    right = right.max(d.desk.right);
                    bottom = bottom.max(d.desk.bottom);
                    dups.push(d);
                }
            }
            if dups.is_empty() {
                bail!("impossible d'ouvrir les écrans");
            }
            Ok(Self {
                dups,
                desk: RECT { left, top, right, bottom },
                w: (right - left) as u32,
                h: (bottom - top) as u32,
                selection: MON_ALL,
                deep_mode: want_deep,
                first: true,
            })
        } else {
            let idx = if (selection as usize) < monitors.len() { selection } else { 0 };
            let d = SingleDup::open(idx, want_deep)?;
            let desk = d.desk;
            let (w, h) = (d.w, d.h);
            Ok(Self {
                dups: vec![d],
                desk,
                w,
                h,
                selection: idx,
                deep_mode: want_deep,
                first: true,
            })
        }
    }

    pub fn cursor_norm(&self) -> (u16, u16) {
        unsafe {
            let mut pt = POINT::default();
            if GetCursorPos(&mut pt).is_ok() {
                let dw = (self.desk.right - self.desk.left).max(1) as i64;
                let dh = (self.desk.bottom - self.desk.top).max(1) as i64;
                if pt.x >= self.desk.left && pt.x < self.desk.right && pt.y >= self.desk.top && pt.y < self.desk.bottom {
                    let nx = (((pt.x - self.desk.left) as i64 * 65535) / (dw - 1).max(1)) as u16;
                    let ny = (((pt.y - self.desk.top) as i64 * 65535) / (dh - 1).max(1)) as u16;
                    return (nx, ny);
                }
            }
            (u16::MAX, u16::MAX)
        }
    }

    pub fn frame(&mut self, timeout_ms: u32, surf: &mut CapturedSurface) -> Result<bool> {
        let (vw, vh) = (self.w as usize, self.h as usize);
        if self.dups.len() == 1 {
            let t = if self.first { 60 } else { timeout_ms };
            let updated = self.dups[0].grab(t, self.deep_mode)?;
            if !updated && !self.first {
                return Ok(false);
            }
            self.first = false;
            surf.w = vw;
            surf.h = vh;
            // Échange de tampons sans réallocation inutile
            surf.rgba8.resize(self.dups[0].cache8.len(), 0);
            surf.rgba8.copy_from_slice(&self.dups[0].cache8);
            if self.deep_mode {
                surf.rgb12.resize(self.dups[0].cache12.len(), 0);
                surf.rgb12.copy_from_slice(&self.dups[0].cache12);
            } else {
                surf.rgb12.clear();
            }
            Ok(true)
        } else {
            let mut any = false;
            for (i, d) in self.dups.iter_mut().enumerate() {
                let t = if self.first { 50 } else if i == 0 { timeout_ms } else { 0 };
                if d.grab(t, self.deep_mode)? {
                    any = true;
                }
            }
            if !any && !self.first {
                return Ok(false);
            }
            self.first = false;
            surf.w = vw;
            surf.h = vh;
            surf.rgba8.resize(vw * vh * 4, 20);
            if self.deep_mode {
                surf.rgb12.resize(vw * vh * 3, 20 << 4);
            } else {
                surf.rgb12.clear();
            }
            for d in &self.dups {
                let ox = (d.desk.left - self.desk.left) as usize;
                let oy = (d.desk.top - self.desk.top) as usize;
                let (dw, dh) = (d.w as usize, d.h as usize);
                for y in 0..dh {
                    let dst8 = ((oy + y) * vw + ox) * 4;
                    let src8 = y * dw * 4;
                    surf.rgba8[dst8..dst8 + dw * 4].copy_from_slice(&d.cache8[src8..src8 + dw * 4]);
                    if self.deep_mode && !d.cache12.is_empty() {
                        let dst12 = ((oy + y) * vw + ox) * 3;
                        let src12 = y * dw * 3;
                        surf.rgb12[dst12..dst12 + dw * 3].copy_from_slice(&d.cache12[src12..src12 + dw * 3]);
                    }
                }
            }
            Ok(true)
        }
    }
}

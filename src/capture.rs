//! Capture d'écran DXGI Desktop Duplication multi-écrans, compatible toutes résolutions,
//! tous ratios (16:9, 16:10, 21:9, 32:9, 4:3) et toutes orientations (Paysage, Portrait 90°/270°, 180°).
use crate::proto::{MonitorDesc, MON_ALL};
use anyhow::{anyhow, bail, Result};
use windows::core::Interface;
use windows::Win32::Foundation::{HMODULE, POINT, RECT};
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;
use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;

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
    staging: Option<(u32, u32, ID3D11Texture2D)>,
    rotation: DXGI_MODE_ROTATION,
    pub desk: RECT,
    pub w: u32,
    pub h: u32,
    cache: Vec<u8>, // dernière image RGBA droite (w * h * 4)
}

impl SingleDup {
    fn open(global_index: u8) -> Result<Self> {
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

            let dup = output.cast::<IDXGIOutput1>()?.DuplicateOutput(&dev)?;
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
                cache: vec![0u8; (w as usize) * (h as usize) * 4],
            })
        }
    }

    /// Capture en RGBA droit (`[R, G, B, 255]`) dans `self.cache`, remis à l'endroit quelle que soit la rotation.
    fn grab(&mut self, timeout_ms: u32) -> Result<bool> {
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
            let (tw, th) = (td.Width, td.Height);

            let need_new = match &self.staging {
                Some((sw, sh, _)) => *sw != tw || *sh != th,
                None => true,
            };
            if need_new {
                let sd = D3D11_TEXTURE2D_DESC {
                    Width: tw,
                    Height: th,
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: DXGI_FORMAT_B8G8R8A8_UNORM,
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
                self.staging = Some((tw, th, st.unwrap()));
            }

            let st_tex = &self.staging.as_ref().unwrap().2;
            self.ctx.CopyResource(st_tex, &tex);
            let _ = self.dup.ReleaseFrame();

            let mut map = D3D11_MAPPED_SUBRESOURCE::default();
            self.ctx.Map(st_tex, 0, D3D11_MAP_READ, 0, Some(&mut map))?;
            let pitch = map.RowPitch as usize;
            let src = std::slice::from_raw_parts(map.pData as *const u8, pitch * th as usize);

            let (dw, dh) = (self.w as usize, self.h as usize);
            self.cache.resize(dw * dh * 4, 0);

            // Conversion BGRA -> RGBA + remise à l'endroit selon l'orientation DXGI
            if tw == self.w && th == self.h && self.rotation != DXGI_MODE_ROTATION_ROTATE180 {
                for y in 0..dh {
                    let srow = &src[y * pitch..y * pitch + dw * 4];
                    let drow = &mut self.cache[y * dw * 4..(y + 1) * dw * 4];
                    for (d, s) in drow.chunks_exact_mut(4).zip(srow.chunks_exact(4)) {
                        d[0] = s[2];
                        d[1] = s[1];
                        d[2] = s[0];
                        d[3] = 255;
                    }
                }
            } else if self.rotation == DXGI_MODE_ROTATION_ROTATE180 && tw == self.w && th == self.h {
                for dy in 0..dh {
                    let sy = th as usize - 1 - dy;
                    let srow = &src[sy * pitch..];
                    let drow = &mut self.cache[dy * dw * 4..(dy + 1) * dw * 4];
                    for dx in 0..dw {
                        let sx = (tw as usize - 1 - dx) * 4;
                        let di = dx * 4;
                        drow[di] = srow[sx + 2];
                        drow[di + 1] = srow[sx + 1];
                        drow[di + 2] = srow[sx];
                        drow[di + 3] = 255;
                    }
                }
            } else if self.rotation == DXGI_MODE_ROTATION_ROTATE270 && tw == self.h && th == self.w {
                for dy in 0..dh {
                    let sx = (tw as usize - 1 - dy) * 4;
                    let drow = &mut self.cache[dy * dw * 4..(dy + 1) * dw * 4];
                    for dx in 0..dw {
                        let sy = dx;
                        let si = sy * pitch + sx;
                        let di = dx * 4;
                        drow[di] = src[si + 2];
                        drow[di + 1] = src[si + 1];
                        drow[di + 2] = src[si];
                        drow[di + 3] = 255;
                    }
                }
            } else if tw == self.h && th == self.w {
                // DXGI_MODE_ROTATION_ROTATE90 (mode Portrait standard Windows)
                for dy in 0..dh {
                    let sx = dy * 4;
                    let drow = &mut self.cache[dy * dw * 4..(dy + 1) * dw * 4];
                    for dx in 0..dw {
                        let sy = th as usize - 1 - dx;
                        let si = sy * pitch + sx;
                        let di = dx * 4;
                        drow[di] = src[si + 2];
                        drow[di + 1] = src[si + 1];
                        drow[di + 2] = src[si];
                        drow[di + 3] = 255;
                    }
                }
            } else {
                // Mise à l'échelle de sécurité si dimensions exotiques
                for dy in 0..dh {
                    let sy = dy * (th as usize) / dh.max(1);
                    let drow = &mut self.cache[dy * dw * 4..(dy + 1) * dw * 4];
                    for dx in 0..dw {
                        let sx = dx * (tw as usize) / dw.max(1);
                        let si = sy * pitch + sx * 4;
                        let di = dx * 4;
                        drow[di] = src[si + 2];
                        drow[di + 1] = src[si + 1];
                        drow[di + 2] = src[si];
                        drow[di + 3] = 255;
                    }
                }
            }

            self.ctx.Unmap(st_tex, 0);
            Ok(true)
        }
    }
}

const D3D_DRIVER_TYPE_UNKNOWN_FOR_ADAPTER: windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE =
    windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE(0);

/// Capture soit un écran individuel (`0..N-1`), soit le bureau étendu complet (`MON_ALL = 255`).
pub struct MultiCapturer {
    dups: Vec<SingleDup>,
    pub desk: RECT,
    pub w: u32,
    pub h: u32,
    pub selection: u8,
    first: bool,
}

impl MultiCapturer {
    pub fn new(selection: u8) -> Result<Self> {
        let monitors = list_monitors()?;
        if monitors.is_empty() {
            bail!("aucun écran détecté");
        }
        if selection == MON_ALL && monitors.len() > 1 {
            let mut dups = Vec::new();
            let mut left = i32::MAX;
            let mut top = i32::MAX;
            let mut right = i32::MIN;
            let mut bottom = i32::MIN;
            for m in &monitors {
                if let Ok(d) = SingleDup::open(m.id) {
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
            let w = (right - left) as u32;
            let h = (bottom - top) as u32;
            Ok(Self {
                dups,
                desk: RECT { left, top, right, bottom },
                w,
                h,
                selection: MON_ALL,
                first: true,
            })
        } else {
            let idx = if (selection as usize) < monitors.len() { selection } else { 0 };
            let d = SingleDup::open(idx)?;
            let desk = d.desk;
            let (w, h) = (d.w, d.h);
            Ok(Self {
                dups: vec![d],
                desk,
                w,
                h,
                selection: idx,
                first: true,
            })
        }
    }

    /// Position actuelle du curseur normalisée `0..65535` dans `self.desk` (ou `u16::MAX` si hors champ).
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

    /// Remplit `out` en RGBA (`w * h * 4`). Retourne `Ok(false)` si aucun pixel n'a bougé.
    pub fn frame(&mut self, timeout_ms: u32, out: &mut Vec<u8>) -> Result<bool> {
        if self.dups.len() == 1 {
            let t = if self.first { 60 } else { timeout_ms };
            let updated = self.dups[0].grab(t)?;
            if !updated && !self.first {
                return Ok(false);
            }
            self.first = false;
            out.resize(self.dups[0].cache.len(), 0);
            out.copy_from_slice(&self.dups[0].cache);
            Ok(true)
        } else {
            let mut any = false;
            for (i, d) in self.dups.iter_mut().enumerate() {
                let t = if self.first { 50 } else if i == 0 { timeout_ms } else { 0 };
                if d.grab(t)? {
                    any = true;
                }
            }
            if !any && !self.first {
                return Ok(false);
            }
            self.first = false;
            let (vw, vh) = (self.w as usize, self.h as usize);
            out.resize(vw * vh * 4, 16); // fond gris anthracite hors écrans
            for d in &self.dups {
                let ox = (d.desk.left - self.desk.left) as usize;
                let oy = (d.desk.top - self.desk.top) as usize;
                let dw = d.w as usize;
                let dh = d.h as usize;
                for y in 0..dh {
                    let dst_start = ((oy + y) * vw + ox) * 4;
                    let src_start = y * dw * 4;
                    out[dst_start..dst_start + dw * 4].copy_from_slice(&d.cache[src_start..src_start + dw * 4]);
                }
            }
            Ok(true)
        }
    }
}

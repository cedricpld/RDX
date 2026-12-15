//! Capture d'écran via DXGI Desktop Duplication (GPU, sans droits admin).
use anyhow::Result;
use windows::core::Interface;
use windows::Win32::Foundation::{HMODULE, RECT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;

pub struct Capturer {
    ctx: ID3D11DeviceContext,
    dup: IDXGIOutputDuplication,
    staging: ID3D11Texture2D,
    pub w: u32,
    pub h: u32,
    pub desk: RECT,
}

pub fn list_monitors() -> Result<Vec<(String, RECT)>> {
    unsafe {
        let f: IDXGIFactory1 = CreateDXGIFactory1()?;
        let mut v = vec![];
        let mut a = 0;
        while let Ok(ad) = f.EnumAdapters1(a) {
            let mut o = 0;
            while let Ok(out) = ad.EnumOutputs(o) {
                let d = out.GetDesc()?;
                let name = String::from_utf16_lossy(&d.DeviceName).trim_end_matches('\0').to_string();
                v.push((name, d.DesktopCoordinates));
                o += 1;
            }
            a += 1;
        }
        Ok(v)
    }
}

impl Capturer {
    pub fn new(mon: u32) -> Result<Self> {
        unsafe {
            let mut dev = None;
            let mut ctx = None;
            D3D11CreateDevice(None, D3D_DRIVER_TYPE_HARDWARE, HMODULE::default(), D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None, D3D11_SDK_VERSION, Some(&mut dev), None, Some(&mut ctx))?;
            let dev: ID3D11Device = dev.unwrap();
            let ctx = ctx.unwrap();
            let adapter = dev.cast::<IDXGIDevice>()?.GetAdapter()?;
            let output = adapter.EnumOutputs(mon)?;
            let desk = output.GetDesc()?.DesktopCoordinates;
            let dup = output.cast::<IDXGIOutput1>()?.DuplicateOutput(&dev)?;
            let dd = dup.GetDesc();
            let (w, h) = (dd.ModeDesc.Width, dd.ModeDesc.Height);
            let td = D3D11_TEXTURE2D_DESC {
                Width: w, Height: h, MipLevels: 1, ArraySize: 1, Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 }, Usage: D3D11_USAGE_STAGING,
                BindFlags: 0, CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32, MiscFlags: 0,
            };
            let mut st = None;
            dev.CreateTexture2D(&td, None, Some(&mut st))?;
            Ok(Self { ctx, dup, staging: st.unwrap(), w, h, desk })
        }
    }

    /// Remplit `out` (BGRA, w*h*4) si une nouvelle image est dispo. Ok(false) = pas de changement.
    pub fn frame(&mut self, timeout_ms: u32, out: &mut Vec<u8>) -> Result<bool> {
        unsafe {
            let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut res: Option<IDXGIResource> = None;
            if let Err(e) = self.dup.AcquireNextFrame(timeout_ms, &mut info, &mut res) {
                if e.code() == DXGI_ERROR_WAIT_TIMEOUT { return Ok(false); }
                return Err(e.into());
            }
            if info.LastPresentTime == 0 {
                self.dup.ReleaseFrame()?;
                return Ok(false); // seul le curseur a bougé
            }
            let tex: ID3D11Texture2D = res.unwrap().cast()?;
            self.ctx.CopyResource(&self.staging, &tex);
            self.dup.ReleaseFrame()?;
            let mut m = D3D11_MAPPED_SUBRESOURCE::default();
            self.ctx.Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut m))?;
            let row = (self.w * 4) as usize;
            out.resize(row * self.h as usize, 0);
            let src = m.pData as *const u8;
            for y in 0..self.h as usize {
                std::ptr::copy_nonoverlapping(src.add(y * m.RowPitch as usize), out.as_mut_ptr().add(y * row), row);
            }
            self.ctx.Unmap(&self.staging, 0);
            Ok(true)
        }
    }
}

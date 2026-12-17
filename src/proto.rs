//! Protocole applicatif binaire RDX v0.3.
use anyhow::{bail, Result};

// Canal 0 (contrôle, entrées & presse-papiers)
pub const AUTH: u8 = 1;           // viewer -> host : [AUTH, totp_utf8...]
pub const AUTH_OK: u8 = 2;        // host -> viewer : [AUTH_OK, ok_u8]
pub const MONITORS_LIST: u8 = 3;  // host -> viewer : nom d'hôte + liste des écrans distants
pub const SELECT_MONITOR: u8 = 5; // viewer -> host : [SELECT_MONITOR, id_u8 (255 = Tous)]
pub const SET_QUALITY: u8 = 6;    // viewer -> host : [SET_QUALITY, codec_u8, bit_depth_u8, quality_u8, max_fps_u8]
pub const CLIP_TEXT: u8 = 7;      // bidirectionnel : [CLIP_TEXT, lz4_utf8...]
pub const CLIP_IMAGE: u8 = 8;     // bidirectionnel : [CLIP_IMAGE, w u32, h u32, raw_len u32, lz4_rgba...]
pub const CLIP_FILES: u8 = 9;     // bidirectionnel : [CLIP_FILES, count u16, [name_len u16, name, len u32, lz4_bytes]...]

pub const MOUSE_MOVE: u8 = 10;    // [MOUSE_MOVE, nx u16, ny u16]
pub const MOUSE_BTN: u8 = 11;     // [MOUSE_BTN, btn u8, down u8]
pub const WHEEL: u8 = 12;         // [WHEEL, dx i16, dy i16]
pub const KEY: u8 = 13;           // [KEY, vk u16, scancode u16, extended u8, down u8]
pub const CURSOR_SHAPE: u8 = 14;  // host -> viewer : [CURSOR_SHAPE, shape_u8]
pub const ALTTAB_OSD: u8 = 15;    // host -> viewer : [ALTTAB_OSD, active_u8, sel_u8, count_u8, [len_u8, utf8...]...]

// Canal 1 (flux vidéo multi-format)
pub const FRAME: u8 = 20;         // [FRAME, mon_sel u8, cur_x u16, cur_y u16, w u32, h u32, n_rects u32, rects...]

pub const MON_ALL: u8 = 255;

// Formats individuels de sous-rectangles vidéo (permet de mixer DCT mouvement + tuiles Sans Perte dans la même trame !)
pub const RECT_DCT_JPEG: u8 = 1;      // DCT rapide (4:4:4 ou 4:2:0)
pub const RECT_LOSSLESS_555: u8 = 2;  // 16-bit neutre symétrique 5:5:5 (zéro dérive verte) + LZ4
pub const RECT_LOSSLESS_8: u8 = 3;    // 8-bit/canal (24/32-bit Standard) planaire delta + LZ4
pub const RECT_LOSSLESS_10: u8 = 4;   // 10-bit/canal (30-bit Deep Color) planaire + LZ4
pub const RECT_LOSSLESS_12: u8 = 5;   // 12-bit/canal (36-bit Studio) planaire + LZ4

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum CodecMode {
    Hybrid = 0,   // 60/120 FPS fluide en mouvement + raffinement Sans Perte automatique à l'arrêt
    Dct444 = 1,   // DCT Chroma 4:4:4 complet continu (texte net + vidéo fluide)
    Dct420 = 2,   // DCT Chroma 4:2:0 continu (bande passante minimale / vidéo plein écran)
    Lossless = 3, // 100 % Sans Perte sur chaque trame
}

impl CodecMode {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => CodecMode::Dct444,
            2 => CodecMode::Dct420,
            3 => CodecMode::Lossless,
            _ => CodecMode::Hybrid,
        }
    }
    pub fn label_tr(self, en: bool) -> &'static str {
        if en {
            match self {
                CodecMode::Hybrid => "Hybrid (60 FPS + auto lossless)",
                CodecMode::Dct444 => "Continuous 4:4:4 (Sharp text & motion)",
                CodecMode::Dct420 => "Continuous 4:2:0 (Video / low bandwidth)",
                CodecMode::Lossless => "Pure Lossless (Planar LZ4)",
            }
        } else {
            match self {
                CodecMode::Hybrid => "Hybride (60 FPS + Sans perte auto)",
                CodecMode::Dct444 => "Continu 4:4:4 (Texte & mouvement)",
                CodecMode::Dct420 => "Continu 4:2:0 (Vidéo / bas débit)",
                CodecMode::Lossless => "Sans perte pur (Planaire LZ4)",
            }
        }
    }
    pub fn short_label_tr(self, en: bool) -> &'static str {
        match self {
            CodecMode::Hybrid => if en { "Hybrid" } else { "Hybride" },
            CodecMode::Dct444 => "4:4:4",
            CodecMode::Dct420 => "4:2:0",
            CodecMode::Lossless => "Lossless",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum BitDepth {
    Bpc8 = 8,     // 8 bits / canal (Standard 24/32-bit)
    Bpc10 = 10,   // 10 bits / canal (Deep Color 30-bit)
    Bpc12 = 12,   // 12 bits / canal (Studio 36-bit)
    Fast16 = 16,  // 16 bits total symétrique 5:5:5 neutre (zéro dominante verte)
}

impl BitDepth {
    pub fn from_u8(v: u8) -> Self {
        match v {
            10 => BitDepth::Bpc10,
            12 => BitDepth::Bpc12,
            16 => BitDepth::Fast16,
            _ => BitDepth::Bpc8,
        }
    }
    pub fn label_tr(self, en: bool) -> &'static str {
        if en {
            match self {
                BitDepth::Fast16 => "16-bit Neutral (fast 5:5:5)",
                BitDepth::Bpc8 => "8-bit / channel (32-bit sRGB)",
                BitDepth::Bpc10 => "10-bit / channel (Deep Color)",
                BitDepth::Bpc12 => "12-bit / channel (Studio HDR)",
            }
        } else {
            match self {
                BitDepth::Fast16 => "16-bit Neutre (5:5:5 rapide)",
                BitDepth::Bpc8 => "8-bit / canal (32-bit sRGB)",
                BitDepth::Bpc10 => "10-bit / canal (Deep Color)",
                BitDepth::Bpc12 => "12-bit / canal (Studio HDR)",
            }
        }
    }
    pub fn short_label(self) -> &'static str {
        match self {
            BitDepth::Fast16 => "16-bit",
            BitDepth::Bpc8 => "8-bpc",
            BitDepth::Bpc10 => "10-bpc",
            BitDepth::Bpc12 => "12-bpc",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct QualityParams {
    pub codec: CodecMode,
    pub depth: BitDepth,
    pub quality: u8, // 30..=100
    pub max_fps: u8, // 30..=120
}

impl Default for QualityParams {
    fn default() -> Self {
        Self {
            codec: CodecMode::Hybrid,
            depth: BitDepth::Bpc8,
            quality: 84,
            max_fps: 60,
        }
    }
}

impl QualityParams {
    pub fn encode(self) -> Vec<u8> {
        vec![
            SET_QUALITY,
            self.codec as u8,
            self.depth as u8,
            self.quality.clamp(30, 100),
            self.max_fps.clamp(15, 120),
        ]
    }
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 5 || b[0] != SET_QUALITY {
            return None;
        }
        Some(Self {
            codec: CodecMode::from_u8(b[1]),
            depth: BitDepth::from_u8(b[2]),
            quality: b[3].clamp(30, 100),
            max_fps: b[4].clamp(15, 120),
        })
    }
}

#[derive(Clone, Debug)]
pub struct MonitorDesc {
    pub id: u8,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    pub portrait: bool,
}

impl MonitorDesc {
    pub fn detail_label_tr(&self, en: bool) -> String {
        if en {
            let orient = if self.portrait { "Portrait" } else { "Landscape" };
            format!("Display {} — {}×{} ({orient})", self.id + 1, self.w, self.h)
        } else {
            let orient = if self.portrait { "Portrait" } else { "Paysage" };
            format!("Écran {} — {}×{} ({orient})", self.id + 1, self.w, self.h)
        }
    }
}

pub fn encode_monitors_with_host(hostname: &str, list: &[MonitorDesc]) -> Vec<u8> {
    let hb = hostname.as_bytes();
    let hlen = hb.len().min(64);
    let mut b = vec![MONITORS_LIST, hlen as u8];
    b.extend_from_slice(&hb[..hlen]);
    b.push(list.len().min(32) as u8);
    for m in list.iter().take(32) {
        b.push(m.id);
        b.extend_from_slice(&m.x.to_le_bytes());
        b.extend_from_slice(&m.y.to_le_bytes());
        b.extend_from_slice(&m.w.to_le_bytes());
        b.extend_from_slice(&m.h.to_le_bytes());
        b.push(m.portrait as u8);
        let nb = m.name.as_bytes();
        let nlen = nb.len().min(64);
        b.push(nlen as u8);
        b.extend_from_slice(&nb[..nlen]);
    }
    b
}

pub fn decode_monitors_with_host(msg: &[u8]) -> Result<(String, Vec<MonitorDesc>)> {
    let mut r = Rd::new(msg);
    if r.u8()? != MONITORS_LIST {
        bail!("tag MONITORS_LIST attendu");
    }
    let hlen = r.u8()? as usize;
    let hostname = String::from_utf8_lossy(r.bytes(hlen)?).into_owned();
    let count = r.u8()? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let id = r.u8()?;
        let x = r.i32()?;
        let y = r.i32()?;
        let w = r.u32()?;
        let h = r.u32()?;
        let portrait = r.u8()? != 0;
        let nlen = r.u8()? as usize;
        let name = String::from_utf8_lossy(r.bytes(nlen)?).into_owned();
        out.push(MonitorDesc { id, name, x, y, w, h, portrait });
    }
    Ok((hostname, out))
}

pub struct Rd<'a> {
    pub b: &'a [u8],
    pub p: usize,
}

impl<'a> Rd<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Rd { b, p: 0 }
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.p + n > self.b.len() {
            bail!("message tronqué");
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.bytes(2)?.try_into()?))
    }
    pub fn i16(&mut self) -> Result<i16> {
        Ok(i16::from_le_bytes(self.bytes(2)?.try_into()?))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into()?))
    }
    pub fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.bytes(4)?.try_into()?))
    }
}

pub fn encode_alttab_osd(state: Option<(usize, &[String])>) -> Vec<u8> {
    match state {
        None => vec![ALTTAB_OSD, 0],
        Some((sel, titles)) => {
            let n = titles.len().min(16);
            let mut b = Vec::with_capacity(4 + n * 32);
            b.push(ALTTAB_OSD);
            b.push(1);
            b.push(sel.min(n.saturating_sub(1)) as u8);
            b.push(n as u8);
            for t in titles.iter().take(n) {
                let mut cut = t.len().min(72);
                while cut > 0 && !t.is_char_boundary(cut) {
                    cut -= 1;
                }
                b.push(cut as u8);
                b.extend_from_slice(&t.as_bytes()[..cut]);
            }
            b
        }
    }
}

pub fn decode_alttab_osd(msg: &[u8]) -> Result<Option<(usize, Vec<String>)>> {
    let mut r = Rd::new(msg);
    if r.u8()? != ALTTAB_OSD {
        bail!("tag ALTTAB_OSD attendu");
    }
    if r.u8()? == 0 {
        return Ok(None);
    }
    let sel = r.u8()? as usize;
    let count = r.u8()? as usize;
    let mut titles = Vec::with_capacity(count.min(24));
    for _ in 0..count {
        let len = r.u8()? as usize;
        titles.push(String::from_utf8_lossy(r.bytes(len)?).into_owned());
    }
    if titles.is_empty() {
        Ok(None)
    } else {
        Ok(Some((sel.min(titles.len() - 1), titles)))
    }
}

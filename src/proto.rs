//! Protocole applicatif binaire RDX v0.2 (transporté dans le canal RUDP chiffré Noise_KK).
use anyhow::{bail, Result};

// Canal 0 (contrôle & entrées prioritaires)
pub const AUTH: u8 = 1;           // viewer -> host : [AUTH, totp_utf8...]
pub const AUTH_OK: u8 = 2;        // host -> viewer : [AUTH_OK, ok_u8]
pub const MONITORS_LIST: u8 = 3;  // host -> viewer : count u8, [id u8, x i32, y i32, w u32, h u32, rot u8, name_len u8, name...]
pub const SELECT_MONITOR: u8 = 5; // viewer -> host : monitor_sel u8 (0..N-1, ou 255 = Tous les écrans)
pub const SET_QUALITY: u8 = 6;    // viewer -> host : color_bits u8 (32 ou 16), max_fps u8

pub const MOUSE_MOVE: u8 = 10;    // nx u16, ny u16 (0..65535 dans l'espace capturé courant)
pub const MOUSE_BTN: u8 = 11;     // btn u8 (0=G,1=D,2=M,3=X1,4=X2), down u8
pub const WHEEL: u8 = 12;         // dx i16, dy i16 (unités WHEEL_DELTA=120)
pub const KEY: u8 = 13;           // scancode u16, extended u8, down u8

// Canal 1 (flux vidéo)
pub const FRAME: u8 = 20;         // [FRAME, fmt u8 (32|16), mon_sel u8, cur_x u16, cur_y u16, w u32, h u32, n_tiles u32, tiles...]

pub const MON_ALL: u8 = 255;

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
    pub fn detail_label(&self) -> String {
        let orient = if self.portrait { "Portrait" } else { "Paysage" };
        format!("Écran {} — {}×{} ({orient})", self.id + 1, self.w, self.h)
    }
}

pub fn encode_monitors(list: &[MonitorDesc]) -> Vec<u8> {
    let mut b = vec![MONITORS_LIST, list.len().min(32) as u8];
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

pub fn decode_monitors(msg: &[u8]) -> Result<Vec<MonitorDesc>> {
    let mut r = Rd::new(msg);
    if r.u8()? != MONITORS_LIST {
        bail!("tag MONITORS_LIST attendu");
    }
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
    Ok(out)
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

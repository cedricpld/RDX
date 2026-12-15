//! Messages applicatifs (binaires, little-endian). Transportés dans le canal Noise.
pub const AUTH: u8 = 1; // viewer -> host : code TOTP
pub const AUTH_OK: u8 = 2; // host -> viewer : u8 ok
pub const FRAME: u8 = 4; // host -> viewer : w u32, h u32, n u32, tuiles [x,y,tw,th u16, len u32, lz4]
pub const MOUSE_MOVE: u8 = 10; // nx u16, ny u16 (0..65535)
pub const MOUSE_BTN: u8 = 11; // btn u8 (0 g,1 d,2 m), down u8
pub const WHEEL: u8 = 12; // delta i32 (unités WHEEL_DELTA)
pub const KEY: u8 = 13; // scancode u16, extended u8, down u8

pub struct Rd<'a> { pub b: &'a [u8], pub p: usize }
impl<'a> Rd<'a> {
    pub fn new(b: &'a [u8]) -> Self { Rd { b, p: 0 } }
    pub fn bytes(&mut self, n: usize) -> anyhow::Result<&'a [u8]> {
        if self.p + n > self.b.len() { anyhow::bail!("message tronqué"); }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    pub fn u8(&mut self) -> anyhow::Result<u8> { Ok(self.bytes(1)?[0]) }
    pub fn u16(&mut self) -> anyhow::Result<u16> { Ok(u16::from_le_bytes(self.bytes(2)?.try_into()?)) }
    pub fn u32(&mut self) -> anyhow::Result<u32> { Ok(u32::from_le_bytes(self.bytes(4)?.try_into()?)) }
    pub fn i32(&mut self) -> anyhow::Result<i32> { Ok(i32::from_le_bytes(self.bytes(4)?.try_into()?)) }
}

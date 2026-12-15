//! Canal chiffré : Noise_KK (authentification mutuelle par clés épinglées)
//! + transport ChaCha20-Poly1305 avec nonces stricts (anti-rejeu / anti-réordonnancement).
use anyhow::{bail, Result};
use snow::{Builder, StatelessTransportState};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

const PATTERN: &str = "Noise_KK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"RDX/0.1";
const MAX_RAW: usize = 65535;
const CHUNK: usize = 65000;
const MAX_MSG: usize = 128 * 1024 * 1024;

pub fn generate_keypair() -> (Vec<u8>, Vec<u8>) {
    let kp = Builder::new(PATTERN.parse().unwrap()).generate_keypair().unwrap();
    (kp.private, kp.public)
}

fn send_raw(s: &mut TcpStream, b: &[u8]) -> Result<()> {
    let mut v = Vec::with_capacity(b.len() + 2);
    v.extend_from_slice(&(b.len() as u16).to_le_bytes());
    v.extend_from_slice(b);
    s.write_all(&v)?;
    Ok(())
}

fn recv_raw(s: &mut TcpStream) -> Result<Vec<u8>> {
    let mut l = [0u8; 2];
    s.read_exact(&mut l)?;
    let n = u16::from_le_bytes(l) as usize;
    let mut v = vec![0u8; n];
    s.read_exact(&mut v)?;
    Ok(v)
}

pub struct SecWriter { s: TcpStream, t: Arc<StatelessTransportState>, nonce: u64, buf: Vec<u8> }
pub struct SecReader { s: TcpStream, t: Arc<StatelessTransportState>, nonce: u64, buf: Vec<u8>, pending: Vec<u8>, pos: usize }

impl SecWriter {
    pub fn send(&mut self, msg: &[u8]) -> Result<()> {
        let mut data = Vec::with_capacity(msg.len() + 4);
        data.extend_from_slice(&(msg.len() as u32).to_le_bytes());
        data.extend_from_slice(msg);
        for c in data.chunks(CHUNK) {
            let n = self.t.write_message(self.nonce, c, &mut self.buf)?;
            self.nonce += 1;
            send_raw(&mut self.s, &self.buf[..n])?;
        }
        Ok(())
    }
}

impl SecReader {
    fn fill(&mut self) -> Result<()> {
        let m = recv_raw(&mut self.s)?;
        let n = self.t.read_message(self.nonce, &m, &mut self.buf)?;
        self.nonce += 1;
        self.pending.drain(..self.pos);
        self.pos = 0;
        self.pending.extend_from_slice(&self.buf[..n]);
        Ok(())
    }
    fn take(&mut self, n: usize) -> Result<Vec<u8>> {
        while self.pending.len() - self.pos < n { self.fill()?; }
        let v = self.pending[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(v)
    }
    pub fn recv(&mut self) -> Result<Vec<u8>> {
        let l = self.take(4)?;
        let n = u32::from_le_bytes(l.try_into().unwrap()) as usize;
        if n > MAX_MSG { bail!("message trop grand"); }
        self.take(n)
    }
}

fn split(s: TcpStream, t: StatelessTransportState) -> Result<(SecWriter, SecReader)> {
    let t = Arc::new(t);
    let w = SecWriter { s: s.try_clone()?, t: t.clone(), nonce: 0, buf: vec![0; MAX_RAW] };
    let r = SecReader { s, t, nonce: 0, buf: vec![0; MAX_RAW], pending: Vec::new(), pos: 0 };
    Ok((w, r))
}

/// Côté viewer (initiateur Noise).
pub fn handshake_initiator(mut s: TcpStream, local_priv: &[u8], remote_pub: &[u8]) -> Result<(SecWriter, SecReader)> {
    let mut hs = Builder::new(PATTERN.parse()?)
        .local_private_key(local_priv).remote_public_key(remote_pub).prologue(PROLOGUE)
        .build_initiator()?;
    let mut buf = vec![0u8; MAX_RAW];
    let n = hs.write_message(&[], &mut buf)?;
    send_raw(&mut s, &buf[..n])?;
    let m = recv_raw(&mut s)?;
    hs.read_message(&m, &mut buf)?;
    split(s, hs.into_stateless_transport_mode()?)
}

/// Côté host (répondeur Noise). Échoue si le pair n'est pas la clé autorisée.
pub fn handshake_responder(mut s: TcpStream, local_priv: &[u8], remote_pub: &[u8]) -> Result<(SecWriter, SecReader)> {
    let mut hs = Builder::new(PATTERN.parse()?)
        .local_private_key(local_priv).remote_public_key(remote_pub).prologue(PROLOGUE)
        .build_responder()?;
    let mut buf = vec![0u8; MAX_RAW];
    let m = recv_raw(&mut s)?;
    hs.read_message(&m, &mut buf)?;
    let n = hs.write_message(&[], &mut buf)?;
    send_raw(&mut s, &buf[..n])?;
    split(s, hs.into_stateless_transport_mode()?)
}

//! Serveur de signalisation UDP minimaliste pour RDX.
//! Écoute sur 0.0.0.0:47801 (ou RDX_SIGNAL_PORT), sans état sur disque.
//! Protocole (paquets UDP) :
//!   Client -> Serveur :
//!     [0x01][32B pubkey]                     -> REGISTER (host s'annonce)
//!     [0x02][32B target_pubkey][32B my_pub]  -> CONNECT  (viewer demande un host)
//!   Serveur -> Client :
//!     [0x81]                                 -> REGISTERED (ack)
//!     [0x82][1B ok][4B ipv4][2B port]        -> PEER (adresse publique de l'autre pair)
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(60);

struct Entry {
    addr: SocketAddr,
    seen: Instant,
}

fn main() {
    let port = std::env::var("RDX_SIGNAL_PORT").unwrap_or_else(|_| "47801".into());
    let sock = UdpSocket::bind(format!("0.0.0.0:{port}")).expect("bind UDP");
    println!("[rdx-signal] écoute sur 0.0.0.0:{port}/udp");

    let mut peers: HashMap<[u8; 32], Entry> = HashMap::new();
    let mut buf = [0u8; 128];
    let mut last_gc = Instant::now();

    loop {
        let Ok((n, src)) = sock.recv_from(&mut buf) else { continue };
        if last_gc.elapsed() > Duration::from_secs(30) {
            peers.retain(|_, e| e.seen.elapsed() < TTL);
            last_gc = Instant::now();
        }
        match (buf.first(), n) {
            (Some(0x01), 33) => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&buf[1..33]);
                peers.insert(key, Entry { addr: src, seen: Instant::now() });
                let _ = sock.send_to(&[0x81], src);
            }
            (Some(0x02), 65) => {
                let mut target = [0u8; 32];
                target.copy_from_slice(&buf[1..33]);
                if let Some(host) = peers.get(&target).filter(|e| e.seen.elapsed() < TTL) {
                    let mut p_to_viewer = [0u8; 8];
                    let mut p_to_host = [0u8; 8];
                    if let (SocketAddr::V4(hv4), SocketAddr::V4(vv4)) = (host.addr, src) {
                        p_to_viewer[0] = 0x82;
                        p_to_viewer[1] = 1;
                        p_to_viewer[2..6].copy_from_slice(&hv4.ip().octets());
                        p_to_viewer[6..8].copy_from_slice(&hv4.port().to_be_bytes());

                        p_to_host[0] = 0x82;
                        p_to_host[1] = 1;
                        p_to_host[2..6].copy_from_slice(&vv4.ip().octets());
                        p_to_host[6..8].copy_from_slice(&vv4.port().to_be_bytes());

                        let _ = sock.send_to(&p_to_viewer, src);
                        let _ = sock.send_to(&p_to_host, host.addr);
                    }
                } else {
                    let _ = sock.send_to(&[0x82, 0, 0, 0, 0, 0, 0, 0], src);
                }
            }
            _ => {}
        }
    }
}

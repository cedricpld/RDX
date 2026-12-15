//! Serveur de signalisation UDP pour RDX (compatible v1 et v2 ICE-lite + relais E2EE de secours).
//! Écoute sur 0.0.0.0:47801 (ou RDX_SIGNAL_PORT), zéro état sur disque.
//!
//! Protocole v1 (rétrocompatible) :
//!   [0x01][32B pubkey]                     -> [0x81]
//!   [0x02][32B target_pub][32B my_pub]     -> [0x82][1B ok][4B ip][2B port]
//!
//! Protocole v2 (multi-candidats LAN + STUN + Observé + Relais chiffré de secours) :
//!   [0x11][32B pub][6B stun][6B lan]       -> [0x91][6B observed]
//!   [0x12][32B target][32B my_pub][6B stun][6B lan]
//!                                          -> [0x92][1B ok][32B peer_pub][6B obs][6B stun][6B lan]
//!   [0x13][32B dest_pub][payload chiffré]  -> transfère [0x93][payload chiffré] à dest_pub
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
struct Entry {
    observed: SocketAddr,
    stun: SocketAddrV4,
    lan: SocketAddrV4,
    v2: bool,
    seen: Instant,
}

fn empty_v4() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)
}

fn decode_ep(b: &[u8]) -> SocketAddrV4 {
    SocketAddrV4::new(
        Ipv4Addr::new(b[0], b[1], b[2], b[3]),
        u16::from_be_bytes([b[4], b[5]]),
    )
}

fn encode_ep(addr: SocketAddr, out: &mut [u8]) {
    match addr {
        SocketAddr::V4(v4) => {
            out[0..4].copy_from_slice(&v4.ip().octets());
            out[4..6].copy_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(_) => out[0..6].fill(0),
    }
}

fn encode_peer_v2(peer_pub: &[u8; 32], e: &Entry) -> [u8; 52] {
    let mut m = [0u8; 52];
    m[0] = 0x92;
    m[1] = 1;
    m[2..34].copy_from_slice(peer_pub);
    encode_ep(e.observed, &mut m[34..40]);
    encode_ep(SocketAddr::V4(e.stun), &mut m[40..46]);
    encode_ep(SocketAddr::V4(e.lan), &mut m[46..52]);
    m
}

fn encode_peer_v1(addr: SocketAddr) -> [u8; 8] {
    let mut m = [0u8; 8];
    m[0] = 0x82;
    if let SocketAddr::V4(v4) = addr {
        m[1] = 1;
        m[2..6].copy_from_slice(&v4.ip().octets());
        m[6..8].copy_from_slice(&v4.port().to_be_bytes());
    }
    m
}

fn main() {
    let port = std::env::var("RDX_SIGNAL_PORT").unwrap_or_else(|_| "47801".into());
    let sock = UdpSocket::bind(format!("0.0.0.0:{port}")).expect("bind UDP");
    println!("[rdx-signal v2] écoute sur 0.0.0.0:{port}/udp");

    let mut peers: HashMap<[u8; 32], Entry> = HashMap::new();
    let mut buf = [0u8; 1500];
    let mut relay_buf = [0u8; 1500];
    let mut last_gc = Instant::now();

    loop {
        let Ok((n, src)) = sock.recv_from(&mut buf) else { continue };
        if last_gc.elapsed() > Duration::from_secs(30) {
            peers.retain(|_, e| e.seen.elapsed() < TTL);
            last_gc = Instant::now();
        }
        match (buf.first().copied(), n) {
            // v1 REGISTER
            (Some(0x01), 33) => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&buf[1..33]);
                peers.insert(key, Entry {
                    observed: src,
                    stun: empty_v4(),
                    lan: empty_v4(),
                    v2: false,
                    seen: Instant::now(),
                });
                let _ = sock.send_to(&[0x81], src);
            }
            // v2 REGISTER
            (Some(0x11), 45) => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&buf[1..33]);
                let stun = decode_ep(&buf[33..39]);
                let lan = decode_ep(&buf[39..45]);
                peers.insert(key, Entry {
                    observed: src,
                    stun,
                    lan,
                    v2: true,
                    seen: Instant::now(),
                });
                let mut ack = [0u8; 7];
                ack[0] = 0x91;
                encode_ep(src, &mut ack[1..7]);
                let _ = sock.send_to(&ack, src);
            }
            // v1 CONNECT
            (Some(0x02), 65) => {
                let mut target = [0u8; 32];
                let mut viewer_key = [0u8; 32];
                target.copy_from_slice(&buf[1..33]);
                viewer_key.copy_from_slice(&buf[33..65]);
                let viewer_entry = Entry {
                    observed: src,
                    stun: empty_v4(),
                    lan: empty_v4(),
                    v2: false,
                    seen: Instant::now(),
                };
                peers.insert(viewer_key, viewer_entry);
                if let Some(&host) = peers.get(&target).filter(|e| e.seen.elapsed() < TTL) {
                    let host_best = if host.stun.port() != 0 { SocketAddr::V4(host.stun) } else { host.observed };
                    let _ = sock.send_to(&encode_peer_v1(host_best), src);
                    if host.v2 {
                        let _ = sock.send_to(&encode_peer_v2(&viewer_key, &viewer_entry), host.observed);
                    } else {
                        let _ = sock.send_to(&encode_peer_v1(src), host.observed);
                    }
                } else {
                    let _ = sock.send_to(&[0x82, 0, 0, 0, 0, 0, 0, 0], src);
                }
            }
            // v2 CONNECT
            (Some(0x12), 77) => {
                let mut target = [0u8; 32];
                let mut viewer_key = [0u8; 32];
                target.copy_from_slice(&buf[1..33]);
                viewer_key.copy_from_slice(&buf[33..65]);
                let viewer_entry = Entry {
                    observed: src,
                    stun: decode_ep(&buf[65..71]),
                    lan: decode_ep(&buf[71..77]),
                    v2: true,
                    seen: Instant::now(),
                };
                peers.insert(viewer_key, viewer_entry);
                if let Some(&host) = peers.get(&target).filter(|e| e.seen.elapsed() < TTL) {
                    let _ = sock.send_to(&encode_peer_v2(&target, &host), src);
                    if host.v2 {
                        let _ = sock.send_to(&encode_peer_v2(&viewer_key, &viewer_entry), host.observed);
                    } else {
                        let viewer_best = if viewer_entry.stun.port() != 0 {
                            SocketAddr::V4(viewer_entry.stun)
                        } else {
                            src
                        };
                        let _ = sock.send_to(&encode_peer_v1(viewer_best), host.observed);
                    }
                } else {
                    let _ = sock.send_to(&[0x92, 0], src);
                }
            }
            // v2 E2EE RELAY (blind forwarding of Noise-authenticated packets)
            (Some(0x13), len) if (34..=1450).contains(&len) => {
                let mut dest = [0u8; 32];
                dest.copy_from_slice(&buf[1..33]);
                if let Some(peer) = peers.get(&dest).filter(|e| e.seen.elapsed() < TTL) {
                    let payload_len = len - 33;
                    relay_buf[0] = 0x93;
                    relay_buf[1..1 + payload_len].copy_from_slice(&buf[33..len]);
                    let _ = sock.send_to(&relay_buf[..1 + payload_len], peer.observed);
                }
            }
            _ => {}
        }
    }
}

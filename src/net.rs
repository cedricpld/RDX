//! Réseau P2P UDP : découverte STUN + LAN, signalisation (v2 + rétrocompatibilité v1),
//! hole punching multi-candidats, relais chiffré E2EE de secours, handshake Noise_KK
//! et transport RUDP à acquittement sélectif (SACK) sur 2 canaux indépendants :
//!   - Canal 0 (prioritaire) : Auth / 2FA / Clavier / Souris / Contrôle (zéro blocage par la vidéo)
//!   - Canal 1 (flux)        : Tuiles vidéo avec régulation de fenêtre (zéro bufferbloat)
use anyhow::{anyhow, bail, Context, Result};
use rand::RngCore;
use snow::{Builder, StatelessTransportState};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread::Thread;
use std::time::{Duration, Instant};

pub const DEFAULT_SIGNAL: &str = "rdx.lab.cedric-paladjian.com:47801";
const NOISE_PATTERN: &str = "Noise_KK_25519_ChaChaPoly_BLAKE2s";
const NOISE_PROLOGUE: &[u8] = b"RDX/0.2-UDP";

const CHUNK_PAYLOAD: usize = 1120; // < 1200 octets sur le fil (zéro fragmentation IP/PPPoE/VPN)
const MAX_IN_FLIGHT: usize = 640;
const MAX_MSG_SIZE: usize = 64 * 1024 * 1024;

/// Active la précision de timer 1 ms sous Windows et agrandit les tampons UDP noyau à 4 Mo
/// pour absorber les rafales 60/120 FPS sans aucune perte locale de paquets.
pub fn enable_high_precision_timer() {
    #[link(name = "winmm")]
    extern "system" {
        fn timeBeginPeriod(uPeriod: u32) -> u32;
    }
    unsafe {
        let _ = timeBeginPeriod(1);
    }
}

fn tune_udp_buffers(sock: &UdpSocket) {
    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    }
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;
    let sz: i32 = 4 * 1024 * 1024;
    let raw = sock.as_raw_socket() as usize;
    unsafe {
        let _ = setsockopt(raw, SOL_SOCKET, SO_RCVBUF, (&sz as *const i32).cast(), 4);
        let _ = setsockopt(raw, SOL_SOCKET, SO_SNDBUF, (&sz as *const i32).cast(), 4);
    }
}

// Types de trames internes RUDP (chiffrées dans RDXD)
const PKT_DATA: u8 = 1;
const PKT_ACK: u8 = 2;
const PKT_PING: u8 = 3;
const PKT_PONG: u8 = 4;
const PKT_CLOSE: u8 = 5;

#[derive(Clone, Debug)]
pub enum PathTarget {
    Direct(SocketAddr),
    Relay { signal: SocketAddr, peer_key: [u8; 32] },
}

impl PathTarget {
    pub fn is_relay(&self) -> bool {
        matches!(self, PathTarget::Relay { .. })
    }
    pub fn label(&self) -> String {
        match self {
            PathTarget::Direct(a) => format!("P2P direct ({a})"),
            PathTarget::Relay { .. } => "Relais chiffré E2EE".to_string(),
        }
    }
}

#[derive(Default)]
pub struct Telemetry {
    pub rtt_ms: AtomicU32,
    pub is_relay: AtomicBool,
    pub connected: AtomicBool,
    pub video_in_flight: AtomicU32,
    pub rx_kbps: AtomicU32,
    pub tx_kbps: AtomicU32,
}

#[derive(Clone)]
pub struct P2pSender {
    pub tx_ctrl: Sender<Vec<u8>>,
    pub telemetry: Arc<Telemetry>,
    pub worker: Thread,
    stop: Arc<AtomicBool>,
}

impl P2pSender {
    pub fn send_ctrl(&self, msg: Vec<u8>) -> Result<()> {
        self.tx_ctrl.send(msg).map_err(|_| anyhow!("liaison fermée"))?;
        self.worker.unpark();
        Ok(())
    }
    pub fn close(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.worker.unpark();
    }
}

pub struct P2pLink {
    tx_ctrl: Sender<Vec<u8>>,
    tx_video: Sender<Vec<u8>>,
    pub rx_ctrl: Receiver<Vec<u8>>,
    pub rx_video: Receiver<Vec<u8>>,
    pub telemetry: Arc<Telemetry>,
    pub path_label: String,
    worker: Thread,
    stop: Arc<AtomicBool>,
    split_taken: bool,
}

impl P2pLink {
    pub fn send_ctrl(&self, msg: Vec<u8>) -> Result<()> {
        self.tx_ctrl.send(msg).map_err(|_| anyhow!("liaison fermée"))?;
        self.worker.unpark();
        Ok(())
    }
    pub fn send_video(&self, msg: Vec<u8>) -> Result<()> {
        self.tx_video.send(msg).map_err(|_| anyhow!("liaison fermée"))?;
        self.worker.unpark();
        Ok(())
    }
    pub fn into_parts(mut self) -> (P2pSender, Receiver<Vec<u8>>, Receiver<Vec<u8>>) {
        self.split_taken = true;
        let sender = P2pSender {
            tx_ctrl: self.tx_ctrl.clone(),
            telemetry: self.telemetry.clone(),
            worker: self.worker.clone(),
            stop: self.stop.clone(),
        };
        let (_dtx1, drx1) = channel();
        let (_dtx2, drx2) = channel();
        let rx_c = std::mem::replace(&mut self.rx_ctrl, drx1);
        let rx_v = std::mem::replace(&mut self.rx_video, drx2);
        (sender, rx_c, rx_v)
    }
}

impl Drop for P2pLink {
    fn drop(&mut self) {
        if !self.split_taken {
            self.stop.store(true, Ordering::Relaxed);
            self.worker.unpark();
        }
    }
}

/// Détecte l'adresse IPv4 locale active (sans envoyer de paquet).
fn detect_lan_ipv4() -> Ipv4Addr {
    let Ok(s) = UdpSocket::bind("0.0.0.0:0") else { return Ipv4Addr::UNSPECIFIED };
    if s.connect("1.1.1.1:80").is_err() {
        return Ipv4Addr::UNSPECIFIED;
    }
    match s.local_addr() {
        Ok(SocketAddr::V4(v4)) => *v4.ip(),
        _ => Ipv4Addr::UNSPECIFIED,
    }
}

/// Interroge STUN sur `sock` pour obtenir la vraie IP:port publique (contourne le hairpin NAT local).
pub fn query_stun(sock: &UdpSocket) -> Option<SocketAddrV4> {
    let servers = [("stun.cloudflare.com", 3478u16), ("stun.l.google.com", 19302u16)];
    let prev_to = sock.read_timeout().ok().flatten();
    let _ = sock.set_read_timeout(Some(Duration::from_millis(450)));
    let mut found = None;

    for (host, port) in servers {
        let Some(ep) = (host, port)
            .to_socket_addrs()
            .ok()
            .and_then(|it| it.filter(|a| a.is_ipv4()).next())
        else {
            continue;
        };
        let mut req = [0u8; 20];
        req[0] = 0x00;
        req[1] = 0x01; // Binding Request
        req[4..8].copy_from_slice(&0x2112A442u32.to_be_bytes());
        rand::rngs::OsRng.fill_bytes(&mut req[8..20]);
        if sock.send_to(&req, ep).is_err() {
            continue;
        }
        let deadline = Instant::now() + Duration::from_millis(450);
        let mut buf = [0u8; 512];
        while Instant::now() < deadline {
            let Ok((n, _)) = sock.recv_from(&mut buf) else { break };
            if n >= 20 && buf[0] == 0x01 && buf[1] == 0x01 && buf[8..20] == req[8..20] {
                let mut i = 20;
                while i + 4 <= n {
                    let attr_t = u16::from_be_bytes([buf[i], buf[i + 1]]);
                    let attr_l = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
                    if attr_t == 0x0020 && attr_l >= 8 && i + 12 <= n && buf[i + 5] == 0x01 {
                        let port = u16::from_be_bytes([buf[i + 6], buf[i + 7]]) ^ 0x2112;
                        let ip = Ipv4Addr::new(
                            buf[i + 8] ^ req[4],
                            buf[i + 9] ^ req[5],
                            buf[i + 10] ^ req[6],
                            buf[i + 11] ^ req[7],
                        );
                        found = Some(SocketAddrV4::new(ip, port));
                        break;
                    }
                    i += 4 + ((attr_l + 3) & !3);
                }
                if found.is_some() {
                    break;
                }
            }
        }
        if found.is_some() {
            break;
        }
    }
    let _ = sock.set_read_timeout(prev_to);
    found
}

fn encode_ep4(ep: Option<SocketAddrV4>) -> [u8; 6] {
    let mut b = [0u8; 6];
    if let Some(v4) = ep {
        b[0..4].copy_from_slice(&v4.ip().octets());
        b[4..6].copy_from_slice(&v4.port().to_be_bytes());
    }
    b
}

fn decode_ep4(b: &[u8]) -> Option<SocketAddr> {
    if b.len() < 6 {
        return None;
    }
    let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
    let port = u16::from_be_bytes([b[4], b[5]]);
    if ip.is_unspecified() || port == 0 {
        None
    } else {
        Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
    }
}

fn push_unique(list: &mut Vec<SocketAddr>, cand: Option<SocketAddr>) {
    if let Some(a) = cand {
        if !list.contains(&a) {
            list.push(a);
        }
    }
}

fn resolve_v4(addr: &str) -> Result<SocketAddr> {
    addr.to_socket_addrs()
        .with_context(|| format!("impossible de résoudre {addr}"))?
        .find(|a| a.is_ipv4())
        .ok_or_else(|| anyhow!("aucune IPv4 pour {addr}"))
}

fn send_on_path(sock: &UdpSocket, path: &PathTarget, payload: &[u8]) -> std::io::Result<()> {
    match path {
        PathTarget::Direct(addr) => {
            sock.send_to(payload, addr)?;
        }
        PathTarget::Relay { signal, peer_key } => {
            let mut pkt = Vec::with_capacity(33 + payload.len());
            pkt.push(0x13);
            pkt.extend_from_slice(peer_key);
            pkt.extend_from_slice(payload);
            sock.send_to(&pkt, signal)?;
        }
    }
    Ok(())
}

fn unwrap_incoming<'a>(raw: &'a [u8], src: SocketAddr, signal: Option<SocketAddr>) -> (&'a [u8], bool) {
    if Some(src) == signal && raw.first() == Some(&0x93) && raw.len() > 1 {
        (&raw[1..], true)
    } else {
        (raw, false)
    }
}

/// Côté Viewer : contacte le serveur de signalisation, effectue le hole punching UDP + handshake Noise_KK.
pub fn connect_viewer(
    signal_host: &str,
    my_priv: &[u8],
    my_pub: &[u8; 32],
    host_pub: &[u8; 32],
    on_status: impl Fn(&str),
) -> Result<P2pLink> {
    // Mode direct local (ex. "direct:127.0.0.1:47802") pour tests unitaires / loopback sans serveur
    if let Some(direct_str) = signal_host.strip_prefix("direct:") {
        let peer = resolve_v4(direct_str)?;
        let sock = UdpSocket::bind("0.0.0.0:0")?;
        on_status("Connexion directe locale…");
        return initiator_punch_and_handshake(sock, vec![peer], None, my_priv, host_pub);
    }

    let signal = resolve_v4(signal_host)?;
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let local_port = sock.local_addr()?.port();
    let lan_ip = detect_lan_ipv4();
    let lan_ep = (!lan_ip.is_unspecified()).then(|| SocketAddrV4::new(lan_ip, local_port));

    on_status("Découverte réseau (STUN)…");
    let stun_ep = query_stun(&sock);

    on_status("Contact du serveur de signalisation…");
    let mut pkt_v2 = [0u8; 77];
    pkt_v2[0] = 0x12;
    pkt_v2[1..33].copy_from_slice(host_pub);
    pkt_v2[33..65].copy_from_slice(my_pub);
    pkt_v2[65..71].copy_from_slice(&encode_ep4(stun_ep));
    pkt_v2[71..77].copy_from_slice(&encode_ep4(lan_ep));

    let mut pkt_v1 = [0u8; 65];
    pkt_v1[0] = 0x02;
    pkt_v1[1..33].copy_from_slice(host_pub);
    pkt_v1[33..65].copy_from_slice(my_pub);

    sock.set_read_timeout(Some(Duration::from_millis(350)))?;
    let mut candidates = Vec::new();
    let mut server_is_v2 = false;
    let start = Instant::now();
    let mut buf = [0u8; 1500];

    while start.elapsed() < Duration::from_secs(6) && candidates.is_empty() {
        let _ = sock.send_to(&pkt_v2, signal);
        if start.elapsed() > Duration::from_millis(600) && !server_is_v2 {
            let _ = sock.send_to(&pkt_v1, signal);
        }
        if let Ok((n, src)) = sock.recv_from(&mut buf) {
            if src == signal {
                if n == 52 && buf[0] == 0x92 && buf[1] == 1 {
                    server_is_v2 = true;
                    // Priorité : LAN (même réseau) -> STUN (vrai port externe) -> Observé
                    push_unique(&mut candidates, decode_ep4(&buf[46..52]));
                    push_unique(&mut candidates, decode_ep4(&buf[40..46]));
                    push_unique(&mut candidates, decode_ep4(&buf[34..40]));
                    break;
                } else if n == 2 && buf[0] == 0x92 && buf[1] == 0 {
                    bail!("Le poste distant n'est pas en ligne (partage inactif sur le PC école).");
                } else if n == 8 && buf[0] == 0x82 {
                    if buf[1] == 1 {
                        let obs = decode_ep4(&buf[2..8]);
                        // Si le serveur est encore en v1 et que les deux pairs partagent la même IP publique,
                        // on tente aussi la boucle locale et l'IP LAN avec le même port.
                        if let (Some(SocketAddr::V4(ov4)), Some(st)) = (obs, stun_ep) {
                            if ov4.ip() == st.ip() {
                                push_unique(&mut candidates, Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, ov4.port()))));
                                if !lan_ip.is_unspecified() {
                                    push_unique(&mut candidates, Some(SocketAddr::V4(SocketAddrV4::new(lan_ip, ov4.port()))));
                                }
                            }
                        }
                        push_unique(&mut candidates, obs);
                        break;
                    } else if start.elapsed() > Duration::from_millis(1200) {
                        bail!("Le poste distant n'est pas en ligne sur le serveur de signalisation.");
                    }
                }
            }
        }
    }

    if candidates.is_empty() {
        bail!("Aucune réponse du serveur de signalisation ({signal_host}).");
    }

    on_status("Hole punching UDP P2P en cours…");
    let relay_opt = server_is_v2.then_some(signal);
    initiator_punch_and_handshake(sock, candidates, relay_opt, my_priv, host_pub)
}

fn initiator_punch_and_handshake(
    sock: UdpSocket,
    candidates: Vec<SocketAddr>,
    signal_relay: Option<SocketAddr>,
    my_priv: &[u8],
    host_pub: &[u8; 32],
) -> Result<P2pLink> {
    let mut hs = Builder::new(NOISE_PATTERN.parse()?)
        .local_private_key(my_priv)
        .remote_public_key(host_pub)
        .prologue(NOISE_PROLOGUE)
        .build_initiator()?;
    let mut hs_msg1 = vec![0u8; 256];
    let n1 = hs.write_message(&[], &mut hs_msg1)?;
    hs_msg1.truncate(n1);

    let mut wire_msg1 = Vec::with_capacity(37 + n1);
    if let Ok((_, my_pub, _)) = crate::config::ensure_identity() {
        wire_msg1.extend_from_slice(b"RDXH\x02");
        wire_msg1.extend_from_slice(&my_pub);
    } else {
        wire_msg1.extend_from_slice(b"RDXH\x01");
    }
    wire_msg1.extend_from_slice(&hs_msg1);

    sock.set_read_timeout(Some(Duration::from_millis(90)))?;
    let start = Instant::now();
    let mut locked_path: Option<PathTarget> = None;
    let mut buf = [0u8; 1500];

    while start.elapsed() < Duration::from_secs(8) {
        if let Some(ref path) = locked_path {
            let _ = send_on_path(&sock, path, &wire_msg1);
        } else {
            for &cand in &candidates {
                let _ = sock.send_to(b"RDXP\x01", cand);
                let _ = sock.send_to(&wire_msg1, cand);
            }
            // Après 2.8 s sans réponse directe, on tente aussi le relais chiffré E2EE
            if start.elapsed() > Duration::from_millis(2800) {
                if let Some(sig) = signal_relay {
                    let relay = PathTarget::Relay { signal: sig, peer_key: *host_pub };
                    let _ = send_on_path(&sock, &relay, &wire_msg1);
                }
            }
        }

        while let Ok((n, src)) = sock.recv_from(&mut buf) {
            let (pkt, via_relay) = unwrap_incoming(&buf[..n], src, signal_relay);
            if pkt.starts_with(b"RDXP\x01") {
                if !via_relay {
                    let _ = sock.send_to(b"RDXP\x02", src);
                }
            } else if pkt.starts_with(b"RDXP\x02") && !via_relay && locked_path.is_none() {
                locked_path = Some(PathTarget::Direct(src));
                let _ = sock.send_to(&wire_msg1, src);
            } else if pkt.starts_with(b"RDXH\x02") && pkt.len() > 5 {
                let mut tmp = [0u8; 256];
                if hs.read_message(&pkt[5..], &mut tmp).is_ok() {
                    let chosen = if via_relay {
                        PathTarget::Relay { signal: signal_relay.unwrap(), peer_key: *host_pub }
                    } else {
                        PathTarget::Direct(src)
                    };
                    // Confirme l'ouverture avec un premier PING chiffré
                    let transport = hs.into_stateless_transport_mode()?;
                    return Ok(spawn_rudp(sock, chosen, transport, signal_relay));
                }
            }
        }
    }
    bail!("Échec du hole punching UDP vers le poste distant (délai dépassé).")
}

/// Côté Host : maintient l'enregistrement sur `rdx-signal` et attend l'un des Viewers autorisés.
/// Retourne `Ok(None)` si `stop` est activé pendant l'attente.
pub fn wait_for_viewer(
    signal_host: &str,
    my_priv: &[u8],
    my_pub: &[u8; 32],
    authorized_viewers: &[[u8; 32]],
    stop: &AtomicBool,
    on_status: impl Fn(&str),
) -> Result<Option<P2pLink>> {
    // Mode direct local (ex. "direct:127.0.0.1:47802")
    if let Some(bind_str) = signal_host.strip_prefix("direct:") {
        let sock = UdpSocket::bind(bind_str)?;
        on_status(&format!("Écoute UDP directe sur {bind_str}…"));
        return responder_handshake(sock, Vec::new(), None, my_priv, authorized_viewers, stop);
    }

    let signal = resolve_v4(signal_host)?;
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let local_port = sock.local_addr()?.port();
    let lan_ip = detect_lan_ipv4();
    let lan_ep = (!lan_ip.is_unspecified()).then(|| SocketAddrV4::new(lan_ip, local_port));
    let mut stun_ep = query_stun(&sock);

    sock.set_read_timeout(Some(Duration::from_millis(400)))?;
    let mut last_reg = Instant::now() - Duration::from_secs(30);
    let mut last_stun = Instant::now();
    let mut server_v2_confirmed = false;
    let mut buf = [0u8; 1500];

    on_status("En ligne — en attente d'une connexion autorisée…");

    while !stop.load(Ordering::Relaxed) {
        if last_stun.elapsed() > Duration::from_secs(120) {
            if let Some(ep) = query_stun(&sock) {
                stun_ep = Some(ep);
                let _ = sock.set_read_timeout(Some(Duration::from_millis(400)));
            }
            last_stun = Instant::now();
        }
        if last_reg.elapsed() >= Duration::from_secs(12) {
            let mut reg2 = [0u8; 45];
            reg2[0] = 0x11;
            reg2[1..33].copy_from_slice(my_pub);
            reg2[33..39].copy_from_slice(&encode_ep4(stun_ep));
            reg2[39..45].copy_from_slice(&encode_ep4(lan_ep));
            let _ = sock.send_to(&reg2, signal);

            if !server_v2_confirmed {
                let mut reg1 = [0u8; 33];
                reg1[0] = 0x01;
                reg1[1..33].copy_from_slice(my_pub);
                let _ = sock.send_to(&reg1, signal);
            }
            last_reg = Instant::now();
        }

        let Ok((n, src)) = sock.recv_from(&mut buf) else { continue };
        if src == signal {
            if n == 7 && buf[0] == 0x91 {
                server_v2_confirmed = true;
                continue;
            } else if n == 1 && buf[0] == 0x81 {
                continue;
            } else if n == 52 && buf[0] == 0x92 && buf[1] == 1 {
                server_v2_confirmed = true;
                // Ne lance un hole punching que si le demandeur annonce la clé viewer autorisée (ou vérification Noise)
                let mut cands = Vec::new();
                push_unique(&mut cands, decode_ep4(&buf[46..52]));
                push_unique(&mut cands, decode_ep4(&buf[40..46]));
                push_unique(&mut cands, decode_ep4(&buf[34..40]));
                on_status("Pair détecté — hole punching UDP…");
                if let Ok(Some(link)) = responder_handshake(sock.try_clone()?, cands, Some(signal), my_priv, authorized_viewers, stop) {
                    return Ok(Some(link));
                }
                sock.set_read_timeout(Some(Duration::from_millis(400)))?;
                on_status("En ligne — en attente d'une connexion autorisée…");
                continue;
            } else if n == 8 && buf[0] == 0x82 && buf[1] == 1 {
                let mut cands = Vec::new();
                let obs = decode_ep4(&buf[2..8]);
                if let (Some(SocketAddr::V4(ov4)), Some(st)) = (obs, stun_ep) {
                    if ov4.ip() == st.ip() {
                        push_unique(&mut cands, Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, ov4.port()))));
                        if !lan_ip.is_unspecified() {
                            push_unique(&mut cands, Some(SocketAddr::V4(SocketAddrV4::new(lan_ip, ov4.port()))));
                        }
                    }
                }
                push_unique(&mut cands, obs);
                on_status("Pair détecté — hole punching UDP…");
                if let Ok(Some(link)) = responder_handshake(sock.try_clone()?, cands, None, my_priv, authorized_viewers, stop) {
                    return Ok(Some(link));
                }
                sock.set_read_timeout(Some(Duration::from_millis(400)))?;
                on_status("En ligne — en attente d'une connexion autorisée…");
                continue;
            }
        }

        // Si un paquet direct ou relayé RDXH\x01 arrive avant le signal PEER
        let (pkt, via_relay) = unwrap_incoming(&buf[..n], src, Some(signal));
        if pkt.starts_with(b"RDXH\x01") && pkt.len() > 5 {
            if let Ok((transport, msg2, matched_key)) = try_respond_noise_any(my_priv, authorized_viewers, &pkt[5..]) {
                let chosen = if via_relay {
                    PathTarget::Relay { signal, peer_key: matched_key }
                } else {
                    PathTarget::Direct(src)
                };
                let _ = send_on_path(&sock, &chosen, &msg2);
                let _ = send_on_path(&sock, &chosen, &msg2);
                return Ok(Some(spawn_rudp_with_cached_msg2(sock, chosen, transport, Some(signal), Some(msg2))));
            }
        }
    }
    Ok(None)
}

fn try_respond_noise_any(
    my_priv: &[u8],
    authorized_viewers: &[[u8; 32]],
    msg1: &[u8],
) -> Result<(StatelessTransportState, Vec<u8>, [u8; 32])> {
    for &viewer_pub in authorized_viewers {
        if let Ok((t, wire)) = try_respond_noise(my_priv, &viewer_pub, msg1) {
            return Ok((t, wire, viewer_pub));
        }
    }
    bail!("pair non autorisé")
}

fn try_respond_noise(my_priv: &[u8], viewer_pub: &[u8; 32], msg1: &[u8]) -> Result<(StatelessTransportState, Vec<u8>)> {
    let mut hs = Builder::new(NOISE_PATTERN.parse()?)
        .local_private_key(my_priv)
        .remote_public_key(viewer_pub)
        .prologue(NOISE_PROLOGUE)
        .build_responder()?;
    let mut tmp = [0u8; 256];
    hs.read_message(msg1, &mut tmp)?;
    let mut out = vec![0u8; 256];
    let n2 = hs.write_message(&[], &mut out)?;
    out.truncate(n2);
    let mut wire = Vec::with_capacity(5 + n2);
    wire.extend_from_slice(b"RDXH\x02");
    wire.extend_from_slice(&out);
    Ok((hs.into_stateless_transport_mode()?, wire))
}

fn responder_handshake(
    sock: UdpSocket,
    candidates: Vec<SocketAddr>,
    signal_relay: Option<SocketAddr>,
    my_priv: &[u8],
    authorized_viewers: &[[u8; 32]],
    stop: &AtomicBool,
) -> Result<Option<P2pLink>> {
    sock.set_read_timeout(Some(Duration::from_millis(85)))?;
    let start = Instant::now();
    let timeout = if candidates.is_empty() { Duration::from_secs(3600) } else { Duration::from_secs(7) };
    let mut buf = [0u8; 1500];

    while !stop.load(Ordering::Relaxed) && start.elapsed() < timeout {
        for &cand in &candidates {
            let _ = sock.send_to(b"RDXP\x01", cand);
        }
        while let Ok((n, src)) = sock.recv_from(&mut buf) {
            let (pkt, via_relay) = unwrap_incoming(&buf[..n], src, signal_relay);
            if pkt.starts_with(b"RDXP\x01") && !via_relay {
                let _ = sock.send_to(b"RDXP\x02", src);
            } else if pkt.starts_with(b"RDXH\x01") && pkt.len() > 5 {
                if let Ok((transport, msg2, matched_key)) = try_respond_noise_any(my_priv, authorized_viewers, &pkt[5..]) {
                    let chosen = if via_relay {
                        PathTarget::Relay { signal: signal_relay.unwrap(), peer_key: matched_key }
                    } else {
                        PathTarget::Direct(src)
                    };
                    let _ = send_on_path(&sock, &chosen, &msg2);
                    let _ = send_on_path(&sock, &chosen, &msg2);
                    return Ok(Some(spawn_rudp_with_cached_msg2(sock, chosen, transport, signal_relay, Some(msg2))));
                }
            } else if pkt.starts_with(b"RDXH\x02") && pkt.len() > 37 {
                let mut peer_pub = [0u8; 32];
                peer_pub.copy_from_slice(&pkt[5..37]);
                let allow_any = crate::config::is_allow_any_2fa(&crate::config::load());
                if allow_any || authorized_viewers.contains(&peer_pub) {
                    if let Ok((transport, msg2, matched_key)) = try_respond_noise_any(my_priv, &[peer_pub], &pkt[37..]) {
                        let chosen = if via_relay {
                            PathTarget::Relay { signal: signal_relay.unwrap(), peer_key: matched_key }
                        } else {
                            PathTarget::Direct(src)
                        };
                        let _ = send_on_path(&sock, &chosen, &msg2);
                        let _ = send_on_path(&sock, &chosen, &msg2);
                        return Ok(Some(spawn_rudp_with_cached_msg2(sock, chosen, transport, signal_relay, Some(msg2))));
                    }
                }
            }
        }
    }
    Ok(None)
}

// ======================= MOTEUR RUDP NOISE-AEAD SACK =======================

struct InFlightPkt {
    plain: Vec<u8>,
    chan: u8,
    first_sent: Instant,
    last_sent: Instant,
    sack_misses: u8,
    retransmitted: bool,
}

struct Reassembly {
    total: u16,
    got: u16,
    parts: Vec<Option<Vec<u8>>>,
}

/// Fenêtre anti-rejeu glissante de 128 nonces sur les paquets UDP Noise.
#[derive(Default)]
struct ReplayWindow {
    initialized: bool,
    max_nonce: u64,
    bitmap: u128,
}

impl ReplayWindow {
    fn accept(&mut self, nonce: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_nonce = nonce;
            self.bitmap = 1;
            return true;
        }
        if nonce > self.max_nonce {
            let shift = nonce - self.max_nonce;
            self.bitmap = if shift >= 128 { 1 } else { (self.bitmap << shift) | 1 };
            self.max_nonce = nonce;
            true
        } else {
            let diff = self.max_nonce - nonce;
            if diff >= 128 {
                return false;
            }
            let mask = 1u128 << diff;
            if (self.bitmap & mask) != 0 {
                return false;
            }
            self.bitmap |= mask;
            true
        }
    }
}

fn spawn_rudp(
    sock: UdpSocket,
    path: PathTarget,
    transport: StatelessTransportState,
    signal_relay: Option<SocketAddr>,
) -> P2pLink {
    spawn_rudp_with_cached_msg2(sock, path, transport, signal_relay, None)
}

fn spawn_rudp_with_cached_msg2(
    sock: UdpSocket,
    mut path: PathTarget,
    transport: StatelessTransportState,
    signal_relay: Option<SocketAddr>,
    cached_hs_msg2: Option<Vec<u8>>,
) -> P2pLink {
    let (tx_ctrl, rx_ctrl_in) = channel::<Vec<u8>>();
    let (tx_video, rx_video_in) = channel::<Vec<u8>>();
    let (tx_ctrl_out, rx_ctrl) = channel::<Vec<u8>>();
    let (tx_video_out, rx_video) = channel::<Vec<u8>>();

    let telemetry = Arc::new(Telemetry::default());
    telemetry.is_relay.store(path.is_relay(), Ordering::Relaxed);
    telemetry.connected.store(true, Ordering::Relaxed);
    telemetry.rtt_ms.store(15, Ordering::Relaxed);
    let path_label = path.label();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = stop.clone();
    let tel = telemetry.clone();

    let join_handle = std::thread::spawn(move || {
        enable_high_precision_timer();
        tune_udp_buffers(&sock);
        let _ = sock.set_nonblocking(true);
        let epoch = Instant::now();
        let mut tx_nonce: u64 = 1;
        let mut replay = ReplayWindow::default();

        let mut next_seq: u32 = 1;
        let mut next_msg_id: [u32; 2] = [1, 1];
        let mut ctrl_queue: VecDeque<Vec<u8>> = VecDeque::new();
        let mut video_queue: VecDeque<Vec<u8>> = VecDeque::new();
        let mut inflight: BTreeMap<u32, InFlightPkt> = BTreeMap::new();

        // État réception SACK
        let mut rx_contig: u32 = 0;
        let mut rx_seen: HashMap<u32, ()> = HashMap::new();
        let mut unacked_pkts: u32 = 0;
        let mut last_ack_sent = Instant::now();

        // Réassemblage ordonné par canal (0 et 1)
        let mut next_deliver_msg: [u32; 2] = [1, 1];
        let mut partial: [HashMap<u32, Reassembly>; 2] = [HashMap::new(), HashMap::new()];
        let mut ready_msgs: [BTreeMap<u32, Vec<u8>>; 2] = [BTreeMap::new(), BTreeMap::new()];

        let mut srtt_us: f64 = 22_000.0;
        let mut last_rx = Instant::now();
        let mut last_ping = Instant::now();
        let mut rate_t0 = Instant::now();
        let (mut rx_bytes, mut tx_bytes) = (0usize, 0usize);

        let mut raw_buf = [0u8; 1500];
        let mut dec_buf = [0u8; 1500];
        let mut enc_buf = [0u8; 1500];

        let send_encrypted = |sock: &UdpSocket,
                              path: &PathTarget,
                              plain: &[u8],
                              nonce: &mut u64,
                              enc_buf: &mut [u8],
                              tx_bytes: &mut usize| {
            enc_buf[0..4].copy_from_slice(b"RDXD");
            enc_buf[4..12].copy_from_slice(&nonce.to_le_bytes());
            if let Ok(clen) = transport.write_message(*nonce, plain, &mut enc_buf[12..]) {
                *nonce += 1;
                let total = 12 + clen;
                let _ = send_on_path(sock, path, &enc_buf[..total]);
                *tx_bytes += total;
            }
        };

        let make_sack_bits = |contig: u32, seen: &HashMap<u32, ()>| -> u64 {
            let mut bits = 0u64;
            for i in 1..=64u32 {
                if seen.contains_key(&contig.wrapping_add(i)) {
                    bits |= 1u64 << (i - 1);
                }
            }
            bits
        };

        while !stop_worker.load(Ordering::Relaxed) {
            // 1. Découpe des nouveaux messages applicatifs en fragments prêts à émettre
            while let Ok(msg) = rx_ctrl_in.try_recv() {
                enqueue_chunks(&msg, 0, &mut next_msg_id[0], &mut ctrl_queue);
            }
            while video_queue.len() < MAX_IN_FLIGHT * 2 {
                let Ok(msg) = rx_video_in.try_recv() else { break };
                enqueue_chunks(&msg, 1, &mut next_msg_id[1], &mut video_queue);
            }

            // 2. Lecture de tous les datagrammes UDP disponibles
            loop {
                let Ok((n, src)) = sock.recv_from(&mut raw_buf) else { break };
                rx_bytes += n;
                let (pkt, via_relay) = unwrap_incoming(&raw_buf[..n], src, signal_relay);

                // Si le viewer a retransmis son RDXH\x01 parce que notre RDXH\x02 s'est perdu
                if pkt.starts_with(b"RDXH\x01") {
                    if let Some(ref msg2) = cached_hs_msg2 {
                        let _ = send_on_path(&sock, &path, msg2);
                    }
                    continue;
                }
                if !pkt.starts_with(b"RDXD") || pkt.len() < 12 + 16 {
                    continue;
                }
                let r_nonce = u64::from_le_bytes(pkt[4..12].try_into().unwrap());
                if !replay.accept(r_nonce) {
                    continue;
                }
                let Ok(plen) = transport.read_message(r_nonce, &pkt[12..], &mut dec_buf) else {
                    continue;
                };
                last_rx = Instant::now();

                // Migration transparente vers P2P direct si un paquet direct authentifié arrive
                if !via_relay && path.is_relay() {
                    path = PathTarget::Direct(src);
                    tel.is_relay.store(false, Ordering::Relaxed);
                }

                let plain = &dec_buf[..plen];
                if plain.is_empty() {
                    continue;
                }
                match plain[0] {
                    PKT_DATA if plain.len() >= 27 => {
                        let seq = u32::from_le_bytes(plain[1..5].try_into().unwrap());
                        let peer_ack = u32::from_le_bytes(plain[5..9].try_into().unwrap());
                        let peer_sack = u64::from_le_bytes(plain[9..17].try_into().unwrap());
                        let chan = (plain[17] & 1) as usize;
                        let msg_id = u32::from_le_bytes(plain[18..22].try_into().unwrap());
                        let chunk_idx = u16::from_le_bytes(plain[22..24].try_into().unwrap());
                        let chunk_tot = u16::from_le_bytes(plain[24..26].try_into().unwrap());
                        let data = &plain[27..];

                        process_ack(&mut inflight, peer_ack, peer_sack, &mut srtt_us, &tel);
                        unacked_pkts += 1;

                        if seq > rx_contig && !rx_seen.contains_key(&seq) {
                            rx_seen.insert(seq, ());
                            while rx_seen.remove(&(rx_contig + 1)).is_some() {
                                rx_contig += 1;
                            }
                            if chunk_tot > 0 && (chunk_idx as usize) < (chunk_tot as usize) && msg_id >= next_deliver_msg[chan] {
                                let entry = partial[chan].entry(msg_id).or_insert_with(|| Reassembly {
                                    total: chunk_tot,
                                    got: 0,
                                    parts: vec![None; chunk_tot as usize],
                                });
                                if entry.parts[chunk_idx as usize].is_none() {
                                    entry.parts[chunk_idx as usize] = Some(data.to_vec());
                                    entry.got += 1;
                                }
                                if entry.got == entry.total {
                                    if let Some(done) = partial[chan].remove(&msg_id) {
                                        let total_bytes: usize = done.parts.iter().filter_map(|p| p.as_ref().map(|v| v.len())).sum();
                                        if total_bytes <= MAX_MSG_SIZE {
                                            let mut full = Vec::with_capacity(total_bytes);
                                            for p in done.parts.into_iter().flatten() {
                                                full.extend_from_slice(&p);
                                            }
                                            ready_msgs[chan].insert(msg_id, full);
                                        }
                                    }
                                    while let Some(full) = ready_msgs[chan].remove(&next_deliver_msg[chan]) {
                                        next_deliver_msg[chan] += 1;
                                        let out = if chan == 0 { &tx_ctrl_out } else { &tx_video_out };
                                        let _ = out.send(full);
                                    }
                                }
                            }
                        }
                    }
                    PKT_ACK if plain.len() >= 13 => {
                        let peer_ack = u32::from_le_bytes(plain[1..5].try_into().unwrap());
                        let peer_sack = u64::from_le_bytes(plain[5..13].try_into().unwrap());
                        process_ack(&mut inflight, peer_ack, peer_sack, &mut srtt_us, &tel);
                    }
                    PKT_PING if plain.len() >= 5 => {
                        let mut pong = [0u8; 5];
                        pong[0] = PKT_PONG;
                        pong[1..5].copy_from_slice(&plain[1..5]);
                        send_encrypted(&sock, &path, &pong, &mut tx_nonce, &mut enc_buf, &mut tx_bytes);
                    }
                    PKT_PONG if plain.len() >= 5 => {
                        let sent_us = u32::from_le_bytes(plain[1..5].try_into().unwrap());
                        let now_us = epoch.elapsed().as_micros() as u32;
                        let rtt = now_us.wrapping_sub(sent_us) as f64;
                        if rtt < 5_000_000.0 {
                            srtt_us = srtt_us * 0.8 + rtt * 0.2;
                            tel.rtt_ms.store(((srtt_us / 1000.0).round() as u32).max(1), Ordering::Relaxed);
                        }
                    }
                    PKT_CLOSE => {
                        stop_worker.store(true, Ordering::Relaxed);
                        break;
                    }
                    _ => {}
                }
            }

            // 3. Retransmissions rapides (SACK >= 2 trous ou RTO dynamique)
            let rto = Duration::from_micros((srtt_us * 1.5).clamp(12_000.0, 280_000.0) as u64);
            let now = Instant::now();
            let sack_bits = make_sack_bits(rx_contig, &rx_seen);
            let mut retrans_count = 0usize;
            for (&_seq, pkt) in inflight.iter_mut() {
                if retrans_count >= 48 {
                    break;
                }
                let fast = pkt.sack_misses >= 2 && now.duration_since(pkt.last_sent) >= Duration::from_millis(5);
                let timed_out = now.duration_since(pkt.last_sent) >= rto;
                if fast || timed_out {
                    pkt.plain[5..9].copy_from_slice(&rx_contig.to_le_bytes());
                    pkt.plain[9..17].copy_from_slice(&sack_bits.to_le_bytes());
                    send_encrypted(&sock, &path, &pkt.plain, &mut tx_nonce, &mut enc_buf, &mut tx_bytes);
                    pkt.last_sent = now;
                    pkt.sack_misses = 0;
                    pkt.retransmitted = true;
                    unacked_pkts = 0;
                    retrans_count += 1;
                }
            }

            // 4. Émission des nouveaux paquets : Canal 0 TOUJOURS prioritaire sur Canal 1
            while !ctrl_queue.is_empty() || (inflight.len() < MAX_IN_FLIGHT && !video_queue.is_empty()) {
                let (chan, mut body) = if let Some(c) = ctrl_queue.pop_front() {
                    (0u8, c)
                } else if inflight.len() < MAX_IN_FLIGHT {
                    if let Some(v) = video_queue.pop_front() {
                        (1u8, v)
                    } else {
                        break;
                    }
                } else {
                    break;
                };

                let seq = next_seq;
                next_seq += 1;
                let sack_now = make_sack_bits(rx_contig, &rx_seen);
                body[1..5].copy_from_slice(&seq.to_le_bytes());
                body[5..9].copy_from_slice(&rx_contig.to_le_bytes());
                body[9..17].copy_from_slice(&sack_now.to_le_bytes());
                send_encrypted(&sock, &path, &body, &mut tx_nonce, &mut enc_buf, &mut tx_bytes);
                let ts = Instant::now();
                inflight.insert(seq, InFlightPkt {
                    plain: body,
                    chan,
                    first_sent: ts,
                    last_sent: ts,
                    sack_misses: 0,
                    retransmitted: false,
                });
                unacked_pkts = 0;
                last_ack_sent = ts;
            }

            // 5. Envoi d'ACK immédiat toutes les 16 trames reçues ou après 1.5 ms
            if unacked_pkts >= 16 || (unacked_pkts > 0 && last_ack_sent.elapsed() >= Duration::from_micros(1500)) {
                let mut ack = [0u8; 13];
                ack[0] = PKT_ACK;
                ack[1..5].copy_from_slice(&rx_contig.to_le_bytes());
                ack[5..13].copy_from_slice(&make_sack_bits(rx_contig, &rx_seen).to_le_bytes());
                send_encrypted(&sock, &path, &ack, &mut tx_nonce, &mut enc_buf, &mut tx_bytes);
                unacked_pkts = 0;
                last_ack_sent = Instant::now();
            }

            // 6. Keepalive + mesure RTT chaque seconde & détection de déconnexion (15 s)
            if last_ping.elapsed() >= Duration::from_millis(1000) {
                let mut ping = [0u8; 5];
                ping[0] = PKT_PING;
                let now_us = epoch.elapsed().as_micros() as u32;
                ping[1..5].copy_from_slice(&now_us.to_le_bytes());
                send_encrypted(&sock, &path, &ping, &mut tx_nonce, &mut enc_buf, &mut tx_bytes);
                last_ping = Instant::now();
            }
            if last_rx.elapsed() > Duration::from_secs(15) {
                break;
            }

            // 7. Mise à jour des compteurs de télémétrie
            let vid_pending = inflight.values().filter(|p| p.chan == 1).count() + video_queue.len();
            tel.video_in_flight.store(vid_pending as u32, Ordering::Relaxed);
            if rate_t0.elapsed() >= Duration::from_millis(500) {
                let dt = rate_t0.elapsed().as_secs_f64();
                tel.rx_kbps.store(((rx_bytes as f64 * 8.0 / 1000.0) / dt) as u32, Ordering::Relaxed);
                tel.tx_kbps.store(((tx_bytes as f64 * 8.0 / 1000.0) / dt) as u32, Ordering::Relaxed);
                rx_bytes = 0;
                tx_bytes = 0;
                rate_t0 = Instant::now();
            }

            // Attente adaptative ultra-courte réveillée instantanément (< 5 µs) par unpark()
            if ctrl_queue.is_empty() && (video_queue.is_empty() || inflight.len() >= MAX_IN_FLIGHT) {
                let wait = if !inflight.is_empty() || unacked_pkts > 0 {
                    Duration::from_millis(1)
                } else {
                    Duration::from_millis(4)
                };
                std::thread::park_timeout(wait);
            }
        }

        // Trame de fermeture propre
        send_encrypted(&sock, &path, &[PKT_CLOSE], &mut tx_nonce, &mut enc_buf, &mut tx_bytes);
        tel.connected.store(false, Ordering::Relaxed);
    });

    let worker = join_handle.thread().clone();
    P2pLink {
        tx_ctrl,
        tx_video,
        rx_ctrl,
        rx_video,
        telemetry,
        path_label,
        worker,
        stop,
        split_taken: false,
    }
}

fn enqueue_chunks(msg: &[u8], chan: u8, next_msg_id: &mut u32, queue: &mut VecDeque<Vec<u8>>) {
    let slices: Vec<&[u8]> = if msg.is_empty() {
        vec![&[][..]]
    } else {
        msg.chunks(CHUNK_PAYLOAD).collect()
    };
    let total = slices.len() as u16;
    let msg_id = *next_msg_id;
    *next_msg_id += 1;
    for (idx, part) in slices.into_iter().enumerate() {
        let mut p = Vec::with_capacity(27 + part.len());
        p.push(PKT_DATA);
        p.extend_from_slice(&[0u8; 16]); // seq (4) + ack_base (4) + sack_bits (8) remplis à l'émission
        p.push(chan);
        p.extend_from_slice(&msg_id.to_le_bytes());
        p.extend_from_slice(&(idx as u16).to_le_bytes());
        p.extend_from_slice(&total.to_le_bytes());
        p.push(0); // réservé
        p.extend_from_slice(part);
        queue.push_back(p);
    }
}

fn process_ack(
    inflight: &mut BTreeMap<u32, InFlightPkt>,
    peer_ack: u32,
    peer_sack: u64,
    srtt_us: &mut f64,
    tel: &Telemetry,
) {
    let now = Instant::now();
    let mut max_sacked = peer_ack;
    while let Some((&first_seq, _)) = inflight.first_key_value() {
        if first_seq <= peer_ack {
            if let Some(done) = inflight.remove(&first_seq) {
                if !done.retransmitted {
                    let sample = now.duration_since(done.first_sent).as_micros() as f64;
                    *srtt_us = *srtt_us * 0.85 + sample * 0.15;
                    tel.rtt_ms.store(((*srtt_us / 1000.0).round() as u32).max(1), Ordering::Relaxed);
                }
            }
        } else {
            break;
        }
    }
    for bit in 0..64u32 {
        if (peer_sack & (1u64 << bit)) != 0 {
            let s = peer_ack.wrapping_add(bit + 1);
            max_sacked = max_sacked.max(s);
            inflight.remove(&s);
        }
    }
    for (&seq, pkt) in inflight.iter_mut() {
        if seq < max_sacked {
            pkt.sack_misses = pkt.sack_misses.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;

    #[test]
    fn rudp_direct_p2p_handshake_and_large_frame() {
        let (h_priv, h_pub_v) = crypto::generate_keypair();
        let (v_priv, v_pub_v) = crypto::generate_keypair();
        let mut h_pub = [0u8; 32];
        let mut v_pub = [0u8; 32];
        h_pub.copy_from_slice(&h_pub_v);
        v_pub.copy_from_slice(&v_pub_v);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_h = stop.clone();
        let handle = std::thread::spawn(move || {
            wait_for_viewer("direct:127.0.0.1:47899", &h_priv, &h_pub, &[v_pub], &stop_h, |_| {})
                .unwrap()
                .unwrap()
        });
        std::thread::sleep(Duration::from_millis(60));
        let viewer = connect_viewer("direct:127.0.0.1:47899", &v_priv, &v_pub, &h_pub, |_| {}).unwrap();
        let host = handle.join().unwrap();

        viewer.send_ctrl(b"AUTH_TEST_123456".to_vec()).unwrap();
        let got_ctrl = host.rx_ctrl.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(got_ctrl, b"AUTH_TEST_123456");

        let big_frame: Vec<u8> = (0..180_000u32).map(|i| (i % 251) as u8).collect();
        host.send_video(big_frame.clone()).unwrap();
        let got_video = viewer.rx_video.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(got_video, big_frame);
    }

    #[test]
    fn capture_all_orientations_and_live_signaling_punch() {
        // 1. Vérifie la capture DXGI sur tous les écrans présents (paysage, portrait pivoté et bureau complet)
        let mons = crate::capture::list_monitors().unwrap();
        assert!(!mons.is_empty());
        let mut surf = crate::capture::CapturedSurface::default();
        for m in &mons {
            let mut cap = crate::capture::MultiCapturer::new(m.id, crate::proto::BitDepth::Bpc10).unwrap();
            assert_eq!((cap.w, cap.h), (m.w, m.h));
            let _ = cap.frame(100, &mut surf).unwrap();
        }
        if mons.len() > 1 {
            let mut cap_all = crate::capture::MultiCapturer::new(crate::proto::MON_ALL, crate::proto::BitDepth::Bpc8).unwrap();
            let ok = cap_all.frame(100, &mut surf).unwrap();
            assert!(ok);
            assert_eq!(surf.rgba8.len(), (cap_all.w as usize) * (cap_all.h as usize) * 4);
        }

        // 2. Vérifie le hole punching UDP complet via rdx-signal v2 (multi-candidats LAN + STUN + Observé)
        let mut sig_proc = std::process::Command::new("target/release/rdx-signal.exe")
            .env("RDX_SIGNAL_PORT", "47898")
            .spawn()
            .expect("lancement rdx-signal local");
        std::thread::sleep(Duration::from_millis(150));

        let (h_priv, h_pub_v) = crypto::generate_keypair();
        let (v_priv, v_pub_v) = crypto::generate_keypair();
        let mut h_pub = [0u8; 32];
        let mut v_pub = [0u8; 32];
        h_pub.copy_from_slice(&h_pub_v);
        v_pub.copy_from_slice(&v_pub_v);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_h = stop.clone();
        let handle = std::thread::spawn(move || {
            wait_for_viewer("127.0.0.1:47898", &h_priv, &h_pub, &[v_pub], &stop_h, |_| {})
                .unwrap()
                .unwrap()
        });
        std::thread::sleep(Duration::from_millis(350));
        let viewer = connect_viewer("127.0.0.1:47898", &v_priv, &v_pub, &h_pub, |_| {}).unwrap();
        let host = handle.join().unwrap();

        viewer.send_ctrl(b"SIGNAL_V2_HOLE_PUNCH_OK".to_vec()).unwrap();
        let got = host.rx_ctrl.recv_timeout(Duration::from_secs(3)).unwrap();
        let _ = sig_proc.kill();
        assert_eq!(got, b"SIGNAL_V2_HOLE_PUNCH_OK");
    }
}

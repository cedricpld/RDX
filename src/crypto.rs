//! Génération des paires de clés statiques X25519 pour le protocole Noise_KK.
use snow::Builder;

const PATTERN: &str = "Noise_KK_25519_ChaChaPoly_BLAKE2s";

pub fn generate_keypair() -> (Vec<u8>, Vec<u8>) {
    let kp = Builder::new(PATTERN.parse().expect("pattern Noise valide"))
        .generate_keypair()
        .expect("génération clé X25519");
    (kp.private, kp.public)
}

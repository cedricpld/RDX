<div align="center">
  <img src="assets/icon.svg" alt="RemDX" width="84" height="84" />
  <h1>RemDX</h1>
  <p><strong>Bureau distant P2P chiffré, ultra-réactif et sans droits admin pour Windows 11</strong></p>
  <p>
    <img src="https://img.shields.io/badge/Windows-11-0078D4?logo=windows&logoColor=white" alt="Windows 11" />
    <img src="https://img.shields.io/badge/Rust-P2P%20%2B%20DXGI-orange?logo=rust&logoColor=white" alt="Rust" />
    <img src="https://img.shields.io/badge/License-GPL--3.0-blue" alt="GPL-3.0" />
    <a href="https://github.com/cedricpld/RDX/releases/latest">
      <img src="https://img.shields.io/github/v/release/cedricpld/RDX?label=Release&color=4CC2FF" alt="Latest Release" />
    </a>
  </p>
</div>

---

Voir [docs/CAHIER_DES_CHARGES.md](docs/CAHIER_DES_CHARGES.md).

## Points clés (v0.2)
- **Zéro redirection de port côté utilisateur** : découverte **STUN + LAN + Signalisation UDP** (`rdx.lab.cedric-paladjian.com:47801` par défaut) et **hole punching UDP P2P** automatique (avec relais chiffré de bout en bout en secours si un réseau bloque le P2P direct).
- **Sécurité de bout en bout** :
  - Authentification mutuelle par clés publiques X25519 épinglées (**Noise_KK**, ChaCha20-Poly1305, BLAKE2s) + fenêtre anti-rejeu glissante 128 bits.
  - **Double authentification TOTP** obligatoire à chaque session (QR Code intégré directement dans l'interface, usage unique par code, verrouillage anti-bruteforce 5 min après 3 échecs).
  - Clé privée et secret TOTP chiffrés via **Windows DPAPI** dans `%APPDATA%\RDX`.
- **Transport RUDP double canal** :
  - **Canal 0 prioritaire** : clavier, souris et changements d'écran envoyés immédiatement sans jamais être ralentis par une trame vidéo.
  - **Canal 1 flux vidéo** : tuiles 64×64 modifiées compressées en LZ4, acquittement sélectif (SACK) et régulation anti-bufferbloat.
- **Qualité & tous formats d'écrans** :
  - Prise en charge Per-Monitor DPI V2, toutes résolutions, tous ratios (16:9, 16:10, 21:9, 4:3) et toutes orientations DXGI (**Paysage, Portrait 90°/270°, 180°**, ou **Tous les écrans** simultanément).
  - Modes **32 bits** (fidélité couleur exacte sans perte) et **16 bits** (RGB565 sans flou chroma, débit réduit de moitié) commutables en direct.
- **Interface & Plein écran façon RDP Windows** :
  - Icône vectorielle [assets/icon.svg](assets/icon.svg) intégrée à l'exécutable `.exe`, à la fenêtre, à l'interface et au **System Tray**.
  - **Maximiser → Plein écran automatique**, raccourcis `Ctrl+Alt+Pause` / `Ctrl+Alt+F11`, et **barre supérieure auto-masquée** dès que le curseur touche le haut de l'écran (changement d'écran `1` / `2` / `Tous`, ratio `Ajuster` / `1:1` / `Remplir`, `32-bit` / `16-bit`, options clavier `Win` / `Alt+Tab`, épingler, réduire `—`, fenêtrer `❐`, déconnecter `✕`).

## Utilisation rapide (100 % graphique)
1. **Installation / compilation** (sans droits admin) : double-clique sur `install.bat` (génère `rdx.exe`).
2. **Sur le PC école** : lance `rdx.exe` → onglet **Ce poste** :
   - Copie la clé publique du poste école.
   - Colle la clé publique de ton PC maison dans *Poste autorisé*.
   - Clique sur **Générer la clé 2FA** et scanne le **QR Code** affiché avec ton téléphone.
   - Active *Lancer automatiquement en arrière-plan (Tray)* puis clique sur **Activer le partage** → **Réduire dans le Tray**.
3. **Sur le PC maison** : lance `rdx.exe` → onglet **Contrôler** :
   - Colle la clé publique du PC école, tape ton code 2FA à 6 chiffres et clique sur **Se connecter au poste**.

## Mise à jour du serveur de signalisation NAS
Le conteneur `rdx-signal` ([src/bin/rdx-signal.rs](src/bin/rdx-signal.rs)) a été enrichi en **v2** (support multi-candidats LAN + STUN + Observé pour traverser le NAT même lorsque ton PC maison est derrière la même Freebox que ton NAS, tout en restant rétrocompatible v1). Pousse la branche `main` sur GitHub pour que GitHub Actions + Watchtower mettent automatiquement ton NAS à jour.

## Code Signing Policy
Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

- **Build & signature** : les binaires officiels (`remdx.exe`) sont compilés et signés exclusivement via GitHub Actions à partir de ce dépôt.
- **Périmètre** : aucun autre binaire compilé localement n'est signé.
- **Équipe** : mainteneur unique (`cedricpld`).

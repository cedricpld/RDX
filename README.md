<div align="center">
  <img src="assets/icon.svg" alt="RemDX" width="84" height="84" />
  <h1>RemDX</h1>
  <p><strong>Encrypted, low-latency P2P remote desktop for Windows 11 — no admin rights required</strong></p>
  <p>
    <img src="https://img.shields.io/badge/Windows-11-0078D4?logo=windows&logoColor=white" alt="Windows 11" />
    <img src="https://img.shields.io/badge/Rust-P2P%20%2B%20DXGI-orange?logo=rust&logoColor=white" alt="Rust" />
    <img src="https://img.shields.io/badge/License-GPL--3.0-blue" alt="GPL-3.0" />
    <a href="https://github.com/cedricpld/RemDX/releases/latest">
      <img src="https://img.shields.io/github/v/release/cedricpld/RemDX?label=Release&color=4CC2FF" alt="Latest Release" />
    </a>
  </p>
</div>

---

## Key Features
- **Zero port forwarding**: automatic **STUN + LAN + UDP signaling** and **P2P UDP hole punching**, with an end-to-end encrypted relay fallback when direct P2P is blocked by strict NATs.
- **End-to-end security**:
  - Mutual authentication using pinned X25519 public keys (**Noise_KK**, ChaCha20-Poly1305, BLAKE2s) with a 128-bit sliding anti-replay window.
  - Mandatory **TOTP 2FA** on every session (built-in QR Code, single-use codes, brute-force lockout).
  - Private keys and TOTP secrets encrypted at rest via **Windows DPAPI** in `%APPDATA%\RDX`.
- **Dual-channel RUDP transport**:
  - **Channel 0 (priority)**: keyboard, mouse, clipboard, and monitor switches delivered immediately without waiting behind video frames.
  - **Channel 1 (video)**: multi-threaded (`rayon`) hybrid 60/120 FPS codec with automatic lossless refinement when still, selective ACK (SACK), and anti-bufferbloat pacing.
- **Color accuracy & multi-monitor**:
  - Per-Monitor DPI V2, all resolutions, aspect ratios (16:9, 16:10, 21:9, 4:3), and DXGI orientations (**Landscape, Portrait 90°/270°, 180°**, or **All displays**).
  - Switchable color depth: **8-bpc** (32-bit sRGB), **10-bpc**, **12-bpc**, and **16-bit** neutral 5:5:5 with uniform lossless flat colors.
- **Native Windows 11 UX & full keyboard capture**:
  - Single portable `.exe` (no admin rights required), system tray integration, FR/EN interface, remote cursor shape sync, and auto-update via GitHub Releases.
  - Auto-hiding RDP-style top bar in fullscreen, bidirectional clipboard (text, screenshots, small files ≤ 10 MB), and isolated low-level keyboard hook capturing `Alt+Tab`, `Win`, `Win+Shift+S`, volume, and media keys without triggering them locally.
  - **Optional Advanced Mode (Windows `SYSTEM` service)**: unlock the remote PC from the lock screen, interact with UAC admin prompts, and trigger the native Windows 11 `Alt+Tab` switcher with live window previews (portable mode uses a built-in Windows 11-style `Alt+Tab` tile HUD).

## Quick Start
1. Download `remdx.exe` from the [Latest Release](https://github.com/cedricpld/RemDX/releases/latest) (or run `install.bat` to build locally).
2. **On the remote PC** (*This PC* tab):
   - Copy its public key.
   - Add the controlling PC's public key under *Add authorized PC*.
   - Click **Generate 2FA** and scan the QR Code with your authenticator app.
   - Click **Enable** (and optionally *To Tray* / *Start automatically with Windows*).
3. **On the local PC** (*Control* tab):
   - Paste the remote PC's public key, enter the 6-digit 2FA code, and click **Connect**.

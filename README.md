<div align="center">

<img src="docs/logo.png" width="96" alt="QuantumGate logo">

# QuantumGate: secure RTSP relay to share CCTV and IP cameras over the internet

**Put your CCTV cameras on the internet, securely, with post-quantum encryption.**

*Self-hosted RTSP proxy · RTSP to RTSPS · remote camera viewing without a cloud or VPN · Hikvision, Dahua, Reolink, Axis, any ONVIF/RTSP camera or NVR*

QuantumGate takes the RTSP streams of IP cameras and NVRs on your private network and publishes them
on your public IP as encrypted **RTSPS** links protected with **ML-KEM (post-quantum) TLS 1.3** and a password.
It's one small program with a web control panel. You don't need a cloud account, a VPN or a monthly fee.

[![CI](https://github.com/SrihariR2004/QuantumGate/actions/workflows/ci.yml/badge.svg)](https://github.com/SrihariR2004/QuantumGate/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Rust](https://img.shields.io/badge/rust-1.88%2B-orange)
![TLS](https://img.shields.io/badge/TLS%201.3-X25519MLKEM768-7c5cff)

<img src="docs/screenshot-dashboard.png" width="860" alt="QuantumGate dashboard">

</div>

---

## Why

Most CCTV cameras speak RTSP, a protocol designed for private networks. People usually expose cameras
to the internet in one of these ways:

* **Port-forwarding the camera itself:** cleartext video, weak camera firmware and default passwords exposed to the whole internet.
* **Vendor clouds (P2P apps):** convenient, but your video goes through a third party and you depend on its app.
* **A VPN:** secure, but every viewer has to install and configure it.

QuantumGate sits between the cameras and the internet. Cameras stay on the LAN and are never directly reachable.
Viewers connect to QuantumGate over **RTSPS (TLS 1.3)** with a password, and QuantumGate fetches each camera
**once**, however many people are watching.

## How it compares

QuantumGate doesn't invent a new protocol. It's standard RTSP over standard TLS 1.3 with the standard hybrid
post-quantum group. What it adds is **strictness and simplicity for CCTV**:

| | QuantumGate | General media servers (MediaMTX, go2rtc, …) | Vendor P2P clouds | VPN |
|---|---|---|---|---|
| Post-quantum key exchange | **Required by default** (refuses classical-only clients) | Often negotiated *if* both sides support it; not enforced | Unknown / vendor-specific | Depends on the VPN |
| Setup | One program, web panel, UPnP | Config files, many options | App account | Client on every viewer |
| Video stays off third-party servers | ✅ | ✅ | ❌ | ✅ |
| Viewer needs only a link + password | ✅ | ✅ | ❌ (vendor app) | ❌ |
| Browser viewing, recording, transcoding | ❌ (roadmap) | ✅ | ✅ | n/a |

If you need a full-featured media server, use MediaMTX or go2rtc; they are mature and excellent.
QuantumGate is for the narrower job of **publishing existing cameras as safely and simply as possible**.

## Features

| | |
|---|---|
| 🛡 **Post-quantum encryption** | TLS 1.3 with hybrid **X25519MLKEM768** key exchange (ML-KEM-768, NIST FIPS 203). "Post-quantum only" mode refuses classical-only clients. |
| 📡 **One camera connection, many viewers** | Each camera is pulled once and its RTP packets are fanned out to every viewer. No re-encoding, near-zero CPU, and the camera is never overloaded. |
| ⚡ **On-demand** | A camera is connected only while someone watches, and released 20 s after the last viewer leaves. Hundreds of cameras cost nothing while idle. |
| 🔑 **Access control** | Digest authentication (Basic only inside TLS), auto-generated strong password, per-camera viewer limits, automatic 10-minute IP ban after 10 wrong passwords. |
| 🙈 **Camera credentials stay private** | Viewers only ever see QuantumGate's own login. Camera addresses and passwords never leave the machine and are masked in the UI and logs. |
| 🌐 **Works behind home routers** | Opens the ports automatically with UPnP and detects your public IP. `--public-host` puts a DDNS name in the links. IPv4 and IPv6. |
| 🖥 **Web control panel** | Add cameras one by one or in bulk, copy viewer links, see who's watching and the upload bandwidth in use. |
| 📈 **Ready to operate** | Prometheus `/metrics`, headless mode for servers, auto-start, systemd unit, Docker image, a single 6.5 MB binary. |

## Use cases

* **Shops, offices and warehouses:** let the owner or a security company watch the NVR from anywhere without exposing the NVR to the internet.
* **Remote sites** (farms, construction sites, solar plants, cell towers): one small PC or Raspberry Pi on site publishes all cameras, connecting only when someone looks.
* **Monitoring centers / VMS integration:** feed remote cameras into Milestone, Frigate, Blue Iris, Shinobi or any NVR as standard RTSPS sources.
* **Residential CCTV:** watch home cameras from a phone (VLC) without a vendor cloud account.
* **Long-lived sensitive footage:** banks, clinics and government sites where recorded traffic must stay confidential against future "harvest now, decrypt later" quantum attacks.
* **Bandwidth-limited uplinks:** many viewers share a single camera stream, and on-demand mode keeps idle cameras off the uplink.

## Screenshots

| Security & settings (light theme) | Viewer access |
|---|---|
| <img src="docs/screenshot-settings.png" alt="Settings"> | <img src="docs/screenshot-access.png" alt="Viewer access"> |

## Quick start

1. **Download** `quantumgate` for your OS from [Releases](https://github.com/SrihariR2004/QuantumGate/releases), or [build it](#build-from-source).
2. **Run it.** The control panel opens in your browser at `http://127.0.0.1:8080`.
3. **Add a camera**, e.g. `rtsp://admin:password@192.168.1.64:554/Streaming/Channels/101`
   (the exact address is in your camera's or NVR's manual).
4. Press **Start sharing** and copy the link:

   ```
   rtsps://viewer:<password>@<your-public-ip>:8322/front-gate
   ```
5. **Watch from anywhere:**

   ```bash
   ffplay -rtsp_transport tcp "rtsps://viewer:<password>@<your-public-ip>:8322/front-gate"
   ```

> **Player support for post-quantum TLS.** "Post-quantum only" is on by default. A player needs a TLS library with
> ML-KEM, such as OpenSSL ≥ 3.5, BoringSSL or rustls. If your player is older, turn off **Post-quantum only**: connections then
> still *prefer* ML-KEM and fall back to classic X25519 only for that player.

## How it works

```mermaid
flowchart LR
  subgraph LAN["Private network"]
    C1[IP camera] --- QG
    C2[NVR] --- QG
    C3[IP camera] --- QG
    QG["QuantumGate<br/>• pulls each camera once (RTSP/TCP)<br/>• fans out RTP packets<br/>• TLS 1.3 + ML-KEM"]
  end
  R[(Home router<br/>UPnP port 8322)]
  QG --- R
  R ==RTSPS / X25519MLKEM768==> V1[Viewer: VLC / FFmpeg]
  R ==RTSPS==> V2[Monitoring center / VMS]
  R ==RTSPS==> V3[Phone]
```

* **Upstream:** QuantumGate connects to the camera with RTSP over TCP (interleaved), handles the camera's Digest/Basic
  authentication, and receives RTP/RTCP packets.
* **Fan-out:** packets go into a per-camera broadcast channel. Every viewer has its own bounded queue, so a slow viewer
  drops its own packets instead of slowing anyone else down.
* **Downstream:** viewers speak standard RTSP 1.0 over TLS 1.3 (`rtsps://`). The SDP is rewritten so nothing about the
  camera (address, paths, credentials) reaches the viewer.

## Security model

| Threat | Mitigation |
|---|---|
| Eavesdropping, now or by a future quantum computer ("harvest now, decrypt later") | TLS 1.3 only, hybrid X25519MLKEM768 key exchange; *post-quantum only* by default |
| Password guessing | Digest auth, 20-char random password, IP banned for 10 min after 10 failures |
| Exposing camera firmware/credentials | Cameras are never reachable from outside; their URLs and passwords stay local and are masked |
| Attacks on the control panel | Listens on `127.0.0.1` only; Host-header check against DNS rebinding; secret token + custom header on every change (CSRF); strict CSP |
| Overload | Global connection cap, per-camera viewer limit, bounded queues, idle timeouts |
| Settings theft | Settings and the TLS key live in the user's private app-data folder (mode 600 on Unix) |

Known limitations, so the claims stay honest:

* The server certificate is **self-signed (ECDSA P-256)**. Players encrypt but can't verify the server's identity
  unless you pin or install the certificate (`tls.crt` in the data folder).
  Post-quantum *signatures* (ML-DSA) are not yet supported by common players.
* **Plain RTSP** (off by default) protects the password with Digest but sends video unencrypted.
* Camera sources must be `rtsp://` (cameras are on the LAN); RTSPS camera sources are planned.

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## FAQ

### How do I view my IP camera or CCTV from outside my home network?
Run QuantumGate on any PC or server on the same network as the camera, add the camera's RTSP URL and press
**Start sharing**. QuantumGate opens the port on your router (UPnP) and gives you an `rtsps://` link that works
from anywhere, in VLC, FFmpeg or any NVR/VMS.

### Is it safe to port-forward my camera's RTSP port 554?
No. Forwarding port 554 exposes the camera's firmware and sends video and passwords in cleartext. With QuantumGate only
QuantumGate is exposed: the stream is encrypted (TLS 1.3), the password uses Digest authentication, repeated
wrong guesses are banned, and the camera itself stays private.

### Can I share an RTSP stream without a cloud service or VPN?
Yes. QuantumGate runs on your own hardware and viewers connect directly to it. No video goes through a third-party
server and viewers don't install anything except a normal media player.

### How do I convert RTSP to RTSPS (RTSP over TLS)?
Add the `rtsp://` camera URL in QuantumGate. It serves the same stream as `rtsps://…:8322/<name>` with TLS 1.3,
without re-encoding.

### What is post-quantum encryption and why use it for CCTV?
Attackers can record encrypted traffic today and decrypt it later once large quantum computers exist ("harvest now,
decrypt later"). QuantumGate uses the hybrid X25519MLKEM768 key exchange, which combines classic X25519 with
ML-KEM-768 (NIST FIPS 203), so recorded footage stays confidential even against that threat.

### Which cameras work?
QuantumGate is built for any camera or NVR that offers a standard RTSP stream (Hikvision, Dahua, Reolink, Axis, Uniview,
TP-Link Tapo, Amcrest, ONVIF cameras…). Video and audio tracks (H.264, H.265, MJPEG, AAC…) are passed through unchanged.
This is an early release: please [report](CONTRIBUTING.md#reporting-camera-compatibility) which cameras you've tested,
so a compatibility list can be built.

### Do many viewers overload the camera?
No. QuantumGate connects to each camera once and copies the packets to every viewer, so 1 or 100 viewers cost the
camera the same.

### Does it work on Windows, Linux, macOS and Raspberry Pi?
Yes. It's a single binary for Windows, Linux and macOS; it builds for ARM (Raspberry Pi) with `cargo build --release`.

## Command line

```
quantumgate [OPTIONS]

  --port <PORT>         Control panel port, localhost only (default 8080)
  --no-browser          Don't open the browser (servers / headless)
  --start               Start sharing immediately
  --public-host <HOST>  Host name or IP to put in viewer links (e.g. a DDNS name)
  --data <DIR>          Folder for settings and the TLS certificate
```

On a headless server, reach the panel through SSH: `ssh -L 8080:127.0.0.1:8080 user@server`, then open `http://127.0.0.1:8080`.

## Monitoring

`GET http://127.0.0.1:8080/metrics` (Prometheus text format):

```
quantumgate_up 1
quantumgate_cameras 4
quantumgate_cameras_live 2
quantumgate_viewers 4
quantumgate_sent_bytes_total 2270156
quantumgate_camera_live{camera="front-gate"} 1
quantumgate_camera_viewers{camera="front-gate"} 3
```

## Deploy as a service

* **Linux (systemd):** see [`deploy/quantumgate.service`](deploy/quantumgate.service).
* **Docker:** see the [`Dockerfile`](Dockerfile). Use host networking so UPnP and the cameras on the LAN are reachable.
* **Windows:** put a shortcut to `quantumgate.exe --start --no-browser` in `shell:startup`, or turn on *Start sharing on launch*.

## Build from source

Requires Rust 1.88+ and a C compiler (for `aws-lc-rs`, which provides ML-KEM). No NASM or CMake needed.

```bash
git clone https://github.com/SrihariR2004/QuantumGate.git
cd QuantumGate
cargo build --release          # → target/release/quantumgate
cargo test                     # unit tests, incl. a real ML-KEM TLS handshake
cargo run --release --example qg_probe -- "rtsps://viewer:PASS@127.0.0.1:8322/front-gate" 10
```

`qg_probe` is a post-quantum test client: it offers **only** X25519MLKEM768, logs in, plays the stream and reports
what was negotiated:

```
TLS: TLSv1_3, key exchange: X25519MLKEM768
playing 1 track(s) for 10s…
received 2469 RTP packets, 2582245 bytes
```

## Project layout

```
src/
  main.rs         CLI, startup, single-instance check
  engine.rs       lifecycle, settings, router ports, stats, metrics
  hub.rs          one feed per camera, on-demand, fan-out
  rtsp/client.rs  pulls a camera (RTSP over TCP, Digest/Basic)
  rtsp/server.rs  serves viewers (RTSP/RTSPS, auth, bans, limits)
  rtsp/mod.rs     RTSP framing, URL, auth and SDP helpers
  tls.rs          TLS 1.3 + ML-KEM configuration, certificate
  router.rs       UPnP port forwarding
  web.rs          control panel API + security guard
web/index.html    the control panel (no external assets)
examples/         qg_probe post-quantum test client
```

## Roadmap

- [ ] Watch in a web browser (HLS / WebRTC over HTTPS)
- [ ] RTSPS camera sources with certificate pinning
- [ ] Let's Encrypt certificates for DDNS host names
- [ ] Per-viewer accounts and per-camera permissions
- [ ] Recording / snapshots

## License

[Apache-2.0](LICENSE). Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

Only share cameras you own or are authorized to share, and follow local privacy and surveillance laws.

<p align="center">
  <img src="assets/icon.png" width="96" height="96" alt="NetPulse icon" />
</p>

<h1 align="center">NetPulse</h1>

<p align="center">
  Lightweight native Windows network monitor for gaming and real-time diagnostics.<br/>
  Built with Rust, <code>egui</code>, Win32 IP Helper, ICMP API, WinHTTP, and Windows ETW.
</p>

<p align="center">
  <a href="https://github.com/centellare/netpulse/actions/workflows/release.yml"><img src="https://github.com/centellare/netpulse/actions/workflows/release.yml/badge.svg" alt="Build Windows"/></a>
  <a href="https://github.com/centellare/netpulse/releases"><img src="https://img.shields.io/github/v/release/centellare/netpulse" alt="Latest Release"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"/></a>
</p>

---

## Why NetPulse?

When playing online games or troubleshooting packet loss, you often need immediate answers without heavy background software:

- **Which adapter is actually routing internet traffic?** (Ethernet, Wi-Fi, or an active VPN/Tunnel)
- **Which apps are talking to the internet, and where?** (Remote IP, port, reverse DNS, ISP/organization, and country)
- **Is the route clean?** (One-click `Tracert` with per-hop owner/ISP and RTT)
- **Is there jitter or packet loss right now?** (Toggleable live `Ping` monitor with sparkline, drop markers, and an always-on-top Mini Overlay)

NetPulse compiles to a **single ~3.7 MB standalone `.exe`** with zero external runtime dependencies and minimal CPU/RAM overhead.

---

## Screenshots

### Main Window (ETW Active, IP Ownership, Ping Graph & Tracert)
<p align="center">
  <img src="assets/screenshot-main.jpg" alt="NetPulse main window screenshot" width="900" />
</p>

### Mini Overlay (Always-on-Top Mode for Gaming)
<p align="center">
  <img src="assets/screenshot-overlay.png" alt="NetPulse Mini Overlay screenshot" width="380" />
</p>

---

## Features

- **Active Internet Interface Detection**
  - Uses `GetBestInterface`, `GetAdaptersAddresses`, and `GetIfEntry2` to highlight the active default internet adapter, local IPv4, gateway, DNS servers, link speed, and live `↓ / ↑` throughput.
  - Automatically flags VPN / tunnel interfaces (`WireGuard`, `OpenVPN`, `Wintun`, `Tailscale`, etc.).
- **Apps & Connections (Hybrid Mode)**
  - **Standard Mode (no UAC required):** enumerates TCP/UDP socket tables (`GetExtendedTcpTable` / `GetExtendedUdpTable`), maps PIDs to process names/paths, and resolves reverse DNS in the background.
  - **ETW Mode (one-click "Enable ETW (Admin)"):** starts a built-in Windows kernel network trace session (`Microsoft-Windows-Kernel-Network`) to capture unconnected **UDP game server IPs** and live per-connection `↓ / ↑` bandwidth—no third-party drivers like Npcap required.
  - Filter by process name, `.exe`, IP, hostname, owner/ISP, country, protocol (`All / TCP / UDP`), or toggle `Internet only` and `Group by app`.
- **IP Ownership & ASN Lookup**
  - Labels private/special ranges locally (`Local Network (LAN)`, `Carrier-Grade NAT (CGNAT)`, `Localhost`).
  - Batches public IP lookups in the background via native Windows `WinHTTP` (`ip-api.com/batch` with `ipwho.is` fallback) to display organization, ISP, ASN, and country in **Apps & Connections**, **Ping Monitor**, and every hop of **Tracert**.
- **Ping Monitor & Mini Overlay**
  - Toggleable continuous ICMP ping (`250ms` / `500ms` / `1s` intervals) using Win32 `IcmpSendEcho` / `Icmp6SendEcho2`.
  - Tracks current RTT, min/avg/max, jitter, packet loss %, and plots a live chart with red markers on dropped packets.
  - **Mini Overlay** + **Always on Top** mode keeps a compact adapter + ping readout visible while gaming.
- **Native Tracert**
  - Runs TTL `1..30` ICMP probes directly via Win32 ICMP API (no flashing `cmd.exe` windows) and shows each hop's IP, hostname, owner/ISP, and 3 RTT probes.

---

## Installation

Download the latest standalone `netpulse.exe` from the [Releases](https://github.com/centellare/netpulse/releases) page and run it—no installer or external runtime required.

---

## Building from Source (Windows)

### Prerequisites
- [Rust](https://rustup.rs/) (`stable-x86_64-pc-windows-msvc` or `stable-x86_64-pc-windows-gnu`)
- On MSVC: Visual Studio Build Tools (C++ workload + Windows SDK)
- On GNU: MinGW-w64 (`gcc`, `as`, `dlltool`, `windres`, e.g. `w64devkit`)

### Build & Run
```powershell
git clone https://github.com/centellare/netpulse.git
cd netpulse
cargo test
cargo build --release
```

The standalone binary will be at `target\release\netpulse.exe`.

---

## Privacy & Network Note

- All packet/connection monitoring runs locally using standard Windows APIs (`iphlpapi.dll` and built-in Windows ETW).
- To show IP ownership/ISP/country labels, public remote IPs visible in your connections, ping target, or traceroute hops are queried asynchronously against `ip-api.com` (and `ipwho.is` as fallback). Private/LAN IPs are never sent externally.

---

## License

Licensed under the [MIT License](LICENSE).

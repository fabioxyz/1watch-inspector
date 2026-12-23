# +1WATCH — Live Connection & Suspicious Activity Inspector

> See every app connecting to the internet from your Windows PC in real time — **zero external dependencies**, read-only, with heuristic suspicious-activity alerts and a sleek dark/red dashboard.

![Node.js](https://img.shields.io/badge/Node.js-18%2B-339933?style=for-the-badge&logo=node.js&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-ZERO-ff3b4d?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-5865F2?style=for-the-badge)

---

## Features

- **👁️ Live Process → Connection Mapping:** Inspects active IPv4 & IPv6 TCP connections on Windows using native `netstat -ano` + `tasklist` (works without admin rights or WMI quirks) and displays the exact app name, PID, executable path, remote endpoint, and state.
- **🚨 Heuristic Risk Detection:** Transparently flags suspicious patterns such as:
  - Executables running from `Temp`, `Downloads`, or `Public` folders
  - Outbound connections to uncommon/high-risk ports (`4444`, `1337`, `31337`, etc.)
  - Scripting/system hosts (`powershell.exe`, `cmd.exe`, `mshta.exe`, `rundll32.exe`) making external connections
  - Sudden outbound connection bursts
- **🔐 Authenticode Signature Verification:** Checks Windows digital signatures (`Get-AuthenticodeSignature`, cached) and flags unsigned executables talking to the internet.
- **📈 Live Activity Graph & Event Timeline:** Real-time dual-line SVG chart (outbound vs high-risk connections) plus a live feed of new connections, alerts, and closed sockets.
- **✅ One-Click Whitelist (`Trust`):** Silence trusted apps locally in `whitelist.json` (gitignored) to focus only on unknown or suspicious activity.
- **🌐 On-Demand Reverse DNS (`Lookup DNS`):** Privacy-first — never resolves IPs automatically; only runs when you click.
- **🔔 Optional Discord Webhook Alerts:** Fires red embeds on NEW high-risk connections when `DISCORD_WEBHOOK_URL` is configured in `.env`.
- **🛡️ Safe & Read-Only:** Zero kernel drivers, zero packet sniffing, binds strictly to `127.0.0.1`, and includes a **`--demo` mode** with 100% synthetic RFC 5737 IPs for safe testing or video recording.
- **⚡ Zero Dependencies:** No `npm install` needed — runs immediately with Node.js 18+.

> **Disclaimer:** `+1WATCH` is a transparent local connection inspector and suspicious-activity monitor, not a replacement for full antivirus software.

---

## Desktop App (Tauri v2 — 2.7 MB Native `.exe`)

Run the prebuilt standalone executable (`dist/+1WATCH.exe`) with **no Node.js required**, or build it yourself:

```bash
cd src-tauri
cargo build --release
```

Pass `--demo` (`+1WATCH.exe --demo`) or click **Switch to Demo** in the header to test safely with 100% synthetic RFC 5737 traffic.

---

## Quick Start (Web Mode — No `npm install` Required)

```bash
git clone https://github.com/fabioxyz/1watch-inspector.git
cd 1watch-inspector

# Live Windows scan (read-only)
npm start

# Safe synthetic demo mode (never exposes your real IPs or apps)
npm run demo
```

Open **`http://127.0.0.1:3050`** in your browser.

---

## Run Tests
```bash
npm test
```

---

## License

MIT — built by **[@bigbotdp](https://www.youtube.com/@bigbotdp)**.

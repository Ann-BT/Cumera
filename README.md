# Cumera

Security audit toolkit for IP cameras and NVR/DVR systems. It probes the
protocols a camera actually exposes — RTSP, ONVIF, SSH, HTTPS, SNMPv3, SMTP/SFTP
alarm clients — and reports where the device's crypto, auth, or lockout
behavior falls short.

Built against real hardware (Axis, Dahua, Oryza, Comelit, FPT Play) rather
than spec sheets. Vendor quirks are isolated in `adapters/`, so adding a new
camera model doesn't touch the audit logic.

## What it does

**Protocol & crypto audits**
- `tool1_tls_scanner.py` — TLS version/cipher enumeration, weak-suite and
  downgrade checks on any TLS port (RTSPS, HTTPS, SMTPS).
- `tool2_unencrypted_protocols.py` — flags cleartext auth on protocols that
  should be encrypted (HTTP, Telnet, unencrypted RTSP, legacy SNMP).
- `tool5_snmpv3_auditor.py` — walks SNMPv3 authPriv combinations, checks for
  silent downgrade to SNMPv1/v2c.
- `tool21_authmech_auditor.py` — aggregates auth-mechanism findings across
  every exposed service into one report.
- `tool24_firmware_signing_auditor.py` — unpacks firmware images and checks
  for signature verification, embedded keys, and known weak crypto.

**Brute-force / lockout testing**
- `tool9_bruteforce_checker.py`, `tool15_ssh_lockout.py`,
  `tool16_web_lockout.py`, `tool10_rtsp_lockout.py`,
  `tool11_onvif_lockout.py` — hammer each login surface (web admin, SSH,
  RTSP, ONVIF SOAP) and check whether the device actually locks out or rate-
  limits after repeated failures.
- `tool23_mass_reconnect_stress.py` — opens many concurrent sessions to see
  how the device behaves under connection-count pressure.

**Input validation**
- `tool18_api_input_validation.py`, `tool22_login_input_validation.py`,
  `tool19_csrf_token_auditor.py` — path traversal, command injection, and
  CSRF token checks against the device's HTTP API and login forms.

**Client/receiver simulators** — stand in for the server side of protocols
the camera connects *out* to, so you can capture exactly what credentials
and ciphers it sends:
- `tool3_sftp_receiver.py` (SFTP/SSH server), `tool4_smtp_receiver.py` (SMTP
  server), `tool6_alarm_receiver.py` (webhook/alarm receiver),
  `tool_all_receivers.py` (runs all three at once).

**Live traffic verification**
- `tool14_rtsp_wireshark_verifier.py` — drives an actual RTSP session and
  captures the packets so the handshake/auth claims can be checked against
  real PCAP evidence, not just a report.
- `pcap_recorder.py` / `captures/` — raw packet capture helpers.

**Discovery & orchestration**
- `tool7_onvif_discover.py` — WS-Discovery scan for ONVIF devices on the LAN.
- `tool8_master_audit.py` — runs the full suite against one target and
  produces a combined report.
- `onvif_manager.py`, `camera_manager.py`, `cam_auto_link.py` — ONVIF
  session handling, device inventory, and auto-pairing snapshot/RTSP URLs.

Each tool runs standalone (`python toolN_whatever.py --help`) or through the
dashboard/menu below.

## Interfaces

- **Web dashboard** (`toolkit_web_server.py`, FastAPI + WebSocket) — live
  test output, PCAP viewer, report browser.
- **Terminal UI** (`toolkit_app.py --cli` / `toolkit_menu.py`, built on
  `textual`/`rich`) — same test suite, no browser needed.
- **Scripted/CLI** — every `toolN_*.py` takes a target IP and credentials
  directly, for use in your own scripts or CI.

## Install & run

### Windows

Prerequisites (needed for PCAP capture and port/cipher scanning):
- [Python ≥ 3.9](https://www.python.org/downloads/) — tick "Add python.exe
  to PATH" during install.
- [Wireshark](https://www.wireshark.org/download.html) (with **Npcap**) —
  provides `tshark` for packet capture.
- [Nmap](https://nmap.org/download.html) — port scanning and cipher
  enumeration.

`setup.bat` checks for Wireshark/Nmap and warns if either is missing; it
won't block the install, but PCAP capture and port scans won't work without
them.

```powershell
setup.bat      # first-time install
run_app.bat    # launch
update.bat     # pull latest + reinstall deps
```

### Linux / macOS

```bash
./setup.sh
./run_app.sh          # web dashboard
./run_app.sh --cli     # terminal UI
./run_suite.sh         # run the full audit suite non-interactively
```

Update with the **Update** button in the app, or `git pull origin main`.

## Configuration

Copy `config.example.json` to `config.json` and fill in your target's IP,
credentials, and which adapter/profile to use. `profiles/` holds known
per-model quirks (RTSP paths, ONVIF ports, auth schemes) for the cameras
already tested; `adapters/` is where that vendor-specific behavior lives in
code.

## Requirements

Python dependencies are in `requirements.txt`: `cryptography`, `paramiko`
(SFTP/SSH server), `pysnmp` (SNMPv3), `scapy` (packet capture/DPI),
`requests`, `rich`/`textual` (TUI), `fastapi`/`uvicorn`/`websockets` (web
backend).

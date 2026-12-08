#!/usr/bin/env python3
"""
tool23_client_cipher_enum.py
Bóc tách (Enum) danh sách Cipher Suite từ gói tin TLS Client Hello (Client-initiated TLS)
của Camera (App Client / Cloud / P2P / Outbound TLS) bằng tshark.
Hỗ trợ cả bắt trực tiếp (--live) và phân tích file có sẵn (--pcap).
"""

import argparse
import json
import os
import subprocess
import sys
from typing import Any, Dict, List, Optional

try:
    from rich.console import Console
    from rich.table import Table
    console = Console()
    HAS_RICH = True
except ImportError:
    HAS_RICH = False
    class _PlainConsole:
        def print(self, msg: Any, *args: Any, **kwargs: Any) -> None:
            print(msg)
    console = _PlainConsole()

TOOLKIT_DIR = os.path.dirname(os.path.abspath(__file__))
if TOOLKIT_DIR not in sys.path:
    sys.path.insert(0, TOOLKIT_DIR)

try:
    from toolkit_config import load_config
    _cfg = load_config()
    DEFAULT_DUT_IP = _cfg.get("dut_ip", "192.168.99.184")
    DEFAULT_IFACE = _cfg.get("interface", "eth0")
except Exception:
    DEFAULT_DUT_IP = "192.168.99.184"
    DEFAULT_IFACE = "any"

WEAK_KEYWORDS = ("NULL", "EXPORT", "RC4", "DES", "3DES", "MD5", "ANON")
LEGACY_KEYWORDS = ("CBC", "SHA)", "_SHA_")


def classify_cipher(cipher_name: str) -> str:
    upper = cipher_name.upper()
    if "EMPTY_RENEGOTIATION_INFO_SCSV" in upper:
        return "SCSV"
    if any(k in upper for k in WEAK_KEYWORDS):
        return "WEAK"
    if any(k in upper for k in ("GCM", "CHACHA20", "POLY1305", "CCM", "TLS_AES_")):
        return "STRONG"
    if any(k in upper for k in LEGACY_KEYWORDS):
        return "LEGACY"
    return "OK"


def parse_client_hello_tshark(
    pcap_path: Optional[str] = None,
    dut_ip: str = DEFAULT_DUT_IP,
    iface: str = DEFAULT_IFACE,
    wait_sec: int = 15,
) -> List[Dict[str, Any]]:
    from pcap_recorder import find_wireshark_tool_bin
    display_filter = f"tls.handshake.type == 1 and ip.src == {dut_ip}"
    cmd = [find_wireshark_tool_bin("tshark")]
    if pcap_path:
        cmd.extend(["-r", pcap_path])
    else:
        cmd.extend(["-i", iface, "-a", f"duration:{wait_sec}"])

    cmd.extend([
        "-Y", display_filter,
        "-T", "fields",
        "-E", "separator=|",
        "-e", "frame.number",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.dstport",
        "-e", "tls.handshake.version",
        "-e", "tls.handshake.ciphersuite",
    ])

    if not pcap_path:
        console.print(f"[*] Đang bắt TLS Client Hello từ {dut_ip} trên {iface} trong {wait_sec}s...")
    else:
        console.print(f"[*] Đang phân tích {pcap_path} (filter: {display_filter})...")

    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0 and proc.stderr.strip():
        console.print(f"[yellow][!] tshark: {proc.stderr.strip()}[/yellow]")

    results: List[Dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        parts = line.split("|")
        if len(parts) < 6:
            continue
        frame_no, src_ip, dst_ip, dst_port, tls_ver, ciphers_raw = parts[:6]
        ciphers = [c.strip() for c in ciphers_raw.split(",") if c.strip()]
        results.append({
            "frame": frame_no.strip(),
            "src_ip": src_ip.strip(),
            "dst_ip": dst_ip.strip(),
            "dst_port": dst_port.strip(),
            "tls_version": tls_ver.strip(),
            "ciphers": ciphers,
        })
    return results


def render_results(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not records:
        console.print("[yellow][!] Không tìm thấy gói tin TLS Client Hello nào từ DUT.[/yellow]")
        return {"status": "WARN", "client_hellos": 0, "unique_ciphers": []}

    unique_ciphers: List[str] = []
    seen = set()
    endpoints = set()
    for r in records:
        endpoints.add(f"{r['dst_ip']}:{r['dst_port']} (TLS {r['tls_version']})")
        for c in r["ciphers"]:
            if c not in seen:
                seen.add(c)
                unique_ciphers.append(c)

    weak_found = []
    if HAS_RICH:
        table = Table(title=f"TLS Client Hello Cipher Suites ({len(records)} gói tin)")
        table.add_column("Cipher Suite", style="cyan")
        table.add_column("Đánh giá", style="bold")
        for c in unique_ciphers:
            grade = classify_cipher(c)
            if grade == "WEAK":
                weak_found.append(c)
                table.add_row(c, "[red]WEAK (Không đạt)[/red]")
            elif grade == "STRONG":
                table.add_row(c, "[green]STRONG (SOGIS/AEAD)[/green]")
            elif grade == "SCSV":
                table.add_row(c, "[dim]SCSV (Renegotiation)[/dim]")
            elif grade == "LEGACY":
                table.add_row(c, "[yellow]LEGACY (CBC/SHA1)[/yellow]")
            else:
                table.add_row(c, "[white]OK[/white]")
        console.print(f"[*] Đích kết nối phát hiện: {', '.join(sorted(endpoints))}")
        console.print(table)
    else:
        print(f"[*] Đích kết nối phát hiện: {', '.join(sorted(endpoints))}")
        for c in unique_ciphers:
            grade = classify_cipher(c)
            if grade == "WEAK":
                weak_found.append(c)
            print(f"  - {c} : {grade}")

    status = "FAIL" if weak_found else "PASS"
    return {
        "status": status,
        "client_hellos": len(records),
        "endpoints": sorted(endpoints),
        "unique_ciphers": unique_ciphers,
        "weak_ciphers": weak_found,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Enum TLS Cipher Suites từ Client Hello của Camera (App Client / Cloud / Outbound TLS)"
    )
    parser.add_argument("--ip", default=DEFAULT_DUT_IP, help=f"IP camera (mặc định: {DEFAULT_DUT_IP})")
    parser.add_argument("--iface", default=DEFAULT_IFACE, help=f"Interface bắt gói tin (mặc định: {DEFAULT_IFACE})")
    parser.add_argument("--wait", type=int, default=15, help="Thời gian bắt live (giây, mặc định: 15)")
    parser.add_argument("--pcap", default=None, help="Đường dẫn file .pcap / .pcapng có sẵn để phân tích")
    parser.add_argument("--json", action="store_true", help="Xuất kết quả dạng JSON")
    args = parser.parse_args()

    records = parse_client_hello_tshark(
        pcap_path=args.pcap,
        dut_ip=args.ip,
        iface=args.iface,
        wait_sec=args.wait,
    )
    summary = render_results(records)
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if summary["status"] != "FAIL" else 1


if __name__ == "__main__":
    sys.exit(main())

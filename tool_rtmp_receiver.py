#!/usr/bin/env python3
"""
TOOL: MÁY CHỦ THU NHẬN RTMP PUSH (ComMech-RTMP)
Tiêu chuẩn: QCVN 11:2026/BCA (Phụ lục IXIT ComMech - Client Out)
Chức năng: Lắng nghe cổng RTMP (mặc định 1935), hoàn tất bắt tay RTMP,
bóc tách lệnh connect()/createStream()/publish() camera gửi lên
(app, tcUrl, stream key) và ghi bằng chứng PCAP.
Author: Merlin / Antigravity
"""

import os
import shutil
import socket
import sys
import threading
import time
import subprocess

from rich.console import Console
from rich.table import Table

sys.stdout.reconfigure(encoding='utf-8')
console = Console()

TOOLKIT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TOOLKIT_DIR)
from pcap_recorder import start_pcap_capture, stop_pcap_capture, display_wireshark_panel, archive_if_exists
from receiver_daemon import get_active_host_ips, handle_rtmp_client, record_event
from toolkit_config import detect_host_network, get_service_ports, get_target_info, load_config

config = load_config()
DUT_IP = get_target_info(config)["ip"]
_, HOST_IP = detect_host_network(DUT_IP, config)
_sp = get_service_ports(config)
PORT_RTMP = int(_sp.get("rtmp_receiver", 1935))
GLOBAL_PCAP_FILE = ""
EVENT_RECEIVED = threading.Event()

custom_commech = config.get("evidence_commech_dir") or (
    os.path.join(config.get("evidence_base_dir", ""), "ComMech") if config.get("evidence_base_dir") else None
)
EVIDENCE_DIR = custom_commech or os.path.join(TOOLKIT_DIR, "captures", "evidence", "ComMech")
os.makedirs(EVIDENCE_DIR, exist_ok=True)


def ensure_firewall_allowed(ports):
    try:
        res = subprocess.run(["systemctl", "is-active", "firewalld"], capture_output=True, text=True)
        if res.returncode == 0 and res.stdout.strip() == "active":
            for p in ports:
                subprocess.run(["firewall-cmd", "--add-port", f"{p}/tcp"], capture_output=True)
                subprocess.run(["firewall-cmd", "--zone=nm-shared", "--add-port", f"{p}/tcp"], capture_output=True)
    except Exception:
        pass


def _handle_and_signal(conn, addr):
    handle_rtmp_client(conn, addr)
    EVENT_RECEIVED.set()


def accept_loop(sock):
    while True:
        try:
            c, a = sock.accept()
            threading.Thread(target=_handle_and_signal, args=(c, a), daemon=True).start()
        except Exception:
            break


def main():
    global GLOBAL_PCAP_FILE

    ensure_firewall_allowed([PORT_RTMP])

    print("=" * 80)
    print("  TOOL: MÁY CHỦ THU NHẬN RTMP PUSH (ComMech-RTMP)")
    print(f"  Địa chỉ IP máy kiểm thử (Host IP) : {HOST_IP}")
    print(f"  Camera mục tiêu (DUT IP)          : {DUT_IP}")
    print("=" * 80)

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    status_table = Table(title="TRẠNG THÁI KHỞI ĐỘNG CỔNG RTMP", expand=True)
    status_table.add_column("Cổng TCP", style="bold yellow", width=12, justify="center")
    status_table.add_column("Giao thức / Dịch vụ", style="bold cyan", width=30)
    status_table.add_column("Trạng thái Lắng nghe", justify="center")
    status_table.add_column("Ghi chú kỹ thuật", style="dim")

    try:
        s.bind(("0.0.0.0", PORT_RTMP))
        s.listen(10)
        status_table.add_row(str(PORT_RTMP), "RTMP Push (H.264)", "[bold green][OK] LISTENING[/bold green]", "Sẵn sàng nhận camera publish luồng")
    except Exception as e:
        status_table.add_row(str(PORT_RTMP), "RTMP Push (H.264)", "[bold red][FAIL] ERROR[/bold red]", str(e))
        console.print(status_table)
        console.print("\n[bold red][FAIL] KHÔNG THỂ MỞ CỔNG RTMP! Vui lòng kiểm tra lại cổng đang bị chiếm.[/bold red]")
        sys.exit(1)

    console.print(status_table)

    active_ips = get_active_host_ips()
    primary_ip = HOST_IP if HOST_IP and HOST_IP != "127.0.0.1" else (active_ips[0][0] if active_ips else HOST_IP)
    ip_list_str = ", ".join([f"{ip} ({dev})" for ip, dev in active_ips]) or primary_ip

    print(f"\n[!] HƯỚNG DẪN CẤU HÌNH TRÊN CAMERA:")
    print(f"    1. Vào mục       : Network -> Advanced -> RTMP -> Tích [Enable]")
    print(f"    2. Server Address: rtmp://{primary_ip}:{PORT_RTMP}/live/stream (hoặc IP khác: {ip_list_str})")
    print(f"    3. Bấm [Save], sau đó bấm [Refresh] ở Connection Status để kiểm tra kết nối!\n")

    pcap_proc, GLOBAL_PCAP_FILE = start_pcap_capture(
        DUT_IP,
        f"tcp port {PORT_RTMP}",
        prefix="rtmp_push_audit",
        net_iface="any"
    )
    if GLOBAL_PCAP_FILE:
        print(f"[*] Đang tự động bắt gói tin PCAP vào: {GLOBAL_PCAP_FILE}")

    threading.Thread(target=accept_loop, args=(s,), daemon=True).start()

    console.print("\n[bold green][+] MÁY CHỦ RTMP ĐANG LẮNG NGHE! Bấm [Save] / [Connect] trên camera ngay bây giờ...[/bold green]")
    console.print("[dim](Tự động dừng sau khi nhận được 1 phiên publish từ camera; hoặc Ctrl+C để huỷ sớm)[/dim]\n")

    try:
        got_event = EVENT_RECEIVED.wait(timeout=300)
        if got_event:
            time.sleep(2.0)
            console.print("\n[bold cyan][*] Đã nhận được phiên RTMP publish, đang hoàn tất và tự động dừng máy chủ...[/bold cyan]")

            filters = [
                ("Toàn bộ lưu lượng RTMP", f"tcp.port == {PORT_RTMP} || rtmp"),
                ("Bắt tay RTMP (Handshake)", f"tcp.port == {PORT_RTMP} && (tcp.len == 1537 || tcp.len == 1536)"),
                ("Lệnh connect() của camera", f"tcp.port == {PORT_RTMP} && rtmp.amf0.string == \"connect\""),
                ("Lệnh publish() kèm Stream key", f"tcp.port == {PORT_RTMP} && rtmp.amf0.string == \"publish\""),
            ]
            display_wireshark_panel(
                console,
                GLOBAL_PCAP_FILE,
                filters,
                is_tls=False,
                sort_tip="Click tiêu đề cột No. để xem: TCP Handshake -> RTMP C0/C1/C2 -> connect() -> createStream() -> publish() kèm Stream key -> gói Video/Audio H.264.",
                title=f"BẰNG CHỨNG GÓI TIN WIRESHARK RTMP PUSH (PORT {PORT_RTMP})"
            )
        else:
            console.print("\n[yellow][!] Hết thời gian chờ (300s) mà chưa nhận được phiên RTMP nào từ camera. Đang dừng máy chủ.[/yellow]")
    except KeyboardInterrupt:
        print("\n[*] Đã dừng máy chủ RTMP.")
    finally:
        try:
            s.close()
        except Exception:
            pass
        stop_pcap_capture(pcap_proc)
        if GLOBAL_PCAP_FILE and os.path.exists(GLOBAL_PCAP_FILE):
            dst_pcap = os.path.join(EVIDENCE_DIR, "ComMech-RTMP.pcap")
            try:
                archive_if_exists(dst_pcap)
                shutil.copy2(GLOBAL_PCAP_FILE, dst_pcap)
                console.print(f"[bold green][+] Đã lưu bằng chứng PCAP vào thư mục Bằng chứng: {dst_pcap}[/bold green]")
            except Exception as e:
                console.print(f"[yellow][!] Không copy được PCAP vào thư mục Bằng chứng ({e}). Bản gốc vẫn còn tại: {GLOBAL_PCAP_FILE}[/yellow]")


if __name__ == '__main__':
    if '-h' in sys.argv or '--help' in sys.argv:
        import argparse
        parser = argparse.ArgumentParser(description="Máy chủ thu nhận RTMP Push cho Camera IP (QCVN 11 ComMech-RTMP)")
        parser.add_argument("--forever", action="store_true", help="Giữ máy chủ chạy liên tục (chế độ Server)")
        parser.print_help()
        sys.exit(0)
    main()

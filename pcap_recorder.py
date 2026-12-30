#!/usr/bin/env python3
"""
Wireshark & PCAP Evidence Engine for QCVN 11 Security Audit Suite
Provides standardized background tshark capture, SSL keylogging, and rich Wireshark display filter panels.
"""

import os
import re
import sys
import time
import subprocess
from datetime import datetime
from typing import Tuple, Optional, List
from rich.console import Console
from rich.panel import Panel

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CAPTURES_DIR = os.path.join(BASE_DIR, "captures")
SSLKEYLOG_PATH = os.path.join(CAPTURES_DIR, "sslkeys.log")

os.makedirs(CAPTURES_DIR, exist_ok=True)
os.environ["SSLKEYLOGFILE"] = SSLKEYLOG_PATH

def archive_if_exists(dst_path: str) -> None:
    """
    Nếu dst_path đã tồn tại (kết quả của lần chạy AuthMech/ComMech trước), đổi tên
    file cũ sang "<tên> (N).<ext>" (N tăng dần) thay vì để lần ghi tiếp theo ghi đè
    mất bằng chứng cũ. Tên canonical (dst_path) luôn trỏ tới kết quả MỚI NHẤT.
    """
    if not os.path.exists(dst_path):
        return
    base, ext = os.path.splitext(dst_path)
    n = 1
    while True:
        candidate = f"{base} ({n}){ext}"
        if not os.path.exists(candidate):
            try:
                os.replace(dst_path, candidate)
            except Exception:
                pass
            return
        n += 1

def find_wireshark_tool_bin(tool_name: str) -> str:
    """
    Resolve a Wireshark-suite executable (tshark/capinfos/...) across Linux,
    macOS, and Windows. Trả về đường dẫn thật nếu tìm thấy; nếu không, trả về
    tên lệnh trần (KHÔNG trả bừa một đường dẫn /usr/... cứng — trên Windows
    điều đó không tồn tại và khiến lỗi bị che giấu sai chỗ).
    """
    import shutil
    found = shutil.which(tool_name)
    if found:
        return found
    if sys.platform == "win32":
        exe = tool_name if tool_name.lower().endswith(".exe") else f"{tool_name}.exe"
        for base in (r"C:\Program Files\Wireshark", r"C:\Program Files (x86)\Wireshark"):
            p = os.path.join(base, exe)
            if os.path.exists(p):
                return p
    else:
        for base in ("/usr/bin", "/usr/sbin", "/usr/local/bin"):
            p = os.path.join(base, tool_name)
            if os.path.exists(p):
                return p
    return tool_name


def find_nmap_bin() -> str:
    """Resolve the nmap executable across Linux, macOS, and Windows."""
    import shutil
    found = shutil.which("nmap")
    if found:
        return found
    if sys.platform == "win32":
        for p in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"):
            if os.path.exists(p):
                return p
        return "nmap.exe"
    for base in ("/usr/bin", "/usr/local/bin"):
        p = os.path.join(base, "nmap")
        if os.path.exists(p):
            return p
    return "nmap"


def _find_tshark_bin() -> str:
    """Resolve tshark executable across Linux, macOS, and Windows."""
    return find_wireshark_tool_bin("tshark")


def detect_outbound_interface(dest_ip: str) -> str:
    """Detects the network interface used to route packets to dest_ip."""
    if sys.platform == "win32":
        try:
            import socket
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((dest_ip, 80))
            local_ip = s.getsockname()[0]
            s.close()

            extra_kw = {
                "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            }
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 0
            extra_kw["startupinfo"] = si

            # tshark -D chi in ten/mo ta card mang (vd "(Ethernet 2)"), KHONG in
            # dia chi IP, nen khong the so khop truc tiep local_ip voi dong nay.
            # Phai tra cuu ten mo ta card qua IP cuc bo truoc (dung chung logic
            # ipconfig vua nhanh vua chinh xac ma toolkit_config.py da dung cho
            # UI chon card mang), roi moi doi chieu voi output cua tshark -D.
            # KHONG dung PowerShell Get-NetIPAddress o day: no spawn ton ~2-3s
            # moi lan goi, du de lam mat gon traffic ngan xay ra ngay sau khi
            # start_pcap_capture() tra ve.
            adapter_desc = None
            try:
                from toolkit_config import _iface_for_ip
                alias = _iface_for_ip(local_ip)
                if alias and alias != "unknown":
                    adapter_desc = alias
            except Exception:
                pass

            tshark_bin = _find_tshark_bin()
            res = subprocess.run([tshark_bin, "-D"], capture_output=True, text=True, timeout=3, **extra_kw)
            if res.returncode == 0:
                lines = res.stdout.splitlines()
                if adapter_desc:
                    for line in lines:
                        if adapter_desc.lower() in line.lower():
                            return line.split(".", 1)[0].strip()
                # Fallback: khong tra duoc alias theo IP -> chon interface Ethernet
                # co NPF device that, thay vi tra bua chuoi "Ethernet" khong ton tai.
                for line in lines:
                    if "loopback" not in line.lower() and "ethernet" in line.lower():
                        return line.split(".", 1)[0].strip()
                if lines:
                    return lines[0].split(".", 1)[0].strip()
        except Exception:
            pass
        return "Ethernet"
    try:
        cmd = f"ip route get {dest_ip}"
        out = subprocess.check_output(cmd, shell=True, text=True)
        m = re.search(r'dev\s+([a-zA-Z0-9_\-]+)', out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return "enp3s0"

def get_sslkeylog_path() -> str:
    """Returns absolute path to sslkeys.log."""
    return SSLKEYLOG_PATH

def enable_ssl_keylog(ssl_ctx) -> None:
    """Attaches the keylog_filename to an SSLContext instance for TLS decryption."""
    try:
        ssl_ctx.keylog_filename = SSLKEYLOG_PATH
    except Exception:
        pass

def start_pcap_capture(
    dest_ip: str,
    bpf_filter: str,
    prefix: str = "audit",
    net_iface: Optional[str] = None
) -> Tuple[Optional[subprocess.Popen], str]:
    """
    Spawns background packet capture on the appropriate interface.
    Uses tcpdump with -Z root and -U (unbuffered) for 100% reliable capture,
    with fallback to tshark.
    Returns (capture_process, pcap_file_path).
    """
    import shlex
    # "any" là pseudo-interface chỉ tcpdump/libpcap (Linux) hiểu; Npcap trên Windows
    # không có thiết bị này, nên "tshark -i any" sẽ lỗi ngay và không ghi được pcap
    # (lỗi bị nuốt lặng lẽ bên dưới). Trên Windows luôn quy về interface thật.
    if net_iface and net_iface.lower() == "any" and sys.platform == "win32":
        net_iface = None
    iface = net_iface or detect_outbound_interface(dest_ip)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    pcap_file = os.path.join(CAPTURES_DIR, f"{prefix}_{timestamp}.pcap")

    # Ưu tiên dùng tcpdump với -Z root để không bị rớt quyền và -U để ghi tức thì
    # Chuẩn hóa khoảng trắng quanh dấu ngoặc đơn để tcpdump hiểu đúng cú pháp BPF
    normalized_filter = bpf_filter.replace("(", " ( ").replace(")", " ) ")
    filter_tokens = [tok for tok in normalized_filter.split() if tok]
    
    use_sudo = hasattr(os, "geteuid") and os.geteuid() != 0
    sudo_prefix = ["sudo", "-n"] if use_sudo else []
    if sys.platform != "win32":
        # --immediate-mode: xả gói tin ngay khỏi TPACKET_V3 ring buffer, tránh mất gói tạo PCAP 0 pkt
        tcpdump_cmd = sudo_prefix + ["tcpdump", "-i", iface, "-s", "0", "-w", pcap_file, "-Z", "root", "-U", "--immediate-mode"] + filter_tokens
        try:
            proc = subprocess.Popen(tcpdump_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            proc.pcap_file = pcap_file
            proc.use_sudo = use_sudo
            time.sleep(0.8)  # Chờ tcpdump khởi tạo socket và sẵn sàng lắng nghe trên interface
            if proc.poll() is None:
                return proc, pcap_file
        except Exception:
            pass

    tshark_bin = _find_tshark_bin()
    tshark_cmd = sudo_prefix + [tshark_bin, "-i", iface, "-f", bpf_filter, "-w", pcap_file, "-q"]
    try:
        popen_kw = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        if sys.platform == "win32":
            # CREATE_NEW_PROCESS_GROUP là bắt buộc để sau này có thể gửi
            # CTRL_BREAK_EVENT riêng cho tiến trình này (xem stop_pcap_capture):
            # thiếu cờ này, TerminateProcess() sẽ giết tshark ngay lập tức
            # TRƯỚC KHI nó kịp xả buffer và ghi file .pcap xuống đĩa, khiến
            # file capture bị rỗng/không tồn tại dù traffic thực tế đã đi qua.
            popen_kw["creationflags"] = (
                getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
                | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            )
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 0
            popen_kw["startupinfo"] = si
        proc = subprocess.Popen(tshark_cmd, **popen_kw)
        proc.pcap_file = pcap_file
        proc.use_sudo = use_sudo
        # Trên Windows, Npcap/tshark cần hơn 0.8s để thực sự gắn vào card mạng và
        # bắt đầu lắng nghe (đo thực nghiệm: 0.8s luôn bắt hụt traffic xảy ra ngay
        # sau khi gọi hàm này, 1.0s+ mới ổn định). Dùng 1.8s để có biên độ an toàn,
        # tránh các bài đo (AuthMech, ComMech...) tạo traffic ngay khi vừa gọi hàm
        # này mà bị capture bỏ lỡ, dẫn tới pcap 0 gói tin dù giao tiếp vẫn thành công.
        time.sleep(0.8 if sys.platform != "win32" else 2.5)
        return proc, pcap_file
    except Exception:
        return None, pcap_file

def stop_pcap_capture(proc: Optional[subprocess.Popen], wait_sec: float = 1.5) -> None:
    """Gracefully flushes buffers and terminates background capture process via SIGINT."""
    if not proc:
        return
    import signal
    time.sleep(0.5)  # Đảm bảo toàn bộ gói tin cuối đã vào buffer
    use_sudo = getattr(proc, 'use_sudo', False)
    
    if use_sudo:
        try:
            # Gửi SIGINT tới tiến trình con của sudo (tcpdump) để xả buffer PCAP chuẩn xác
            res_c = subprocess.run(["pgrep", "-P", str(proc.pid)], capture_output=True, text=True)
            for cpid in res_c.stdout.strip().split():
                if cpid.isdigit():
                    subprocess.run(["sudo", "-n", "kill", "-2", cpid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["sudo", "-n", "kill", "-2", str(proc.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            proc.wait(timeout=wait_sec)
        except Exception:
            try:
                subprocess.run(["sudo", "-n", "kill", "-9", str(proc.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                proc.wait(timeout=0.5)
            except Exception:
                pass
    else:
        try:
            if sys.platform == "win32":
                # proc.terminate() gọi TerminateProcess(), giết tshark NGAY LẬP TỨC
                # mà không cho nó kịp xả buffer/đóng file .pcap -> file rỗng hoặc
                # không được tạo ra dù đã bắt được gói tin thực tế. Phải gửi
                # CTRL_BREAK_EVENT (tương đương Ctrl+C trên Windows cho tiến trình
                # console) để tshark tự đóng file đúng cách trước, chỉ terminate()
                # cưỡng bức nếu nó không tự thoát kịp thời.
                proc.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                proc.send_signal(signal.SIGINT)
            proc.wait(timeout=wait_sec)
        except Exception:
            try:
                proc.terminate()
                proc.wait(timeout=0.5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    pcap_file = getattr(proc, 'pcap_file', None)
    if pcap_file and os.path.exists(pcap_file):
        try:
            if use_sudo:
                subprocess.run(["sudo", "-n", "chmod", "666", pcap_file], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                os.chmod(pcap_file, 0o666)
        except Exception:
            pass

def display_wireshark_panel(
    console: Console,
    pcap_file: str,
    filters: List[Tuple[str, str]],
    is_tls: bool = False,
    sort_tip: Optional[str] = None,
    title: str = "BẰNG CHỨNG GÓI TIN WIRESHARK & FILE PCAP ĐỐI SOÁT"
) -> None:
    """Minimal output: print only the PCAP file path if present (no redundant Wireshark manual)."""
    if pcap_file and os.path.exists(pcap_file) and os.path.getsize(pcap_file) > 0:
        console.print(f"[dim]↳ PCAP: {pcap_file}[/dim]")

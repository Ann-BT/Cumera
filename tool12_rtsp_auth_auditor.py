import socket
import ssl
import sys
import json
import os
import base64
from rich.console import Console

sys.stdout.reconfigure(encoding='utf-8')
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcap_recorder import start_pcap_capture, stop_pcap_capture, display_wireshark_panel
from pkt_log import pkt_log, verdict_log
from toolkit_config import CONF_PATH, get_service_ports, get_target_info, is_tls_port, load_config, make_console

console = make_console()
config = load_config()
_target_info = get_target_info(config)
_sp = get_service_ports(config)

DUT_IP = _target_info["ip"]
RTSP_PORT = int(_sp["rtsp"])
RTSPS_PORT = int(_sp["rtsps"])
RTSP_PATH = _sp["rtsp_path"]
USER = _target_info["username"]
CORRECT_PASS = _target_info["password"]

if __name__ == '__main__' and ('-h' in sys.argv or '--help' in sys.argv):
    import argparse
    parser = argparse.ArgumentParser(description="Tool 12: Đo kiểm & Bóc tách chứng cứ gói tin xác thực RTSP/RTSPS (QCVN 11 Khoản 2.1.3)")
    parser.add_argument("port", nargs="?", type=int, default=RTSPS_PORT, help=f"Cổng RTSP cần kiểm tra (mặc định: {RTSPS_PORT})")
    parser.print_help()
    sys.exit(0)

def get_active_rtsp():
    if len(sys.argv) > 1 and sys.argv[1].isdigit():
        p = int(sys.argv[1])
        return p, is_tls_port(DUT_IP, p)
    for port in (RTSPS_PORT, RTSP_PORT, 322, 9554, 554):
        s = socket.socket()
        s.settimeout(1.0)
        res = s.connect_ex((DUT_IP, port))
        s.close()
        if res == 0:
            return port, is_tls_port(DUT_IP, port)
    return RTSPS_PORT, is_tls_port(DUT_IP, RTSPS_PORT)

ACTIVE_PORT, USE_TLS = get_active_rtsp()
SCHEME = "rtsps" if USE_TLS else "rtsp"
URI = f"{SCHEME}://{DUT_IP}:{ACTIVE_PORT}{RTSP_PATH}"

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.keylog_filename = os.path.join(os.path.dirname(__file__), "captures", "sslkeys.log")

def send_rtsp_raw(headers_extra=""):
    req = f"DESCRIBE {URI} RTSP/1.0\r\nUser-Agent: QCVN11-Auth-Auditor\r\n{headers_extra}\r\n"
    try:
        if USE_TLS:
            with socket.create_connection((DUT_IP, ACTIVE_PORT), timeout=3) as sock:
                with ctx.wrap_socket(sock, server_hostname=DUT_IP) as ssock:
                    ssock.sendall(req.encode())
                    resp = ssock.recv(2048).decode('utf-8', errors='ignore')
                    return True, resp
        else:
            with socket.create_connection((DUT_IP, ACTIVE_PORT), timeout=3) as sock:
                sock.sendall(req.encode())
                resp = sock.recv(2048).decode('utf-8', errors='ignore')
                return True, resp
    except Exception as e:
        return False, str(e)

def main():
    proto = "RTSPS" if USE_TLS else "RTSP"
    dst = f"{DUT_IP}:{ACTIVE_PORT}"
    pcap_proc, pcap_file = start_pcap_capture(
        DUT_IP,
        f"tcp port {ACTIVE_PORT}",
        prefix=f"rtsp_auth_audit_{ACTIVE_PORT}"
    )

    try:
        pkt_log("local", dst, proto, "DESCRIBE", cseq=1, auth="none")
        ok1, resp1 = send_rtsp_raw("CSeq: 1\r\n")
        if not ok1:
            verdict_log(False, f"connect_failed target={dst} err={resp1}")
            return

        status1 = resp1.splitlines()[0] if resp1 else "EMPTY"
        www_auth = [l.strip() for l in resp1.splitlines() if "WWW-Authenticate" in l]
        pkt_log(dst, "local", proto, status1, cseq=1, www_auth="; ".join(www_auth) or "none")

        has_digest_sha256 = any("sha-256" in l.lower() for l in www_auth)
        has_basic = any("Basic" in l for l in www_auth)

        cred_valid = base64.b64encode(f"{USER}:{CORRECT_PASS}".encode()).decode()
        pkt_log("local", dst, proto, "DESCRIBE", cseq=2, auth=f"Basic {cred_valid}")
        ok2, resp2 = send_rtsp_raw(f"CSeq: 2\r\nAuthorization: Basic {cred_valid}\r\n")
        status2 = resp2.splitlines()[0] if resp2 else "EMPTY"
        pkt_log(dst, "local", proto, status2, cseq=2)
        accepted_valid = "200 OK" in status2

        cred_invalid = base64.b64encode(f"{USER}:WrongPass123#".encode()).decode()
        pkt_log("local", dst, proto, "DESCRIBE", cseq=3, auth="Basic <invalid>")
        ok3, resp3 = send_rtsp_raw(f"CSeq: 3\r\nAuthorization: Basic {cred_invalid}\r\n")
        status3 = resp3.splitlines()[0] if resp3 else "EMPTY"
        pkt_log(dst, "local", proto, status3, cseq=3)

        passed = not (has_basic and accepted_valid)
        verdict_log(passed, f"digest_sha256={has_digest_sha256} basic_advertised={has_basic} basic_accepted={accepted_valid}")
    finally:
        stop_pcap_capture(pcap_proc)

    filters = [
        ("Toàn bộ lưu lượng RTSP/RTSPS", f"tcp.port == {ACTIVE_PORT} && (rtsp || tls)"),
        ("Gói tin Digest SHA-256 Challenge (CSeq 1)", f"rtsp.status == 401 && rtsp contains \"algorithm=SHA-256\""),
        ("Gói tin Basic Auth Challenge (CSeq 1)", f"rtsp.status == 401 && rtsp contains \"Basic\""),
        ("Gói tin cấp quyền truyền luồng 200 OK SDP (CSeq 2)", f"rtsp.authorization contains \"Basic\" || (rtsp.status == 200 && rtsp.content_type contains \"sdp\")"),
        ("Gói tin từ chối khi gửi mật khẩu sai (CSeq 3)", f"rtsp.status == 401 && rtsp.cseq == 3")
    ]
    display_wireshark_panel(
        console,
        pcap_file,
        filters,
        is_tls=USE_TLS,
        sort_tip="Click tiêu đề cột No. để xem trình tự: CSeq 1 (401 Challenge) → CSeq 2 (Gửi Basic Auth mật khẩu đúng → 200 OK SDP) → CSeq 3 (Gửi mật khẩu sai → 401 Unauthorized).",
        title=f"BẰNG CHỨNG GÓI TIN WIRESHARK XÁC THỰC RTSP (CỔNG {ACTIVE_PORT})"
    )

if __name__ == '__main__':
    if '-h' in sys.argv or '--help' in sys.argv:
        import argparse
        parser = argparse.ArgumentParser(description=f"Tool 12: Đo kiểm & Bóc tách chứng cứ gói tin xác thực RTSP/RTSPS (QCVN 11 Khoản 2.1.3)")
        parser.add_argument("port", nargs="?", type=int, default=ACTIVE_PORT, help=f"Cổng RTSP cần kiểm tra (mặc định: {ACTIVE_PORT})")
        parser.print_help()
        sys.exit(0)
    main()

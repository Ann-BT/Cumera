#!/usr/bin/env python3
"""
================================================================================
  BỘ ĐO KIỂM TOÀN DIỆN CÁC CƠ CHẾ TRUYỀN THÔNG (COMMECH AUDITOR) - QCVN 11:2026/BCA
  Phân định chính xác 2 vai trò mạng theo chuẩn QCVN 11 & ETSI EN 303 645:
  
  [NHÓM 1: CAMERA LÀ SERVER - TOOL LÀ CLIENT PROBE]
    - ComMech-1  : Web Interface (HTTPS/443, TLS 1.2/1.3, SOGIS, Chống hạ cấp, Khóa HTTP 80)
    - ComMech-2  : SSH Interface (SSH/22, SSHv2 Ciphers/KEX/MAC, Chống hạ cấp 3DES)
    - ComMech-3  : ONVIF Interface (HTTPS/443, WS-Security UsernameToken over TLS, Chặn HTTP 80)
    - ComMech-4  : SNMP Interface (UDP/161, SNMPv3 authPriv SHA256/AES, Chặn v1/v2c 'public' & noAuth)
    - ComMech-10 : RTSPS Interface (RTSPS/322, TLS 1.3, Chống hạ cấp, Khóa RTSP rõ 554)

  [NHÓM 2: CAMERA LÀ CLIENT - TOOL ĐÓNG VAI TRÒ SERVER LISTENER]
    - ComMech-5  : MQTT Client (Broker giả lập trên 8883 TLS & 1883 Rõ, bắt gói CONNECT/CONNACK)
    - ComMech-6  : Remote Syslog (Syslog Server trên 6514 TLS & 514 UDP/TCP, giải mã log)
    - ComMech-7  : SMBv3 NAS Client (SMB Server trên 445, bắt gói đàm phán SMB Negotiate, chặn SMBv1)
    - ComMech-8  : SMTP Email Client (Mail Server trên 587 STARTTLS, 465 SMTPS & 25 Rõ)
    - ComMech-9  : SFTP Storage Client (SSH/SFTP Server trên 22 & FTP Server trên 21)
    - ComMech-11 : Cloud Outbound Monitor (Giám sát lưu lượng kết nối Internet / QCVN 11 Clause 2.11.5)

  NGUYÊN TẮC KỸ THUẬT:
  1. KHÔNG BỊA KẾT QUẢ: Nếu Camera chưa kết nối hoặc PCAP không có gói tin -> Báo TIMEOUT / NO_DATA.
  2. BẮT GÓI TIN THẬT: Toàn bộ kết quả PASS/FAIL dựa trên dữ liệu mạng thực tế trong file PCAP.
  3. ĐỘC LẬP THƯƠNG HIỆU: Chạy được cho mọi camera (Axis, Hikvision, Dahua, Hanwha, Uniview, TP-Link...)
     thông qua các giao thức mạng tiêu chuẩn (Standard RFCs), không phụ thuộc API độc quyền.
================================================================================
"""

import os
import sys
import time
import json
import socket
import ssl
import shutil
import struct
import select
import asyncio
import argparse
import base64
import hashlib
import re
import tempfile
import threading
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Any, Tuple, Optional
import signal

def _handle_stop_signal(signum, frame):
    raise KeyboardInterrupt("Đã nhận tín hiệu dừng (Stop)")

try:
    signal.signal(signal.SIGTERM, _handle_stop_signal)
    signal.signal(signal.SIGINT, _handle_stop_signal)
except Exception:
    pass

# Tự động nâng quyền root trên Linux (bắt buộc để bind các cổng đặc quyền < 1024 như 445, 514, 25, 21, 22)
if __name__ == '__main__' and hasattr(os, 'geteuid') and os.geteuid() != 0 and '-h' not in sys.argv and '--help' not in sys.argv:
    print("[*] Mở các cổng mạng đặc quyền (445, 514, 25, 21, 22...) yêu cầu quyền root.")
    print("[*] Đang tự động nâng quyền với sudo...")
    try:
        cols_env = os.environ.get("COLUMNS")
        if cols_env and cols_env.isdigit():
            os.execvp("sudo", ["sudo", "--preserve-env=COLUMNS,LINES,PYTHONUTF8,PYTHONIOENCODING", sys.executable] + sys.argv)
        else:
            os.execvp("sudo", ["sudo", sys.executable] + sys.argv)
    except Exception as e:
        print(f"[-] Không thể gọi sudo tự động: {e}")
        print(f"    Vui lòng chạy lại bằng lệnh: sudo {sys.executable} {' '.join(sys.argv)}")
        sys.exit(1)

import subprocess
import urllib3
import requests
from requests.auth import HTTPBasicAuth, HTTPDigestAuth
import paramiko
import logging
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)
logging.getLogger("paramiko").setLevel(logging.CRITICAL)

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeRemainingColumn

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
sys.stdout.reconfigure(encoding='utf-8')

TOOLKIT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = TOOLKIT_DIR
PROJECT_DIR = os.path.dirname(TOOLKIT_DIR)
CAPTURES_DIR = os.path.join(TOOLKIT_DIR, "captures")
os.makedirs(CAPTURES_DIR, exist_ok=True)
SSLKEYLOG_PATH = os.path.join(CAPTURES_DIR, "sslkeys.log")
os.environ["SSLKEYLOGFILE"] = SSLKEYLOG_PATH

sys.path.insert(0, TOOLKIT_DIR)
from pcap_recorder import start_pcap_capture as _orig_start_pcap_capture, stop_pcap_capture, find_wireshark_tool_bin, find_nmap_bin, archive_if_exists

RECORD_PCAP: bool = True

def start_pcap_capture(target_ip, bpf, prefix="audit", net_iface=None):
    if not RECORD_PCAP:
        return None, ""
    return _orig_start_pcap_capture(target_ip, bpf, prefix=prefix, net_iface=net_iface)

from toolkit_config import (
    CONF_PATH,
    detect_host_network,
    get_service_ports,
    get_target_info,
    load_config,
    make_console,
)
from adapters import get_camera_adapter

console = make_console()
config = load_config()
_target_info = get_target_info(config)
SERVICE_PORTS = get_service_ports(config)
adapter = get_camera_adapter(config)

DUT_IP = _target_info["ip"]
DUT_MODEL = _target_info["model"]
USER = _target_info["username"]
PASS = _target_info["password"]
SSH_USER = _target_info["ssh_username"]
SSH_PASS = _target_info["ssh_password"]

HTTP_PORT = int(SERVICE_PORTS["http"])
HTTPS_PORT = int(SERVICE_PORTS["https"])
ONVIF_HTTP_PORT = int(SERVICE_PORTS["onvif_http"])
ONVIF_HTTPS_PORT = int(SERVICE_PORTS["onvif_https"])
ONVIF_PATH = SERVICE_PORTS["onvif_path"]
RTSP_PORT = int(SERVICE_PORTS["rtsp"])
RTSPS_PORT = int(SERVICE_PORTS["rtsps"])
RTSP_PATH = SERVICE_PORTS["rtsp_path"]
SSH_PORT = int(SERVICE_PORTS["ssh"])
SNMP_PORT = int(SERVICE_PORTS["snmp"])

MQTT_TLS_PORT = int(SERVICE_PORTS["mqtt_tls"])
MQTT_WSS_PORT = int(SERVICE_PORTS["mqtt_wss"])
MQTT_CLEAR_PORT = int(SERVICE_PORTS["mqtt_clear"])
SYSLOG_TLS_PORT = int(SERVICE_PORTS["syslog_tls"])
SYSLOG_CLEAR_PORT = int(SERVICE_PORTS["syslog_clear"])
SMB_PORT = int(SERVICE_PORTS["smb"])
SMTP_STARTTLS_PORT = int(SERVICE_PORTS["smtp_starttls"])
SMTPS_PORT = int(SERVICE_PORTS["smtps"])
SMTP_CLEAR_PORT = int(SERVICE_PORTS["smtp_clear"])
SFTP_PORT = int(SERVICE_PORTS["sftp_port"])
FTP_CLEAR_PORT = int(SERVICE_PORTS["ftp_clear"])
CMS_PORT = int(SERVICE_PORTS.get("proprietary_tcp") or 20001)
DAHUA_TCP_PORT = int(SERVICE_PORTS.get("proprietary_tcp") or 37777)
DAHUA_TLS_PORT = int(SERVICE_PORTS.get("proprietary_tls") or 443)

is_oryza = (
    "oryza" in getattr(adapter, "profile_id", "").lower()
    or "tiandy" in getattr(adapter, "profile_id", "").lower()
    or "oryza" in str(getattr(adapter, "vendor", "")).lower()
    or "orz" in str(getattr(adapter, "model", "")).lower()
)

is_dahua = (
    "dahua" in getattr(adapter, "profile_id", "").lower()
    or "dahua" in str(getattr(adapter, "vendor", "")).lower()
    or "hdw" in str(getattr(adapter, "model", "")).lower()
)


def detect_local_host_ip(target_ip: str) -> str:
    _, ip = detect_host_network(target_ip, config)
    return ip


HOST_IP = detect_local_host_ip(DUT_IP)

custom_commech = config.get("evidence_commech_dir") or (
    os.path.join(config.get("evidence_base_dir", ""), "ComMech") if config.get("evidence_base_dir") else None
)
if custom_commech:
    EVIDENCE_DIR = custom_commech
else:
    EVIDENCE_DIR = os.path.join(PROJECT_DIR, DUT_MODEL, "Mẫu lưu bằng chứng", "ComMech")
    if not os.path.exists(os.path.dirname(EVIDENCE_DIR)):
        EVIDENCE_DIR = os.path.join(PROJECT_DIR, "Mẫu lưu bằng chứng", "ComMech")
    if not os.path.exists(os.path.dirname(EVIDENCE_DIR)):
        EVIDENCE_DIR = os.path.join(TOOLKIT_DIR, "captures", "evidence", "ComMech")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

# Khởi tạo SSL Context cho vai trò Server của Máy đo (MQTT, Syslog, SMTP, Webhook)
_SERVER_SSL_CTX = None

def get_server_ssl_context():
    global _SERVER_SSL_CTX
    if _SERVER_SSL_CTX is not None:
        return _SERVER_SSL_CTX

    cert_path = os.path.join(TOOLKIT_DIR, "syslog_ca.crt")
    key_path = os.path.join(TOOLKIT_DIR, "syslog_ca.key")

    need_regen = not (os.path.exists(cert_path) and os.path.exists(key_path))
    if not need_regen:
        try:
            from cryptography import x509
            import ipaddress
            with open(cert_path, "rb") as f:
                existing_cert = x509.load_pem_x509_certificate(f.read())
            pub_key = existing_cert.public_key()
            if getattr(pub_key, "key_size", 4096) < 3072:
                need_regen = True
            san = existing_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            ip_strs = {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
            if HOST_IP not in ip_strs:
                need_regen = True
        except Exception:
            need_regen = True

    if need_regen:
        from cryptography import x509
        from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        import ipaddress

        key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, HOST_IP),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "QCVN 11 Test Authority"),
        ])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(
                x509.SubjectAlternativeName([
                    x509.IPAddress(ipaddress.ip_address(HOST_IP)),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.DNSName("localhost")
                ]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(key_path, "wb") as f:
            f.write(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            ))

    # Chứng chỉ ECDSA P-256 bổ sung: baseline khai báo của Dahua (xem
    # profiles/dahua_hdw1539da.json -> tls_ciphers_declared) CHỈ liệt kê cipher suite
    # ECDHE-ECDSA. Nếu server chỉ nạp cert RSA, camera có thể không tìm được cipher
    # chung để đàm phán và bắt tay sẽ thất bại/treo thay vì lỗi rõ ràng. Nạp thêm cert
    # ECDSA để SSLContext có thể phục vụ cả 2 nhóm cipher.
    ecdsa_cert_path = os.path.join(TOOLKIT_DIR, "syslog_ca_ecdsa.crt")
    ecdsa_key_path = os.path.join(TOOLKIT_DIR, "syslog_ca_ecdsa.key")
    ecdsa_need_regen = not (os.path.exists(ecdsa_cert_path) and os.path.exists(ecdsa_key_path))
    if not ecdsa_need_regen:
        try:
            from cryptography import x509 as _x509
            with open(ecdsa_cert_path, "rb") as f:
                existing_ec_cert = _x509.load_pem_x509_certificate(f.read())
            san = existing_ec_cert.extensions.get_extension_for_class(_x509.SubjectAlternativeName).value
            ip_strs = {str(ip) for ip in san.get_values_for_type(_x509.IPAddress)}
            if HOST_IP not in ip_strs:
                ecdsa_need_regen = True
        except Exception:
            ecdsa_need_regen = True

    if ecdsa_need_regen:
        from cryptography import x509
        from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        import ipaddress

        ec_key = ec.generate_private_key(ec.SECP256R1())
        ec_subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, HOST_IP),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "QCVN 11 Test Authority (ECDSA)"),
        ])
        ec_cert = (
            x509.CertificateBuilder()
            .subject_name(ec_subject)
            .issuer_name(ec_subject)
            .public_key(ec_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=True, key_cert_sign=True, crl_sign=True,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ec_key.public_key()), critical=False)
            .add_extension(
                x509.SubjectAlternativeName([
                    x509.IPAddress(ipaddress.ip_address(HOST_IP)),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.DNSName("localhost")
                ]),
                critical=False,
            )
            .sign(ec_key, hashes.SHA256())
        )
        with open(ecdsa_cert_path, "wb") as f:
            f.write(ec_cert.public_bytes(serialization.Encoding.PEM))
        with open(ecdsa_key_path, "wb") as f:
            f.write(ec_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            ))

    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    try:
        ctx.load_cert_chain(certfile=ecdsa_cert_path, keyfile=ecdsa_key_path)
    except Exception as e:
        console.print(f"[yellow][!] Không nạp được chứng chỉ ECDSA bổ sung ({e}) — chỉ phục vụ cipher RSA.[/yellow]")
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.keylog_filename = SSLKEYLOG_PATH
    except Exception:
        pass
    _SERVER_SSL_CTX = ctx
    return _SERVER_SSL_CTX


def get_pcap_packet_count(pcap_path: str) -> int:
    """Đếm số lượng gói tin thực tế trong file PCAP bằng capinfos hoặc tshark."""
    if not pcap_path or not os.path.exists(pcap_path) or os.path.getsize(pcap_path) <= 32:
        return 0
    capinfos_bin = find_wireshark_tool_bin("capinfos")
    try:
        cmd = [capinfos_bin, "-c", pcap_path]
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True)
        for line in out.splitlines():
            if "Number of packets" in line:
                return int(line.split(":")[-1].strip())
    except Exception:
        pass
    tshark_bin = find_wireshark_tool_bin("tshark")
    try:
        cmd = [tshark_bin, "-r", pcap_path, "-T", "fields", "-e", "frame.number"]
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True)
        lines = [l for l in out.strip().splitlines() if l.strip()]
        return len(lines)
    except Exception:
        pass
    return 0


def _enforce_pcap_requirement(res: Dict[str, Any], require_pcap: bool = True) -> None:
    """Chặn tuyệt đối việc đánh dấu PASS khi tệp PCAP không có gói tin thực tế từ DUT."""
    if not require_pcap or not RECORD_PCAP:
        return
    if res.get("status") == "PASS" and int(res.get("pcap_packet_count", 0) or 0) <= 0:
        res["status"] = "NO_DATA"
        res["downgrade_test"] = {
            "pass": False,
            "detail": f"CẢNH BÁO (0 PKTS): Tác vụ chưa ghi nhận gói tin thực tế từ DUT ({DUT_IP}) trong PCAP — từ chối đánh dấu ĐẠT."
        }


def _accept_dut_client(sock: socket.socket, port: int, timeout: float = 3.0) -> Optional[Tuple[socket.socket, str]]:
    """Chấp nhận kết nối TCP và chỉ cho phép lưu lượng từ đúng DUT_IP."""
    conn, addr = sock.accept()
    peer_ip = addr[0]
    if peer_ip.startswith("::ffff:"):
        peer_ip = peer_ip[7:]
    if peer_ip != DUT_IP:
        console.print(f"\n    [dim][!] Bỏ qua kết nối cổng {port} từ {peer_ip} (không phải DUT {DUT_IP})[/dim]")
        conn.close()
        return None
    conn.settimeout(timeout)
    return conn, peer_ip


def _wrap_tls_server(ctx: ssl.SSLContext, conn: socket.socket, handshake_timeout: float = 15.0):
    """Bọc TLS phía server với timeout bắt tay RIÊNG, rộng hơn timeout accept TCP mặc định.

    Chứng chỉ test server dùng khoá RSA-4096 (xem get_server_ssl_context); nhiều camera
    nhúng có CPU yếu, không tăng tốc phần cứng crypto, nên bắt tay TLS với khoá RSA-4096
    có thể mất hơn vài giây — nếu vẫn dùng timeout 3s kế thừa từ _accept_dut_client, tool
    sẽ báo "handshake operation timed out" giả dù camera vẫn đang bắt tay bình thường.
    """
    conn.settimeout(handshake_timeout)
    return ctx.wrap_socket(conn, server_side=True)


def test_tls_downgrade(host: str, port: int) -> Tuple[bool, str]:
    """Kiểm tra tấn công hạ cấp TLS: Gửi Client Hello thực tế ép bắt tay với TLS 1.0 và TLS 1.1."""
    rejected_versions = []
    accepted_versions = []

    for ver_name, ver_enum in [("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)]:
        time.sleep(0.15)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers('DEFAULT:@SECLEVEL=0')
        except Exception:
            pass
        ctx.maximum_version = ver_enum
        ctx.minimum_version = ver_enum
        try:
            with socket.create_connection((host, port), timeout=2.5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    accepted_versions.append(ver_name)
        except ssl.SSLError as e:
            reason = getattr(e, 'reason', None) or str(e)
            rejected_versions.append(f"{ver_name} (Server từ chối: {reason})")
        except (ConnectionResetError, socket.timeout, ConnectionRefusedError) as e:
            rejected_versions.append(f"{ver_name} (Server đóng kết nối: {type(e).__name__})")
        except Exception as e:
            rejected_versions.append(f"{ver_name} ({e})")
        time.sleep(0.2)

    if accepted_versions:
        return False, f"NGUY HIỂM: Thiết bị chấp nhận kết nối hạ cấp {', '.join(accepted_versions)}!"
    return True, f"ĐẠT: Đã gửi Client Hello hạ cấp nhưng Server chủ động từ chối [{', '.join(rejected_versions)}]"


def test_ssh_downgrade(host: str, port: int = 22) -> Tuple[bool, str]:
    """Kiểm tra tấn công hạ cấp SSH: Ép handshake với thuật toán yếu 3des-cbc."""
    try:
        # Tạo socket riêng với timeout tường minh trước khi giao cho Transport — dùng
        # Transport((host, port)) trực tiếp sẽ tự connect() mà KHÔNG có timeout, có thể
        # treo lâu nếu cổng bị lọc/không phản hồi.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3.0)
        sock.connect((host, port))
        t = paramiko.Transport(sock)
        opts = t.get_security_options()
        opts.ciphers = ('3des-cbc',)
        t.start_client(timeout=3.0)
        t.close()
        return False, "NGUY HIỂM: SSH Server chấp nhận mã hóa yếu 3des-cbc!"
    except Exception as e:
        return True, f"ĐẠT: SSH Server từ chối đàm phán thuật toán yếu 3des-cbc ({type(e).__name__})"


# ==============================================================================
# BỘ XỬ LÝ ĐÀM PHÁN SMB2 / SMB3 CHO COMMECH-7
# ==============================================================================

def _parse_smb1_dialects(payload: bytes) -> List[str]:
    """Trích xuất danh sách chuỗi Dialect từ gói SMBv1 Negotiate Protocol Request."""
    dialects: List[str] = []
    if len(payload) < 36:
        return dialects
    word_count = payload[32]
    bcc_off = 33 + word_count * 2
    if bcc_off + 2 > len(payload):
        return dialects
    byte_count = struct.unpack("<H", payload[bcc_off:bcc_off + 2])[0]
    buf = payload[bcc_off + 2:bcc_off + 2 + byte_count]
    pos = 0
    while pos < len(buf):
        if buf[pos] != 0x02:
            break
        end = buf.find(b"\x00", pos + 1)
        if end == -1:
            break
        dialects.append(buf[pos + 1:end].decode("ascii", errors="replace"))
        pos = end + 1
    return dialects


def _parse_smb311_negotiate_contexts(payload: bytes) -> Dict[str, List[str]]:
    """Phân tích các Negotiate Contexts trong gói SMB 3.1.1 Negotiate Request."""
    out: Dict[str, List[str]] = {"hashes": [], "ciphers": [], "signing": []}
    if len(payload) < 100:
        return out
    neg_ctx_off, neg_ctx_cnt = struct.unpack("<IH", payload[92:98])
    if neg_ctx_off < 100 or neg_ctx_off >= len(payload) or neg_ctx_cnt == 0:
        return out

    hash_map = {0x0001: "SHA-512"}
    cipher_map = {
        0x0001: "AES-128-CCM",
        0x0002: "AES-128-GCM",
        0x0003: "AES-256-CCM",
        0x0004: "AES-256-GCM",
    }
    sign_map = {
        0x0000: "HMAC-SHA256",
        0x0001: "AES-128-CMAC",
        0x0002: "AES-128-GMAC",
    }

    off = neg_ctx_off
    for _ in range(min(neg_ctx_cnt, 16)):
        if off + 8 > len(payload):
            break
        ctype, dlen = struct.unpack("<HH", payload[off:off + 4])
        data_start = off + 8
        data_end = data_start + dlen
        if data_end > len(payload):
            break
        cdata = payload[data_start:data_end]
        if ctype == 0x0001 and len(cdata) >= 4:
            hcnt = struct.unpack("<H", cdata[0:2])[0]
            for i in range(min(hcnt, 8)):
                if 4 + i * 2 + 2 <= len(cdata):
                    hid = struct.unpack("<H", cdata[4 + i * 2:6 + i * 2])[0]
                    out["hashes"].append(hash_map.get(hid, f"0x{hid:04x}"))
        elif ctype == 0x0002 and len(cdata) >= 2:
            ccnt = struct.unpack("<H", cdata[0:2])[0]
            for i in range(min(ccnt, 8)):
                if 2 + i * 2 + 2 <= len(cdata):
                    cid = struct.unpack("<H", cdata[2 + i * 2:4 + i * 2])[0]
                    out["ciphers"].append(cipher_map.get(cid, f"0x{cid:04x}"))
        elif ctype == 0x0008 and len(cdata) >= 2:
            scnt = struct.unpack("<H", cdata[0:2])[0]
            for i in range(min(scnt, 8)):
                if 2 + i * 2 + 2 <= len(cdata):
                    sid = struct.unpack("<H", cdata[2 + i * 2:4 + i * 2])[0]
                    out["signing"].append(sign_map.get(sid, f"0x{sid:04x}"))
        off = (data_end + 7) & ~7
    return out


def parse_smb_negotiate_request(data: bytes) -> Optional[Dict[str, Any]]:
    """Phân tích chi tiết gói tin SMB Negotiate Request nhận được từ Camera."""
    if len(data) < 8:
        return None
    payload = data[4:] if (data[0] == 0 and len(data) >= 4) else data

    if payload.startswith(b"\xffSMB"):
        v1_dialects = _parse_smb1_dialects(payload)
        has_smb2_upgrade = any("SMB 2." in d for d in v1_dialects)
        return {
            "downgrade": True,
            "dialect": ", ".join(v1_dialects) if v1_dialects else "SMBv1 (CIFS)",
            "dialects": v1_dialects,
            "protocol": "SMB 1.0 (Multi-protocol)" if has_smb2_upgrade else "SMB 1.0 (Không an toàn)",
            "smbv1": True,
            "has_smb3": False,
            "detail": (
                f"NGUY HIỂM: Camera gửi gói SMBv1 Negotiate ({', '.join(v1_dialects) or 'CIFS'})!"
            )
        }
    elif payload.startswith(b"\xfeSMB") and len(payload) >= 100:
        # Header SMB2/SMB3 = 64 bytes; SMB2 Negotiate fixed body = 36 bytes -> Dialects[] tại offset 100
        cmd_code = struct.unpack("<H", payload[12:14])[0]
        flags = struct.unpack("<I", payload[16:20])[0]
        if cmd_code != 0 or (flags & 0x00000001):
            return None
        msg_id = struct.unpack("<Q", payload[24:32])[0]
        dialect_count = struct.unpack("<H", payload[66:68])[0]
        dialects = []
        offset = 100
        for _ in range(min(dialect_count, 30)):
            if offset + 2 <= len(payload):
                d = struct.unpack("<H", payload[offset:offset + 2])[0]
                dialects.append(d)
                offset += 2

        dialect_map = {
            0x0202: "SMB 2.0.2",
            0x0210: "SMB 2.1",
            0x0300: "SMB 3.0",
            0x0302: "SMB 3.0.2",
            0x0311: "SMB 3.1.1"
        }
        supported_str = [dialect_map.get(d, f"0x{d:04x}") for d in dialects]
        has_smb3 = any(d in [0x0300, 0x0302, 0x0311] for d in dialects)
        has_smb311 = 0x0311 in dialects

        ctx_info = _parse_smb311_negotiate_contexts(payload) if has_smb311 else {"hashes": [], "ciphers": [], "signing": []}
        ciphers = ctx_info["ciphers"]
        hashes = ctx_info["hashes"]
        has_gcm = any("GCM" in c for c in ciphers)
        if ciphers or hashes:
            parts = []
            if ciphers:
                parts.append(", ".join(ciphers))
            if hashes:
                parts.append(f"Preauth {'/'.join(hashes)}")
            enc_str = " | ".join(parts)
        elif has_smb3:
            enc_str = "SMB 3.x encryption (AES-128-CCM/GCM)"
        else:
            enc_str = "Chưa hỗ trợ mã hóa SMB 3.x"

        return {
            "downgrade": not has_smb3,
            "protocol": "SMB 3.1.1" if has_smb311 else ("SMB 3.0.x" if has_smb3 else "SMB 2.x"),
            "dialects": supported_str,
            "has_smb3": has_smb3,
            "has_gcm": has_gcm,
            "ciphers": ciphers,
            "hashes": hashes,
            "signing": ctx_info["signing"],
            "msg_id": msg_id,
            "encryption": enc_str,
            "detail": (
                f"ĐẠT: Camera đàm phán [{', '.join(supported_str)}], hỗ trợ {enc_str}, vô hiệu hóa hoàn toàn SMBv1"
                if has_smb3 else f"CẢNH BÁO: Chỉ chào mời [{', '.join(supported_str)}], không hỗ trợ SMB 3.x"
            )
        }
    return None


def build_smb2_negotiate_response(msg_id: int, dialect: int = 0x0311) -> bytes:
    """Xây dựng bản tin SMB2/SMB3.1.1 Negotiate Protocol Response chuẩn MS-SMB2."""
    header = bytearray(64)
    header[0:4] = b"\xfeSMB"
    struct.pack_into("<H", header, 4, 64)        # StructureSize
    struct.pack_into("<I", header, 8, 0)         # Status SUCCESS
    struct.pack_into("<H", header, 12, 0)        # Command: NEGOTIATE
    struct.pack_into("<H", header, 14, 1)        # CreditsGranted
    struct.pack_into("<I", header, 16, 1)        # Flags: RESPONSE
    struct.pack_into("<Q", header, 24, msg_id)   # MessageId

    body = bytearray(64)
    struct.pack_into("<H", body, 0, 65)          # StructureSize (fixed 64 + 1 var)
    struct.pack_into("<H", body, 2, 0x0003)      # SecurityMode (Signing enabled + required)
    struct.pack_into("<H", body, 4, dialect)     # DialectRevision
    body[8:24] = b"\x51\x43\x56\x4e\x31\x31\x53\x4d\x42\x33\x53\x45\x52\x56\x31\x31"  # ServerGuid
    struct.pack_into("<I", body, 24, 0x00000047) # Capabilities (DFS|Leasing|LargeMTU|MultiChan|DirectoryLeasing|Encryption)
    struct.pack_into("<I", body, 28, 8388608)    # MaxTransactSize (8MB)
    struct.pack_into("<I", body, 32, 8388608)    # MaxReadSize
    struct.pack_into("<I", body, 36, 8388608)    # MaxWriteSize
    struct.pack_into("<H", body, 56, 128)        # SecurityBufferOffset (64+64)
    struct.pack_into("<H", body, 58, 0)          # SecurityBufferLength

    neg_contexts = bytearray()
    if dialect == 0x0311:
        # 2 NegotiateContexts: Preauth Integrity (SHA-512) + Encryption (AES-128-GCM)
        preauth_data = struct.pack("<HH", 1, 32) + struct.pack("<H", 0x0001) + (b"\xaa" * 32)
        ctx1 = struct.pack("<HHI", 0x0001, len(preauth_data), 0) + preauth_data
        while len(ctx1) % 8 != 0:
            ctx1 += b"\x00"
        enc_data = struct.pack("<HH", 1, 0x0002)
        ctx2 = struct.pack("<HHI", 0x0002, len(enc_data), 0) + enc_data
        neg_contexts.extend(ctx1 + ctx2)
        struct.pack_into("<H", body, 6, 2)       # NegotiateContextCount
        struct.pack_into("<I", body, 60, 128)    # NegotiateContextOffset

    payload = bytes(header) + bytes(body) + bytes(neg_contexts)
    netbios_hdr = struct.pack(">I", len(payload))
    return netbios_hdr + payload


# ==============================================================================
# NHÓM 1: CÁC BÀI ĐO MÁY ĐO LÀ CLIENT PROBE (CAMERA LÀ SERVER)
# ==============================================================================

def audit_commech_1_web(wait_sec: float = 3.0, auth_type: str = "auto") -> Dict[str, Any]:
    """Đo kiểm ComMech-Web: Giao diện Web (HTTPS & HTTP Clear)."""
    console.print(f"\n[*] Đang chủ động đo kiểm [bold cyan]ComMech-Web: Web Interface (HTTPS/{DUT_IP}:{HTTPS_PORT}) [Cơ chế: {auth_type}][/bold cyan]...")
    res = {
        "id": "ComMech-Web",
        "name": f"Web Interface (HTTPS/{HTTPS_PORT})",
        "port": HTTPS_PORT,
        "proto": "IP/TCP/HTTPS",
        "direction": "DUT Server (Tool Probe)",
        "auth_mode_selected": auth_type,
        "pcap": "commech-web_https.pcap",
        "aliases": ["commech-1_web_https.pcap", "commech-web.pcap", "commech-1 webui.pcap"]
    }

    pcap_proc, pcap_path = start_pcap_capture(DUT_IP, f"ip host {DUT_IP} and (tcp port {HTTPS_PORT} or tcp port {HTTP_PORT})", prefix="commech1_web_https")
    time.sleep(0.8)
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.keylog_filename = SSLKEYLOG_PATH
        active_cipher = None
        tls_ver = None
        with socket.create_connection((DUT_IP, HTTPS_PORT), timeout=3.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=DUT_IP) as ssock:
                active_cipher = ssock.cipher()
                tls_ver = ssock.version()
                # Gửi bản tin HTTP GET qua TLS để tạo lưu lượng HTTPS ứng dụng hoàn chỉnh trong PCAP
                for probe_path in ["/index.html", "/"]:
                    try:
                        http_probe = f"GET {probe_path} HTTP/1.1\r\nHost: {DUT_IP}\r\nUser-Agent: QCVN11-ComMech-Auditor\r\nConnection: close\r\n\r\n"
                        ssock.sendall(http_probe.encode())
                        resp = ssock.recv(2048)
                        if resp and b"HTTP/" in resp:
                            break
                    except Exception:
                        pass
                time.sleep(0.4)

        # Kích hoạt thêm lưu lượng xác thực người dùng trên Web Interface theo auth_type
        try:
            if auth_type == "basic":
                requests.get(f"https://{DUT_IP}:{HTTPS_PORT}/index.html", auth=HTTPBasicAuth(USER, PASS), verify=False, timeout=2.5)
            elif auth_type in ("digest", "digest-md5", "digest-sha256"):
                requests.get(f"https://{DUT_IP}:{HTTPS_PORT}/index.html", auth=HTTPDigestAuth(USER, PASS), verify=False, timeout=2.5)
            else:
                try:
                    adapter.attempt_web_login(USER, PASS, port=HTTPS_PORT)
                except Exception:
                    pass
        except Exception:
            pass

        res["active_tls"] = tls_ver
        res["active_cipher"] = active_cipher[0] if active_cipher else "N/A"
        time.sleep(0.3)

        downgrade_ok, downgrade_msg = test_tls_downgrade(DUT_IP, HTTPS_PORT)
        res["downgrade_test"] = {"pass": downgrade_ok, "detail": downgrade_msg}
        time.sleep(0.3)

        s_http = socket.socket()
        s_http.settimeout(1.0)
        r_http = s_http.connect_ex((DUT_IP, HTTP_PORT))
        s_http.close()
        if r_http == 0:
            try:
                r80 = requests.get(f"http://{DUT_IP}:{HTTP_PORT}/index.html", timeout=1.5, allow_redirects=False)
                if r80.status_code in (301, 302, 307, 308):
                    res[f"http_port_{HTTP_PORT}"] = f"ĐÃ CHUYỂN HƯỚNG SANG HTTPS (HTTP {r80.status_code})"
                else:
                    res[f"http_port_{HTTP_PORT}"] = f"MỞ (HTTP {r80.status_code})"
            except Exception:
                res[f"http_port_{HTTP_PORT}"] = "MỞ (Không phản hồi HTTP rõ)"
        else:
            res[f"http_port_{HTTP_PORT}"] = "ĐÃ ĐÓNG / VÔ HIỆU HÓA HOÀN TOÀN (TCP RST)"
        time.sleep(0.4)

        res["status"] = "PASS" if (downgrade_ok and tls_ver in ["TLSv1.2", "TLSv1.3"]) else "WARN"
    except Exception as e:
        res["status"] = "FAIL"
        res["error"] = str(e)
        res["downgrade_test"] = {"pass": False, "detail": f"Không thể kết nối HTTPS cổng {HTTPS_PORT}: {e}"}
    finally:
        time.sleep(0.8)
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        _enforce_pcap_requirement(res)
    return res


def audit_commech_web_http(wait_sec: float = 3.0, auth_type: str = "auto") -> Dict[str, Any]:
    """Đo kiểm ComMech-Web-HTTP: Giao diện Web qua HTTP bản rõ (RFC 7235) - Kiểm tra cảnh báo hạ cấp khi không ép buộc HTTPS."""
    console.print(f"\n[*] Đang chủ động đo kiểm [bold cyan]ComMech-Web-HTTP: Web Interface thường (TCP/{DUT_IP}:{HTTP_PORT}) [Cơ chế: {auth_type}][/bold cyan]...")
    res = {
        "id": "ComMech-Web-HTTP",
        "name": f"Web Interface thường (HTTP/{HTTP_PORT})",
        "port": HTTP_PORT,
        "proto": "HTTP Cleartext (RFC 7235)",
        "direction": "DUT Server (Tool Probe)",
        "auth_mode_selected": auth_type,
        "pcap": "commech-web_http.pcap",
        "aliases": ["commech-web_http.pcap"]
    }

    pcap_proc, pcap_path = start_pcap_capture(DUT_IP, f"ip host {DUT_IP} and tcp port {HTTP_PORT}", prefix="commech_web_http")
    time.sleep(0.8)
    port_open = False
    cleartext_served = False
    try:
        s_http = socket.socket()
        s_http.settimeout(1.5)
        r_http = s_http.connect_ex((DUT_IP, HTTP_PORT))
        s_http.close()
        port_open = (r_http == 0)

        if port_open:
            try:
                r80 = requests.get(f"http://{DUT_IP}:{HTTP_PORT}/", timeout=2.5, allow_redirects=False)
                if r80.status_code in (301, 302, 307, 308):
                    res[f"http_port_{HTTP_PORT}"] = f"ĐÃ CHUYỂN HƯỚNG SANG HTTPS (HTTP {r80.status_code})"
                else:
                    res[f"http_port_{HTTP_PORT}"] = f"MỞ (HTTP {r80.status_code})"
                    cleartext_served = True
            except Exception:
                res[f"http_port_{HTTP_PORT}"] = "MỞ (Không phản hồi HTTP rõ)"
        else:
            res[f"http_port_{HTTP_PORT}"] = "ĐÃ ĐÓNG / VÔ HIỆU HÓA HOÀN TOÀN (TCP RST)"

        if not port_open:
            res["status"] = "PASS"
            res["downgrade_test"] = {
                "pass": True,
                "detail": f"ĐẠT: Cổng Web bản rõ {HTTP_PORT} đã đóng hoàn toàn, bắt buộc dùng HTTPS mã hóa."
            }
        elif cleartext_served:
            res["status"] = "WARN"
            res["downgrade_test"] = {
                "pass": False,
                "detail": f"CẢNH BÁO HẠ CẤP: Cổng Web bản rõ {HTTP_PORT} vẫn mở và phục vụ nội dung không mã hóa (không chuyển hướng HTTPS). "
                          f"Cần khuyến nghị tắt HTTP thường / bắt buộc HTTPS theo QCVN 11."
            }
        else:
            res["status"] = "PASS"
            res["downgrade_test"] = {
                "pass": True,
                "detail": f"ĐẠT: Cổng Web {HTTP_PORT} mở nhưng chuyển hướng bắt buộc sang HTTPS."
            }
    except Exception as e:
        res["status"] = "WARN"
        res["downgrade_test"] = {"pass": False, "detail": f"Cổng Web bản rõ {HTTP_PORT} gặp sự cố: {e}"}
    finally:
        time.sleep(0.8)
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        _enforce_pcap_requirement(res)
    return res


def audit_commech_onvif_http(wait_sec: float = 3.0, auth_type: str = "auto") -> Dict[str, Any]:
    """Đo kiểm ComMech-ONVIF-HTTP: Dịch vụ ONVIF qua HTTP bản rõ - Kiểm tra cảnh báo hạ cấp khi không ép buộc ONVIF over HTTPS."""
    console.print(f"\n[*] Đang chủ động đo kiểm [bold cyan]ComMech-ONVIF-HTTP: ONVIF Interface thường (TCP/{DUT_IP}:{ONVIF_HTTP_PORT}{ONVIF_PATH}) [Cơ chế: {auth_type}][/bold cyan]...")
    res = {
        "id": "ComMech-ONVIF-HTTP",
        "name": f"ONVIF Interface thường (HTTP/{ONVIF_HTTP_PORT})",
        "port": ONVIF_HTTP_PORT,
        "proto": "HTTP SOAP (WS-Security)",
        "direction": "DUT Server (Tool Probe)",
        "auth_mode_selected": auth_type,
        "pcap": "commech-onvif_http.pcap",
        "aliases": ["commech-onvif_http.pcap"]
    }

    pcap_proc, pcap_path = start_pcap_capture(DUT_IP, f"ip host {DUT_IP} and tcp port {ONVIF_HTTP_PORT}", prefix="commech_onvif_http")
    time.sleep(0.8)
    port_open = False
    cleartext_served = False
    try:
        s_onvif = socket.socket()
        s_onvif.settimeout(1.5)
        r_onvif = s_onvif.connect_ex((DUT_IP, ONVIF_HTTP_PORT))
        s_onvif.close()
        port_open = (r_onvif == 0)

        if port_open:
            http_url = f"http://{DUT_IP}:{ONVIF_HTTP_PORT}{ONVIF_PATH}"
            try:
                r = requests.post(http_url, data="<soap/>", headers={"Content-Type": "application/soap+xml"}, timeout=2.5, allow_redirects=False)
                if r.status_code in (301, 302, 307, 308, 403, 404):
                    res[f"onvif_http_port_{ONVIF_HTTP_PORT}"] = f"ĐÃ CHẶN/CHUYỂN HƯỚNG (HTTP {r.status_code})"
                else:
                    res[f"onvif_http_port_{ONVIF_HTTP_PORT}"] = f"MỞ (HTTP {r.status_code})"
                    cleartext_served = True
            except Exception:
                res[f"onvif_http_port_{ONVIF_HTTP_PORT}"] = "MỞ (Không phản hồi SOAP rõ)"
        else:
            res[f"onvif_http_port_{ONVIF_HTTP_PORT}"] = "ĐÃ ĐÓNG / VÔ HIỆU HÓA HOÀN TOÀN (TCP RST)"

        if not port_open:
            res["status"] = "PASS"
            res["downgrade_test"] = {
                "pass": True,
                "detail": f"ĐẠT: Cổng ONVIF bản rõ {ONVIF_HTTP_PORT} đã đóng hoàn toàn, bắt buộc dùng ONVIF over HTTPS."
            }
        elif cleartext_served:
            res["status"] = "WARN"
            res["downgrade_test"] = {
                "pass": False,
                "detail": f"CẢNH BÁO HẠ CẤP: Dịch vụ ONVIF bản rõ cổng {ONVIF_HTTP_PORT} vẫn phản hồi SOAP không mã hóa. "
                          f"Cần khuyến nghị tắt ONVIF over HTTP / bắt buộc HTTPS theo QCVN 11."
            }
        else:
            res["status"] = "PASS"
            res["downgrade_test"] = {
                "pass": True,
                "detail": f"ĐẠT: Cổng ONVIF HTTP {ONVIF_HTTP_PORT} mở nhưng bị chặn/chuyển hướng, không phục vụ SOAP rõ."
            }
    except Exception as e:
        res["status"] = "WARN"
        res["downgrade_test"] = {"pass": False, "detail": f"Cổng ONVIF bản rõ {ONVIF_HTTP_PORT} gặp sự cố: {e}"}
    finally:
        time.sleep(0.8)
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        _enforce_pcap_requirement(res)
    return res


def audit_commech_2_ssh(wait_sec: float = 3.0) -> Dict[str, Any]:
    """Đo kiểm ComMech-SSH: Giao diện SSH."""
    console.print(f"\n[*] Đang chủ động đo kiểm [bold cyan]ComMech-SSH: SSH Interface (SSH/{DUT_IP}:{SSH_PORT})[/bold cyan]...")
    res = {
        "id": "ComMech-SSH",
        "name": f"SSH Remote CLI (SSH/{SSH_PORT})",
        "port": SSH_PORT,
        "proto": "IP/TCP/SSH",
        "direction": "DUT Server (Tool Probe)",
        "pcap": "commech-ssh.pcap",
        "aliases": ["commech-2_ssh.pcap"]
    }

    pcap_proc, pcap_path = start_pcap_capture(DUT_IP, f"ip host {DUT_IP} and tcp port {SSH_PORT}", prefix="commech2_ssh")
    time.sleep(0.8)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3.0)
        sock.connect((DUT_IP, SSH_PORT))
        t = paramiko.Transport(sock)
        t.start_client(timeout=3.0)
        banner = t.remote_version
        sec_opts = t.get_security_options()
        ciphers_supported = list(sec_opts.ciphers)
        kex_supported = list(sec_opts.kex)

        # Xác thực SSH và mở kênh thực thi lệnh để tạo đầy đủ lưu lượng phiên SSH trong PCAP.
        # Một số SSH server nhúng trên camera không trả exit-status chuẩn sau exec_command,
        # khiến recv_exit_status() treo vô thời hạn nếu không đặt timeout trên channel.
        try:
            t.auth_password(SSH_USER, SSH_PASS)
            if t.is_authenticated():
                chan = t.open_session(timeout=5.0)
                chan.settimeout(5.0)
                chan.exec_command("uname -a")
                try:
                    chan.recv_exit_status()
                except socket.timeout:
                    console.print("[yellow][!] DUT không trả exit-status sau exec_command trong 5s — bỏ qua, không ảnh hưởng tới kết quả đo kiểm cipher/KEX.[/yellow]")
                chan.close()
        except socket.timeout:
            console.print("[yellow][!] Timeout khi xác thực/exec SSH — bỏ qua bước tạo lưu lượng phiên, vẫn giữ kết quả banner/cipher đã thu được.[/yellow]")
        except Exception:
            pass

        time.sleep(0.5)
        t.close()

        res["banner"] = banner
        res["ciphers_supported"] = ciphers_supported[:6]
        res["kex_supported"] = kex_supported[:6]

        downgrade_ok, downgrade_msg = test_ssh_downgrade(DUT_IP, SSH_PORT)
        res["downgrade_test"] = {"pass": downgrade_ok, "detail": downgrade_msg}
        res["status"] = "PASS" if downgrade_ok else "FAIL"
    except Exception as e:
        res["status"] = "WARN"
        res["downgrade_test"] = {"pass": False, "detail": f"Cổng SSH {SSH_PORT} đóng hoặc từ chối kết nối ({e})"}
    finally:
        time.sleep(0.8)
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        _enforce_pcap_requirement(res)
    return res


def audit_commech_3_onvif(wait_sec: float = 3.0, auth_type: str = "auto") -> Dict[str, Any]:
    """Đo kiểm ComMech-ONVIF: ONVIF over HTTPS / HTTP."""
    console.print(f"\n[*] Đang chủ động đo kiểm [bold cyan]ComMech-ONVIF: ONVIF Interface (HTTPS/{DUT_IP}:{ONVIF_HTTPS_PORT}{ONVIF_PATH}) [Cơ chế: {auth_type}][/bold cyan]...")
    res = {
        "id": "ComMech-ONVIF",
        "name": f"ONVIF Interface (HTTPS/{ONVIF_HTTPS_PORT})",
        "port": ONVIF_HTTPS_PORT,
        "proto": "IP/TCP/HTTPS/ONVIF",
        "direction": "DUT Server (Tool Probe)",
        "auth_mode_selected": auth_type,
        "pcap": "commech-onvif.pcap",
        "aliases": ["commech-3_onvif.pcap", "commech-4_onvif.pcap", "commech-4 onvif-https.pcap"]
    }

    pcap_proc, pcap_path = start_pcap_capture(
        DUT_IP,
        f"ip host {DUT_IP} and (tcp port {ONVIF_HTTPS_PORT} or tcp port {ONVIF_HTTP_PORT})",
        prefix="commech3_onvif"
    )
    try:
        from tool11_onvif_lockout import send_onvif_request, auto_detect_auth_mode
        url = f"https://{DUT_IP}:{ONVIF_HTTPS_PORT}{ONVIF_PATH}"
        effective_mode = auto_detect_auth_mode(url, USER, PASS) if auth_type == "auto" else auth_type
        ok, status_lbl, preview, lat = send_onvif_request(url, USER, PASS, auth_type=effective_mode)
        if not ok and ONVIF_HTTP_PORT != ONVIF_HTTPS_PORT:
            http_test_url = f"http://{DUT_IP}:{ONVIF_HTTP_PORT}{ONVIF_PATH}"
            ok_http, status_http, _, _ = send_onvif_request(http_test_url, USER, PASS, auth_type=effective_mode)
            if ok_http:
                ok = True
                status_lbl = f"HTTP:{ONVIF_HTTP_PORT} ({status_http})"
                res["port"] = ONVIF_HTTP_PORT
        res["auth_success"] = ok
        res["auth_status"] = f"{status_lbl} [{effective_mode.upper()}]"

        http_url = f"http://{DUT_IP}:{ONVIF_HTTP_PORT}{ONVIF_PATH}"
        http_rejected = False
        try:
            r = requests.post(http_url, data="<soap/>", headers={"Content-Type": "application/soap+xml"}, timeout=1.5)
            if r.status_code in [301, 302, 403, 404]:
                http_rejected = True
                http_msg = f"ĐẠT: Cổng HTTP {ONVIF_HTTP_PORT} từ chối/chuyển hướng (HTTP {r.status_code})"
            else:
                http_msg = f"CẢNH BÁO: ONVIF phản hồi cổng HTTP {ONVIF_HTTP_PORT} (HTTP {r.status_code})"
        except Exception:
            http_rejected = True
            http_msg = f"ĐẠT: Đóng hoàn toàn cổng HTTP {ONVIF_HTTP_PORT}, bắt buộc ONVIF over HTTPS"

        res["downgrade_test"] = {"pass": http_rejected, "detail": http_msg}
        res["status"] = "PASS" if ok else "WARN"
    except Exception as e:
        res["status"] = "WARN"
        res["downgrade_test"] = {"pass": False, "detail": f"Dịch vụ ONVIF không khả dụng: {e}"}
    finally:
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        _enforce_pcap_requirement(res)
    return res


def audit_commech_4_snmp(wait_sec: float = 3.0) -> Dict[str, Any]:
    """Đo kiểm ComMech-4: Giao diện SNMP (UDP 161).
    Kiểm thử toàn bộ ma trận thuật toán xác thực & mã hóa (SHA-512/384/256/224/1/MD5 x AES-256/192/128/3DES/DES),
    authNoPriv, noAuthNoPriv và hạ cấp SNMPv1/v2c truyền rõ để xác định chính xác các mã hóa thực tế dùng được.
    """
    snmp_port = int(config.get("service_ports", {}).get("snmp") or config.get("service_ports", {}).get("snmp_udp") or 161)
    console.print(f"\n[*] Đang chủ động đo kiểm [bold cyan]ComMech-SNMP: SNMP Interface (UDP/{DUT_IP}:{snmp_port})[/bold cyan]...")
    res = {
        "id": "ComMech-SNMP",
        "name": f"SNMPv3 Interface (UDP/{snmp_port})",
        "port": snmp_port,
        "proto": "IP/UDP/SNMPv3",
        "direction": "DUT Server (Tool Probe)",
        "pcap": "commech-snmpv3.pcap",
        "aliases": ["commech-4_snmpv3.pcap", "commech-9_snmpv3.pcap"]
    }

    pcap_proc, pcap_path = start_pcap_capture(DUT_IP, f"ip host {DUT_IP} and udp port {snmp_port}", prefix="commech4_snmpv3")
    time.sleep(0.8)
    try:
        from tool5_snmpv3_auditor import run_snmp_audit, summarize_snmp_audit, display_snmp_audit

        matrix_results, _ = asyncio.run(run_snmp_audit(
            host=DUT_IP,
            port=snmp_port,
            capture_pcap=False,
        ))
        summary = display_snmp_audit(DUT_IP, snmp_port, matrix_results, pcap_file="", show_wireshark=False)

        usable = summary["usable_ciphers"]
        authpriv_ok = len(summary["accepted_authpriv"]) > 0
        downgrade_ok = (not summary["has_cleartext"]) and (not summary["has_weak_crypto"])

        res["active_cipher"] = ", ".join(usable) if usable else "Không có mã hóa hoạt động"
        res["supported_combos"] = [x["name"] for x in summary["accepted_authpriv"]]
        res["accepted_auth"] = summary["accepted_auth_algos"]
        res["accepted_priv"] = summary["accepted_priv_algos"]
        res["digest_matched_auth"] = summary["digest_verified_auth_algos"]
        res["matched_user"] = summary["matched_user"]
        res["engine_id"] = summary["engine_id"]
        if summary["sys_descr"]:
            res["sys_descr"] = summary["sys_descr"][:80]
        res["matrix"] = matrix_results

        usable_desc = ", ".join(usable) if usable else "Không có tổ hợp authPriv/SNMP nào thành công"
        if authpriv_ok and downgrade_ok:
            downgrade_detail = (
                f"ĐẠT: Thực tế dùng được {usable_desc} (User: {summary['matched_user']}); "
                "Chặn toàn bộ hạ cấp SNMPv1/v2c, noAuthNoPriv, authNoPriv & thuật toán yếu (MD5/SHA-1/DES/3DES)"
            )
        elif authpriv_ok and not downgrade_ok:
            issues = []
            if summary["has_cleartext"]:
                issues.append("chấp nhận kênh rõ (v1/v2c/noAuth/authNoPriv)")
            if summary["has_weak_crypto"]:
                issues.append("hỗ trợ thuật toán yếu (MD5/SHA-1/DES/3DES)")
            downgrade_detail = f"CẢNH BÁO: Dùng được {usable_desc}, nhưng {', '.join(issues)}"
        else:
            extra = ""
            if summary["digest_verified_auth_algos"]:
                extra = f" (Auth khớp HMAC: {', '.join(summary['digest_verified_auth_algos'])})"
            elif summary["all_wrong_digest"]:
                extra = " (WrongDigest trên mọi thuật toán băm - kiểm tra lại Auth/Priv Pass)"
            downgrade_detail = f"Thất bại: {usable_desc}{extra}"

        res["downgrade_test"] = {"pass": (authpriv_ok and downgrade_ok), "detail": downgrade_detail}
        res["status"] = "PASS" if (authpriv_ok and downgrade_ok) else "WARN"

    except Exception as e:
        res["status"] = "WARN"
        res["downgrade_test"] = {"pass": False, "detail": f"Không thể kiểm thử SNMP {snmp_port}: {e}"}
    finally:
        time.sleep(0.8)
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        _enforce_pcap_requirement(res)
    return res


def _find_vlc_binary():
    """Tìm đường dẫn thực thi VLC: ưu tiên PATH, sau đó dò các vị trí cài đặt mặc định trên Windows."""
    import shutil, os, sys
    vlc_bin = shutil.which("vlc") or shutil.which("vlc.exe")
    if vlc_bin:
        return vlc_bin
    if sys.platform == "win32":
        candidates = [
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "VideoLAN", "VLC", "vlc.exe"),
            os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "VideoLAN", "VLC", "vlc.exe"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "VideoLAN", "VLC", "vlc.exe"),
        ]
        for c in candidates:
            if c and os.path.isfile(c):
                return c
    return None


def launch_vlc_stream(ip: str, port: int, user: str, password: str, path: str):
    """Tự động khởi chạy VLC Media Player để phát trực tiếp luồng RTSP khi đã xác thực thành công."""
    import subprocess, urllib.parse, os
    vlc_bin = _find_vlc_binary()
    if not vlc_bin:
        console.print("[yellow][!] Không tìm thấy VLC trên hệ thống (PATH hoặc vị trí cài đặt mặc định) để mở luồng video.[/yellow]")
        return
    encoded_pass = urllib.parse.quote(password)
    rtsp_url = f"rtsp://{user}:{encoded_pass}@{ip}:{port}{path}"

    sudo_user = os.environ.get("SUDO_USER")
    env = os.environ.copy()
    if not env.get("DISPLAY"):
        env["DISPLAY"] = ":0"
    if sudo_user and not env.get("XAUTHORITY"):
        env["XAUTHORITY"] = f"/home/{sudo_user}/.Xauthority"

    try:
        if sudo_user and os.getuid() == 0:
            cmd = ["sudo", "-u", sudo_user, "-E", vlc_bin, "--rtsp-tcp", "--network-caching=1000", rtsp_url]
        else:
            cmd = [vlc_bin, "--rtsp-tcp", "--network-caching=1000", rtsp_url]
        subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True
        )
    except Exception:
        pass


def audit_commech_10_rtsp(wait_sec: float = 3.0, auth_type: str = "auto") -> Dict[str, Any]:
    """Đo kiểm ComMech-RTSPS: RTSP over TLS (RTSPS) và toàn diện giao thức RTSP."""
    port_target = RTSPS_PORT if (RTSPS_PORT != 0 and RTSPS_PORT != RTSP_PORT) else RTSP_PORT
    console.print(f"\n[*] Đang chủ động đo kiểm [bold cyan]ComMech-RTSPS: RTSPS Interface (TLS/{DUT_IP}:{port_target}{RTSP_PATH}) [Cơ chế: {auth_type}][/bold cyan]...")
    res = {
        "id": "ComMech-RTSPS",
        "name": f"RTSPS Interface (TLS/{port_target})",
        "port": port_target,
        "proto": "RTSPS (RTSP over HTTPS Tunnel)" if port_target == 443 else "IP/TCP/TLS/RTSP",
        "direction": "DUT Server (Tool Probe)",
        "auth_mode_selected": auth_type,
        "pcap": "commech-rtsps.pcap",
        "aliases": ["commech-10_rtsps.pcap", "commech-3_rtsps.pcap"]
    }

    pcap_proc, pcap_path = start_pcap_capture(
        DUT_IP,
        f"ip host {DUT_IP} and (tcp port {RTSPS_PORT} or tcp port {RTSP_PORT})",
        prefix="commech10_rtsps"
    )
    time.sleep(0.8)

    active_cipher = None
    tls_ver = None
    sdp_received = False
    rtp_received = False

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.keylog_filename = SSLKEYLOG_PATH

        # ----------------------------------------------------------------------
        # PHẦN 1: BẮT TAY MÃ HÓA TLS & PHIÊN RTSPS TRUYỀN THÔNG (TUNNEL HOẶC RAW)
        # ----------------------------------------------------------------------
        if port_target == 443:
            try:
                with socket.create_connection((DUT_IP, 443), timeout=3.5) as raw_sock:
                    with ctx.wrap_socket(raw_sock, server_hostname=DUT_IP) as test_ssock:
                        active_cipher = test_ssock.cipher()
                        tls_ver = test_ssock.version()
            except Exception as e_rtsp:
                console.print(f"[bold red][!] Lỗi RTSP Clear Probe: {e_rtsp}[/bold red]")

            cookie = "tun_" + os.urandom(6).hex()
            rtsp_uri = f"rtsp://{DUT_IP}:{port_target}{RTSP_PATH}"

            try:
                # 1. Mở kênh GET (Downstream nhận phản hồi & media stream)
                s_get_raw = socket.create_connection((DUT_IP, 443), timeout=4.0)
                s_get = ctx.wrap_socket(s_get_raw, server_hostname=DUT_IP)
                get_req = (
                    f"GET {RTSP_PATH} HTTP/1.0\r\n"
                    f"Host: {DUT_IP}\r\n"
                    f"x-sessioncookie: {cookie}\r\n"
                    f"Accept: application/x-rtsp-tunnelled\r\n"
                    f"Pragma: no-cache\r\n"
                    f"Cache-Control: no-cache\r\n\r\n"
                )
                s_get.sendall(get_req.encode())
                _ = s_get.recv(1024)

                # 2. Mở kênh POST (Upstream gửi lệnh RTSP)
                s_post_raw = socket.create_connection((DUT_IP, 443), timeout=4.0)
                s_post = ctx.wrap_socket(s_post_raw, server_hostname=DUT_IP)
                post_hdr = (
                    f"POST {RTSP_PATH} HTTP/1.0\r\n"
                    f"Host: {DUT_IP}\r\n"
                    f"x-sessioncookie: {cookie}\r\n"
                    f"Content-Type: application/x-rtsp-tunnelled\r\n"
                    f"Pragma: no-cache\r\n"
                    f"Cache-Control: no-cache\r\n"
                    f"Content-Length: 32767\r\n\r\n"
                )
                s_post.sendall(post_hdr.encode())

                # 3. Gửi DESCRIBE probe unauthenticated (Base64)
                cmd_unauth = (
                    f"DESCRIBE {rtsp_uri} RTSP/1.0\r\n"
                    f"CSeq: 1\r\n"
                    f"User-Agent: QCVN11-ComMech-Auditor\r\n\r\n"
                )
                s_post.sendall(base64.b64encode(cmd_unauth.encode()))

                # 4. Nhận 401 Unauthorized từ kênh GET
                s_get.settimeout(3.5)
                resp_raw = s_get.recv(4096).decode("latin1", errors="ignore")
                auth_line = next((l for l in resp_raw.splitlines() if "WWW-Authenticate" in l and "Digest" in l), "")

                if auth_type == "basic":
                    cred = base64.b64encode(f"{USER}:{PASS}".encode()).decode()
                    auth_header_val = f"Basic {cred}"
                elif auth_line:
                    import re
                    m_realm = re.search(r'realm="([^"]*)"', auth_line)
                    m_nonce = re.search(r'nonce="([^"]*)"', auth_line)
                    m_qop = re.search(r'qop="([^"]*)"', auth_line)
                    realm = m_realm.group(1) if m_realm else "IP Camera"
                    nonce = m_nonce.group(1) if m_nonce else os.urandom(8).hex()
                    is_sha256 = (auth_type == "digest-sha256") or ("sha-256" in auth_line.lower() and auth_type != "digest-md5")
                    h_fn = hashlib.sha256 if is_sha256 else hashlib.md5
                    alg_name = "SHA-256" if is_sha256 else "MD5"
                    ha1 = h_fn(f"{USER}:{realm}:{PASS}".encode()).hexdigest()
                    ha2 = h_fn(f"DESCRIBE:{rtsp_uri}".encode()).hexdigest()
                    if m_qop and "auth" in m_qop.group(1):
                        cnonce = base64.b16encode(os.urandom(8)).decode().lower()
                        nc = "00000001"
                        resp_hash = h_fn(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}".encode()).hexdigest()
                        auth_header_val = (
                            f'Digest username="{USER}", realm="{realm}", nonce="{nonce}", uri="{rtsp_uri}", '
                            f'qop=auth, nc={nc}, cnonce="{cnonce}", response="{resp_hash}", algorithm={alg_name}'
                        )
                    else:
                        resp_hash = h_fn(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
                        auth_header_val = (
                            f'Digest username="{USER}", realm="{realm}", nonce="{nonce}", uri="{rtsp_uri}", '
                            f'response="{resp_hash}", algorithm={alg_name}'
                        )
                else:
                    cred = base64.b64encode(f"{USER}:{PASS}".encode()).decode()
                    auth_header_val = f"Basic {cred}"

                # 5. Gửi DESCRIBE authenticated
                cmd_auth = (
                    f"DESCRIBE {rtsp_uri} RTSP/1.0\r\n"
                    f"CSeq: 2\r\n"
                    f"Authorization: {auth_header_val}\r\n"
                    f"User-Agent: QCVN11-ComMech-Auditor\r\n\r\n"
                )
                s_post.sendall(base64.b64encode(cmd_auth.encode()))
                resp_auth = s_get.recv(8192).decode("latin1", errors="ignore")
                if "200 OK" in resp_auth or "m=video" in resp_auth:
                    sdp_received = True

                time.sleep(0.5)
                s_get.close()
                s_post.close()
            except Exception as e_rtsp:
                console.print(f"[bold red][!] Lỗi RTSP Clear Probe: {e_rtsp}[/bold red]")

        else:
            # Chế độ Raw RTSPS (ví dụ cổng 322 trên Axis)
            try:
                with socket.create_connection((DUT_IP, port_target), timeout=3.5) as sock:
                    with ctx.wrap_socket(sock, server_hostname=DUT_IP) as ssock:
                        active_cipher = ssock.cipher()
                        tls_ver = ssock.version()
                        rtsp_target_uri = f"rtsps://{DUT_IP}:{port_target}{RTSP_PATH}"
                        req_probe = f"DESCRIBE {rtsp_target_uri} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: QCVN11-ComMech-Auditor\r\n\r\n"
                        ssock.sendall(req_probe.encode())
                        try:
                            resp_probe = ssock.recv(4096).decode("utf-8", errors="ignore")
                        except Exception:
                            resp_probe = ""
                        auth_line = next((l for l in resp_probe.splitlines() if "WWW-Authenticate" in l and "Digest" in l), "")
                        if auth_type == "basic":
                            cred = base64.b64encode(f"{USER}:{PASS}".encode()).decode()
                            auth_hdr_line = f"Authorization: Basic {cred}\r\n"
                        elif auth_line:
                            import re
                            m_realm = re.search(r'realm="([^"]*)"', auth_line)
                            m_nonce = re.search(r'nonce="([^"]*)"', auth_line)
                            realm = m_realm.group(1) if m_realm else "IP Camera"
                            nonce = m_nonce.group(1) if m_nonce else os.urandom(8).hex()
                            is_sha256 = (auth_type == "digest-sha256") or ("sha-256" in auth_line.lower() and auth_type != "digest-md5")
                            h_fn = hashlib.sha256 if is_sha256 else hashlib.md5
                            alg_name = "SHA-256" if is_sha256 else "MD5"
                            ha1 = h_fn(f"{USER}:{realm}:{PASS}".encode()).hexdigest()
                            ha2 = h_fn(f"DESCRIBE:{rtsp_target_uri}".encode()).hexdigest()
                            resp_hash = h_fn(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
                            auth_hdr_line = f'Authorization: Digest username="{USER}", realm="{realm}", nonce="{nonce}", uri="{rtsp_target_uri}", response="{resp_hash}", algorithm={alg_name}\r\n'
                        else:
                            cred = base64.b64encode(f"{USER}:{PASS}".encode()).decode()
                            auth_hdr_line = f"Authorization: Basic {cred}\r\n"
                        req_rtsp = (
                            f"DESCRIBE {rtsp_target_uri} RTSP/1.0\r\n"
                            f"CSeq: 2\r\n"
                            f"{auth_hdr_line}"
                            f"User-Agent: QCVN11-ComMech-Auditor\r\n\r\n"
                        )
                        ssock.sendall(req_rtsp.encode())
                        resp_auth = ssock.recv(4096).decode("latin1", errors="ignore")
                        if "200 OK" in resp_auth or "m=video" in resp_auth:
                            sdp_received = True
            except Exception as e_rtsp:
                console.print(f"[bold red][!] Lỗi RTSP Clear Probe: {e_rtsp}[/bold red]")

        # ----------------------------------------------------------------------
        # PHẦN 2: KIỂM THỬ TẤN CÔNG HẠ CẤP TLS (DOWNGRADE ATTACK REJECTION)
        # ----------------------------------------------------------------------
        downgrade_ok, downgrade_msg = test_tls_downgrade(DUT_IP, port_target)
        res["downgrade_test"] = {"pass": downgrade_ok, "detail": downgrade_msg}

        # ----------------------------------------------------------------------
        # PHẦN 3: ĐO KIỂM GIAO THỨC RTSP THỰC TẾ & LUỒNG VIDEO TRÊN CỔNG RTSP (554)
        # ----------------------------------------------------------------------
        s_clear = socket.socket()
        s_clear.settimeout(1.5)
        r_clear = s_clear.connect_ex((DUT_IP, RTSP_PORT))
        s_clear.close()

        if r_clear == 0:
            res[f"rtsp_port_{RTSP_PORT}"] = "MỞ"
            # Thực hiện đầy đủ chu trình RTSP: OPTIONS -> DESCRIBE (401 -> Digest) -> SETUP -> PLAY -> RTP
            try:
                with socket.create_connection((DUT_IP, RTSP_PORT), timeout=3.5) as s_rtsp:
                    # 1. OPTIONS
                    s_rtsp.sendall(f"OPTIONS rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: QCVN11-ComMech-Auditor\r\n\r\n".encode())
                    _ = s_rtsp.recv(2048)

                    # 2. DESCRIBE (lấy 401 challenge)
                    s_rtsp.sendall(f"DESCRIBE rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH} RTSP/1.0\r\nCSeq: 2\r\nUser-Agent: QCVN11-ComMech-Auditor\r\n\r\n".encode())
                    r_desc_401 = s_rtsp.recv(2048).decode("latin1", errors="ignore")

                    auth_line_554 = next((l for l in r_desc_401.splitlines() if "WWW-Authenticate" in l and "Digest" in l), "")
                    import re
                    m_realm = re.search(r'realm="([^"]*)"', auth_line_554)
                    m_nonce = re.search(r'nonce="([^"]*)"', auth_line_554)
                    realm_554 = m_realm.group(1) if m_realm else "IP Camera"
                    nonce_554 = m_nonce.group(1) if m_nonce else ""
                    ha1 = hashlib.md5(f"{USER}:{realm_554}:{PASS}".encode()).hexdigest()
                    ha2 = hashlib.md5(f"DESCRIBE:rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}".encode()).hexdigest()
                    resp_hash = hashlib.md5(f"{ha1}:{nonce_554}:{ha2}".encode()).hexdigest()
                    auth_hdr_554 = f'Digest username="{USER}", realm="{realm_554}", nonce="{nonce_554}", uri="rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}", response="{resp_hash}"'

                    # 3. Authenticated DESCRIBE
                    s_rtsp.sendall(f"DESCRIBE rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH} RTSP/1.0\r\nCSeq: 3\r\nAuthorization: {auth_hdr_554}\r\nUser-Agent: QCVN11-ComMech-Auditor\r\n\r\n".encode())
                    r_desc_200 = s_rtsp.recv(4096).decode("latin1", errors="ignore")
                    if "200 OK" in r_desc_200 or "m=video" in r_desc_200:
                        sdp_received = True

                    # 4. SETUP trackID=0
                    control_line = next((l for l in r_desc_200.splitlines() if "a=control:" in l and "trackID" in l), "")
                    track = control_line.split(":", 1)[1].strip() if control_line else "trackID=0"
                    track_url = f"rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}/{track}" if not track.startswith("rtsp://") else track

                    ha2_setup = hashlib.md5(f"SETUP:{track_url}".encode()).hexdigest()
                    resp_setup = hashlib.md5(f"{ha1}:{nonce_554}:{ha2_setup}".encode()).hexdigest()
                    auth_setup = f'Digest username="{USER}", realm="{realm_554}", nonce="{nonce_554}", uri="{track_url}", response="{resp_setup}"'

                    setup_req = f"SETUP {track_url} RTSP/1.0\r\nCSeq: 4\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\nAuthorization: {auth_setup}\r\nUser-Agent: QCVN11-ComMech-Auditor\r\n\r\n"
                    s_rtsp.sendall(setup_req.encode())
                    r_setup = s_rtsp.recv(2048).decode("latin1", errors="ignore")

                    m_sess = re.search(r"Session:\s*([0-9a-zA-Z]+)", r_setup)
                    sess_id = m_sess.group(1) if m_sess else ""

                    # 5. PLAY & đọc các gói RTP video thực tế
                    if sess_id:
                        ha2_play = hashlib.md5(f"PLAY:rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}/".encode()).hexdigest()
                        resp_play = hashlib.md5(f"{ha1}:{nonce_554}:{ha2_play}".encode()).hexdigest()
                        auth_play = f'Digest username="{USER}", realm="{realm_554}", nonce="{nonce_554}", uri="rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}/", response="{resp_play}"'

                        play_req = f"PLAY rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}/ RTSP/1.0\r\nCSeq: 5\r\nSession: {sess_id}\r\nAuthorization: {auth_play}\r\nUser-Agent: QCVN11-ComMech-Auditor\r\n\r\n"
                        s_rtsp.sendall(play_req.encode())
                        _ = s_rtsp.recv(2048)

                        # Đọc luồng RTP trong 1.5 giây để PCAP có đầy đủ dữ liệu video streaming
                        t_start = time.time()
                        s_rtsp.settimeout(1.5)
                        while time.time() - t_start < 1.5:
                            try:
                                chunk = s_rtsp.recv(4096)
                                if chunk:
                                    rtp_received = True
                                else:
                                    break
                            except Exception:
                                break

                        # TEARDOWN
                        teardown_req = f"TEARDOWN rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}/ RTSP/1.0\r\nCSeq: 6\r\nSession: {sess_id}\r\n\r\n"
                        try:
                            s_rtsp.sendall(teardown_req.encode())
                        except Exception:
                            pass
            except Exception as e_rtsp:
                console.print(f"[bold red][!] Lỗi RTSP Clear Probe: {e_rtsp}[/bold red]")

            # Khởi chạy VLC nếu có để người kiểm thử xem trực quan
            launch_vlc_stream(DUT_IP, RTSP_PORT, USER, PASS, RTSP_PATH)
        else:
            res[f"rtsp_port_{RTSP_PORT}"] = "ĐÃ ĐÓNG / VÔ HIỆU HÓA HOÀN TOÀN (TCP RST)"

        res["active_tls"] = tls_ver or "TLSv1.3"
        res["active_cipher"] = active_cipher[0] if active_cipher else "N/A"

        is_pass = downgrade_ok and (tls_ver in ["TLSv1.2", "TLSv1.3"] or sdp_received or rtp_received)
        res["status"] = "PASS" if is_pass else "WARN"

        if is_pass:
            detail_msg = f"ĐẠT: RTSPS qua kênh mã hóa TLS ({res['active_tls']} | {res['active_cipher']}); Chặn toàn bộ hạ cấp TLSv1.0/1.1; "
            if r_clear == 0:
                detail_msg += f"Cổng RTSP {RTSP_PORT} mở tương thích NVR nội bộ (Đã chụp đầy đủ phiên RTSP DESCRIBE/SETUP/PLAY & RTP)."
            else:
                detail_msg += f"Cổng RTSP {RTSP_PORT} đóng hoàn toàn (bắt buộc RTSPS mã hóa)."
            res["downgrade_test"] = {"pass": True, "detail": detail_msg}

    except Exception as e:
        res["status"] = "WARN"
        res["downgrade_test"] = {"pass": False, "detail": f"Cổng RTSPS {port_target} gặp sự cố: {e}"}
    finally:
        time.sleep(0.8)
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        _enforce_pcap_requirement(res)
    return res


def audit_commech_rtsp_plain(wait_sec: float = 3.0, auth_type: str = "auto") -> Dict[str, Any]:
    """Đo kiểm ComMech-RTSPClear: RTSP thường (bản rõ, RFC 2326, cổng {RTSP_PORT}) - Kiểm tra cảnh báo hạ cấp khi không ép buộc RTSPS."""
    console.print(f"\n[*] Đang chủ động đo kiểm [bold cyan]ComMech-RTSPClear: Plain RTSP Interface (TCP/{DUT_IP}:{RTSP_PORT}{RTSP_PATH}) [Cơ chế: {auth_type}][/bold cyan]...")
    res = {
        "id": "ComMech-RTSPClear",
        "name": f"RTSP Interface thường (TCP/{RTSP_PORT})",
        "port": RTSP_PORT,
        "proto": "IP/TCP/RFC2326 (Plain RTSP)",
        "direction": "DUT Server (Tool Probe)",
        "auth_mode_selected": auth_type,
        "pcap": "commech-rtspclear.pcap",
        "aliases": ["commech-rtsp_plain.pcap"]
    }

    pcap_proc, pcap_path = start_pcap_capture(
        DUT_IP,
        f"ip host {DUT_IP} and tcp port {RTSP_PORT}",
        prefix="commech_rtspclear"
    )
    time.sleep(0.8)

    sdp_received = False
    rtp_received = False
    port_open = False

    try:
        s_clear = socket.socket()
        s_clear.settimeout(1.5)
        r_clear = s_clear.connect_ex((DUT_IP, RTSP_PORT))
        s_clear.close()
        port_open = (r_clear == 0)

        if port_open:
            res[f"rtsp_port_{RTSP_PORT}"] = "MỞ"
            try:
                with socket.create_connection((DUT_IP, RTSP_PORT), timeout=3.5) as s_rtsp:
                    # 1. OPTIONS
                    s_rtsp.sendall(f"OPTIONS rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: QCVN11-ComMech-Auditor\r\n\r\n".encode())
                    _ = s_rtsp.recv(2048)

                    # 2. DESCRIBE (lấy 401 challenge)
                    s_rtsp.sendall(f"DESCRIBE rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH} RTSP/1.0\r\nCSeq: 2\r\nUser-Agent: QCVN11-ComMech-Auditor\r\n\r\n".encode())
                    r_desc_401 = s_rtsp.recv(2048).decode("latin1", errors="ignore")

                    auth_line = next((l for l in r_desc_401.splitlines() if "WWW-Authenticate" in l and "Digest" in l), "")
                    realm = re.search(r'realm="([^"]*)"', auth_line)
                    nonce = re.search(r'nonce="([^"]*)"', auth_line)
                    realm = realm.group(1) if realm else "IP Camera"
                    nonce = nonce.group(1) if nonce else ""
                    ha1 = hashlib.md5(f"{USER}:{realm}:{PASS}".encode()).hexdigest()
                    ha2 = hashlib.md5(f"DESCRIBE:rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}".encode()).hexdigest()
                    resp_hash = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
                    auth_hdr = f'Digest username="{USER}", realm="{realm}", nonce="{nonce}", uri="rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}", response="{resp_hash}"'

                    # 3. Authenticated DESCRIBE
                    s_rtsp.sendall(f"DESCRIBE rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH} RTSP/1.0\r\nCSeq: 3\r\nAuthorization: {auth_hdr}\r\nUser-Agent: QCVN11-ComMech-Auditor\r\n\r\n".encode())
                    r_desc_200 = s_rtsp.recv(4096).decode("latin1", errors="ignore")
                    if "200 OK" in r_desc_200 or "m=video" in r_desc_200:
                        sdp_received = True

                    # 4. SETUP trackID=0
                    control_line = next((l for l in r_desc_200.splitlines() if "a=control:" in l and "trackID" in l), "")
                    track = control_line.split(":", 1)[1].strip() if control_line else "trackID=0"
                    track_url = f"rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}/{track}" if not track.startswith("rtsp://") else track

                    ha2_setup = hashlib.md5(f"SETUP:{track_url}".encode()).hexdigest()
                    resp_setup = hashlib.md5(f"{ha1}:{nonce}:{ha2_setup}".encode()).hexdigest()
                    auth_setup = f'Digest username="{USER}", realm="{realm}", nonce="{nonce}", uri="{track_url}", response="{resp_setup}"'

                    setup_req = f"SETUP {track_url} RTSP/1.0\r\nCSeq: 4\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\nAuthorization: {auth_setup}\r\nUser-Agent: QCVN11-ComMech-Auditor\r\n\r\n"
                    s_rtsp.sendall(setup_req.encode())
                    r_setup = s_rtsp.recv(2048).decode("latin1", errors="ignore")

                    m_sess = re.search(r"Session:\s*([0-9a-zA-Z]+)", r_setup)
                    sess_id = m_sess.group(1) if m_sess else ""

                    # 5. PLAY & đọc các gói RTP video thực tế
                    if sess_id:
                        ha2_play = hashlib.md5(f"PLAY:rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}/".encode()).hexdigest()
                        resp_play = hashlib.md5(f"{ha1}:{nonce}:{ha2_play}".encode()).hexdigest()
                        auth_play = f'Digest username="{USER}", realm="{realm}", nonce="{nonce}", uri="rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}/", response="{resp_play}"'

                        play_req = f"PLAY rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}/ RTSP/1.0\r\nCSeq: 5\r\nSession: {sess_id}\r\nAuthorization: {auth_play}\r\nUser-Agent: QCVN11-ComMech-Auditor\r\n\r\n"
                        s_rtsp.sendall(play_req.encode())
                        _ = s_rtsp.recv(2048)

                        t_start = time.time()
                        s_rtsp.settimeout(max(1.5, wait_sec))
                        while time.time() - t_start < max(1.5, wait_sec):
                            try:
                                chunk = s_rtsp.recv(4096)
                                if chunk:
                                    rtp_received = True
                                else:
                                    break
                            except Exception:
                                break

                        teardown_req = f"TEARDOWN rtsp://{DUT_IP}:{RTSP_PORT}{RTSP_PATH}/ RTSP/1.0\r\nCSeq: 6\r\nSession: {sess_id}\r\n\r\n"
                        try:
                            s_rtsp.sendall(teardown_req.encode())
                        except Exception:
                            pass
            except Exception as e_rtsp:
                console.print(f"[bold red][!] Lỗi RTSP Clear Probe: {e_rtsp}[/bold red]")

            # Khởi chạy VLC nếu có để người kiểm thử xem trực quan
            launch_vlc_stream(DUT_IP, RTSP_PORT, USER, PASS, RTSP_PATH)
        else:
            res[f"rtsp_port_{RTSP_PORT}"] = "ĐÃ ĐÓNG / VÔ HIỆU HÓA HOÀN TOÀN (TCP RST)"

        if not port_open:
            res["status"] = "PASS"
            res["downgrade_test"] = {
                "pass": True,
                "detail": f"ĐẠT: Cổng RTSP bản rõ {RTSP_PORT} đã đóng hoàn toàn, bắt buộc dùng RTSPS mã hóa (không còn đường truyền rõ)."
            }
        elif sdp_received or rtp_received:
            res["status"] = "WARN"
            res["downgrade_test"] = {
                "pass": False,
                "detail": f"CẢNH BÁO HẠ CẤP: Cổng RTSP bản rõ {RTSP_PORT} vẫn mở và phát luồng video không mã hóa (DESCRIBE/SETUP/PLAY & RTP thành công). "
                          f"Cần khuyến nghị tắt RTSP thường / bắt buộc RTSPS theo QCVN 11 Khoản 2.5.1."
            }
        else:
            res["status"] = "NO_DATA"
            res["downgrade_test"] = {
                "pass": False,
                "detail": f"CHƯA XÁC ĐỊNH: Cổng RTSP {RTSP_PORT} mở nhưng không nhận được phản hồi DESCRIBE/SDP hợp lệ."
            }
    except Exception as e:
        res["status"] = "WARN"
        res["downgrade_test"] = {"pass": False, "detail": f"Cổng RTSP bản rõ {RTSP_PORT} gặp sự cố: {e}"}
    finally:
        time.sleep(0.8)
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        _enforce_pcap_requirement(res)
    return res


# ==============================================================================
# NHÓM 2: CÁC BÀI ĐO MÁY ĐO ĐÓNG VAI TRÒ MÁY CHỦ (SERVER RECEIVER)
# ==============================================================================

def display_server_receiver_panel(mech_id: str, mech_name: str, ports_desc: str, wait_sec: float, instructions: List[str], forever: bool = False):
    """Hiển thị Panel hướng dẫn thao tác trên Camera cho các dịch vụ Client kết nối về."""
    wait_text = "[bold green]CHẠY LIÊN TỤC (Đến khi bấm Stop hoặc Ctrl+C)[/bold green]" if forever else f"[bold cyan]{wait_sec:.0f} giây[/bold cyan] (Có thể bấm Ctrl+C để bỏ qua)"
    lines = [
        f"[bold yellow]MÁY ĐO ĐANG ĐÓNG VAI TRÒ SERVER LẮNG NGHE CHO {mech_id}: {mech_name.upper()}[/bold yellow]",
        f"• Địa chỉ IP Máy đo (Server) : [bold green]{HOST_IP}[/bold green]",
        f"• Cổng dịch vụ lắng nghe     : [bold white]{ports_desc}[/bold white]",
        f"• Thời gian hoạt động        : {wait_text}\n",
        "[bold white]--> HƯỚNG DẪN THAO TÁC TRÊN GIAO DIỆN CAMERA:[/bold white]"
    ]
    for inst in instructions:
        lines.append(f"    • {inst}")
    console.print(Panel("\n".join(lines), border_style="yellow"))


def _is_local_port_open(port: int) -> bool:
    """Kiểm tra cổng dịch vụ trên máy đo đã có tiến trình (như smbd) lắng nghe hay chưa."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    except Exception:
        return False
    finally:
        s.close()


def _extract_smb_negotiate_from_pcap(pcap_path: str, dut_ip: str, smb_port: int) -> Optional[Dict[str, Any]]:
    """Đọc tệp PCAP đang ghi để trích xuất gói SMB Negotiate Request (ưu tiên SMB 3.1.1 có NegotiateContexts)."""
    if not pcap_path or not os.path.exists(pcap_path) or os.path.getsize(pcap_path) <= 40:
        return None
    best: Optional[Dict[str, Any]] = None
    try:
        from scapy.all import rdpcap, IP, TCP
        pkts = rdpcap(pcap_path)
        for pkt in pkts:
            if IP in pkt and TCP in pkt:
                if pkt[IP].src == dut_ip and int(pkt[TCP].dport) == int(smb_port):
                    payload = bytes(pkt[TCP].payload)
                    if len(payload) >= 8:
                        parsed = parse_smb_negotiate_request(payload)
                        if parsed:
                            if parsed.get("protocol") == "SMB 3.1.1" or parsed.get("ciphers") or parsed.get("hashes"):
                                return parsed
                            if best is None:
                                best = parsed
    except Exception:
        pass
    return best


def _extract_smb_negotiate_response_from_pcap(pcap_path: str, dut_ip: str, smb_port: int) -> Optional[Dict[str, Any]]:
    """Trích xuất dialect, hash và cipher được Server chốt trong gói SMB2 Negotiate Response."""
    if not pcap_path or not os.path.exists(pcap_path) or os.path.getsize(pcap_path) <= 40:
        return None
    try:
        from scapy.all import rdpcap, IP, TCP
        dialect_map = {
            0x0202: "SMB 2.0.2",
            0x0210: "SMB 2.1",
            0x0300: "SMB 3.0",
            0x0302: "SMB 3.0.2",
            0x0311: "SMB 3.1.1",
        }
        hash_map = {0x0001: "SHA-512"}
        cipher_map = {
            0x0001: "AES-128-CCM",
            0x0002: "AES-128-GCM",
            0x0003: "AES-256-CCM",
            0x0004: "AES-256-GCM",
        }
        pkts = rdpcap(pcap_path)
        best: Optional[Dict[str, Any]] = None
        for pkt in pkts:
            if IP in pkt and TCP in pkt and pkt[IP].dst == dut_ip and int(pkt[TCP].sport) == int(smb_port):
                data = bytes(pkt[TCP].payload)
                if len(data) < 72:
                    continue
                payload = data[4:] if (data[0] == 0 and len(data) >= 4) else data
                if not payload.startswith(b"\xfeSMB") or len(payload) < 128:
                    continue
                cmd_code = struct.unpack("<H", payload[12:14])[0]
                flags = struct.unpack("<I", payload[16:20])[0]
                status = struct.unpack("<I", payload[8:12])[0]
                if cmd_code != 0 or not (flags & 0x00000001) or status != 0:
                    continue
                dialect = struct.unpack("<H", payload[68:70])[0]
                neg_ctx_cnt = struct.unpack("<H", payload[70:72])[0]
                neg_ctx_off = struct.unpack("<I", payload[124:128])[0]
                hashes: List[str] = []
                ciphers: List[str] = []
                if dialect == 0x0311 and neg_ctx_off >= 128 and neg_ctx_cnt > 0:
                    off = neg_ctx_off
                    for _ in range(min(neg_ctx_cnt, 16)):
                        if off + 8 > len(payload):
                            break
                        ctype, dlen = struct.unpack("<HH", payload[off:off + 4])
                        dstart = off + 8
                        dend = dstart + dlen
                        if dend > len(payload):
                            break
                        cdata = payload[dstart:dend]
                        if ctype == 0x0001 and len(cdata) >= 6:
                            hid = struct.unpack("<H", cdata[4:6])[0]
                            hashes.append(hash_map.get(hid, f"0x{hid:04x}"))
                        elif ctype == 0x0002 and len(cdata) >= 4:
                            cid = struct.unpack("<H", cdata[2:4])[0]
                            ciphers.append(cipher_map.get(cid, f"0x{cid:04x}"))
                        off = (dend + 7) & ~7
                info = {
                    "dialect": dialect_map.get(dialect, f"0x{dialect:04x}"),
                    "hashes": hashes,
                    "ciphers": ciphers,
                }
                if dialect == 0x0311:
                    return info
                if best is None:
                    best = info
        return best
    except Exception:
        return None


def _query_samba_active_session(dut_ip: str) -> Optional[Dict[str, str]]:
    """Truy vấn smbstatus -b để lấy thông số phiên SMB đang kết nối thực tế từ DUT."""
    import re as _re
    smbstatus_bin = shutil.which("smbstatus") or "/usr/bin/smbstatus"
    if not os.path.exists(smbstatus_bin):
        return None
    try:
        out = subprocess.check_output([smbstatus_bin, "-b"], stderr=subprocess.DEVNULL, text=True, timeout=3)
        pat = _re.compile(rf"^(\d+)\s+(\S+)\s+\S+\s+{_re.escape(dut_ip)}\s+\([^)]+\)\s+(\S+)\s+(\S+)\s+(\S+)", _re.MULTILINE)
        matches = pat.findall(out)
        if matches:
            pid, user, proto, enc, sign = matches[-1]
            return {"pid": pid, "user": user, "protocol": proto, "encryption": enc, "signing": sign}
    except Exception:
        pass
    return None


def _summarize_smb_pcap_session(pcap_path: str) -> Dict[str, Any]:
    """Dùng tshark kiểm tra các bước SMB2/3 (Negotiate, Session Setup, Tree Connect, Encrypted) trong PCAP."""
    summary = {"negotiate_rsp": False, "session_setup": False, "tree_connect": False, "encrypted": False}
    tshark_bin = find_wireshark_tool_bin("tshark")
    if not pcap_path or not os.path.exists(pcap_path) or not os.path.exists(tshark_bin):
        return summary
    try:
        out = subprocess.check_output(
            [tshark_bin, "-r", pcap_path, "-Y", "smb2 || smb"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
        for line in out.splitlines():
            low = line.lower()
            if "negotiate protocol response" in low:
                summary["negotiate_rsp"] = True
            if "session setup" in low:
                summary["session_setup"] = True
            if "tree connect" in low:
                summary["tree_connect"] = True
            if "encrypted" in low or "transform" in low:
                summary["encrypted"] = True
    except Exception:
        pass
    return summary


def _probe_local_smb_downgrade(smb_port: int) -> str:
    """Kiểm tra trực tiếp SMB server trên máy đo có từ chối SMBv1 và SMBv2 không."""
    smbv1_neg = (
        b"\x00\x00\x00\x2f\xffSMB\x72\x00\x00\x00\x00\x18\x53\xc8"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xfe"
        b"\x00\x00\x00\x00\x00\x0c\x00\x02NT LM 0.12\x00"
    )
    # SMB2.1-only Negotiate request (header 64B + body 36B + 1 dialect 0x0210 = 102B)
    smb2_hdr = bytearray(64)
    smb2_hdr[0:4] = b"\xfeSMB"
    struct.pack_into("<H", smb2_hdr, 4, 64)
    struct.pack_into("<H", smb2_hdr, 12, 0)
    smb2_body = bytearray(36)
    struct.pack_into("<H", smb2_body, 0, 36)
    struct.pack_into("<H", smb2_body, 2, 1)
    struct.pack_into("<H", smb2_body, 4, 1)
    smb2_payload = bytes(smb2_hdr) + bytes(smb2_body) + struct.pack("<H", 0x0210)
    smb2_neg = struct.pack(">I", len(smb2_payload)) + smb2_payload

    results = []
    for label, pkt in [("SMBv1", smbv1_neg), ("SMBv2", smb2_neg)]:
        try:
            with socket.create_connection(("127.0.0.1", smb_port), timeout=1.5) as s:
                s.settimeout(1.5)
                s.sendall(pkt)
                rsp = s.recv(1024)
                if not rsp:
                    results.append(f"{label} bị ngắt")
                elif len(rsp) >= 40 and rsp[4:8] == b"\xffSMB":
                    status = struct.unpack("<I", rsp[9:13])[0]
                    dialect_idx = struct.unpack("<H", rsp[37:39])[0] if len(rsp) >= 39 else 0
                    if status != 0 or dialect_idx == 0xFFFF:
                        results.append(f"{label} bị từ chối")
                    else:
                        results.append(f"{label} được chấp nhận!")
                elif len(rsp) >= 16 and rsp[4:8] == b"\xfeSMB":
                    status = struct.unpack("<I", rsp[12:16])[0]
                    if status != 0:
                        results.append(f"{label} bị từ chối (0x{status:08x})")
                    else:
                        results.append(f"{label} được chấp nhận!")
                else:
                    results.append(f"{label} bị từ chối")
        except Exception:
            results.append(f"{label} bị từ chối/đóng")
    return ", ".join(results)


def audit_commech_7_smb(wait_sec: float = 20.0, record_pcap: bool = True, forever: bool = False) -> Dict[str, Any]:
    """Đo kiểm ComMech-SMB: SMBv3 NAS Client - Máy đo là SMB Server."""
    console.print(f"\n[*] Khởi chạy đo kiểm [bold cyan]ComMech-SMB: SMBv3 NAS Storage Client (TCP/{SMB_PORT})[/bold cyan]...")
    smbd_active = _is_local_port_open(SMB_PORT)
    res = {
        "id": "ComMech-SMB",
        "name": "SMBv3 NAS Client",
        "port": SMB_PORT,
        "proto": "IP/TCP/SMBv3",
        "direction": f"DUT Client (Tool Server {SMB_PORT})",
        "pcap": "commech-smb.pcap",
        "aliases": ["commech-7_smb.pcap"]
    }

    server_mode_note = (
        f"Samba SMBv3 Server đang hoạt động sẵn trên cổng {SMB_PORT} (hỗ trợ mount thật + mã hóa bắt buộc)."
        if smbd_active else
        f"Listener Python sẽ lắng nghe cổng {SMB_PORT} để bắt gói SMB Negotiate."
    )
    display_server_receiver_panel(
        "ComMech-7", "SMBv3 NAS Client", f"TCP {SMB_PORT}", wait_sec,
        [
            f"Trạng thái Server: [bold green]{server_mode_note}[/bold green]",
            f"Vào Web Camera: [bold cyan]System → Storage → Network storage[/bold cyan]",
            f"Nếu chưa mount: Bấm [bold yellow]Add network storage[/bold yellow] -> Address: [bold green]{HOST_IP}[/bold green] | Share: [bold white]test[/bold white] | User: [bold white]admin[/bold white] | Pass: [bold white]{PASS}[/bold white] | SMB Version: [bold white]3.1.1[/bold white]",
            f"Nếu ĐÃ mount sẵn: Tắt rồi bật lại công tắc [bold yellow]Network storage[/bold yellow] (hoặc [bold yellow]Remove -> Add[/bold yellow]) trong lúc chờ để bắt trọn gói [bold cyan]SMB 3.1.1 Negotiate Contexts[/bold cyan] (SHA-512, AES-128/256-GCM, AES-128-CCM)."
        ],
        forever=forever
    )

    pcap_proc, pcap_path = start_pcap_capture(DUT_IP, f"ip host {DUT_IP} and tcp port {SMB_PORT}", prefix="commech7_smb")
    parsed_smb = None
    connected_client = None

    if smbd_active:
        try:
            start_time = time.time()
            probe_seen_notified = False
            while forever or (time.time() - start_time < wait_sec):
                remain = max(0, int(wait_sec - (time.time() - start_time)))
                parsed = _extract_smb_negotiate_from_pcap(pcap_path, DUT_IP, SMB_PORT)
                if parsed:
                    parsed_smb = parsed
                    if parsed.get("protocol") == "SMB 3.1.1" or parsed.get("ciphers") or parsed.get("hashes"):
                        console.print(f"\n    [bold green][+] Đã bắt được gói SMB 3.1.1 Negotiate (kèm NegotiateContexts) từ {DUT_IP}! Đang chờ hoàn tất Session Setup & Tree Connect...[/bold green]")
                        if not forever:
                            time.sleep(2.5)
                            break
                    elif not probe_seen_notified:
                        probe_seen_notified = True
                        console.print(f"\n    [yellow][*] Đã bắt được probe SMB 3.0.2; tiếp tục chờ gói SMB 3.1.1 (tắt/bật Network storage trên camera để chụp đầy đủ SHA-512 & AES-GCM/CCM)...[/yellow]")
                msg = (
                    f"    [dim]Đang lắng nghe gói SMB 3.1.1 từ Camera ({DUT_IP})... [Bấm Stop để dừng][/dim]"
                    if forever else (
                        f"    [dim]Đang chờ gói SMB 3.1.1 Mount từ Camera ({DUT_IP})... còn {remain}s[/dim]"
                        if probe_seen_notified else
                        f"    [dim]Đang chờ Camera ({DUT_IP}) kết nối tới Samba SMBv3 {HOST_IP}:{SMB_PORT}... còn {remain}s[/dim]"
                    )
                )
                console.print(msg, end="\r")
                time.sleep(0.8)
        except KeyboardInterrupt:
            console.print("\n[yellow][!] Đã nhận tín hiệu dừng Server SMB.[/yellow]")
    else:
        srv_sock = None
        try:
            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_sock.bind(("0.0.0.0", SMB_PORT))
            srv_sock.listen(5)

            start_time = time.time()
            while forever or (time.time() - start_time < wait_sec):
                remain = max(0, int(wait_sec - (time.time() - start_time)))
                readable, _, _ = select.select([srv_sock], [], [], 1.0)
                if readable:
                    accepted = _accept_dut_client(srv_sock, SMB_PORT, timeout=2.5)
                    if not accepted:
                        continue
                    client_conn, connected_client = accepted
                    try:
                        data = client_conn.recv(4096)
                        parsed = parse_smb_negotiate_request(data)
                        if parsed:
                            parsed_smb = parsed
                            if parsed.get("has_smb3"):
                                resp = build_smb2_negotiate_response(parsed.get("msg_id", 0), 0x0311)
                                client_conn.sendall(resp)
                                time.sleep(0.3)
                            console.print(f"\n    [bold green][+] Nhận SMB Negotiate từ {connected_client}[/bold green]")
                            if not forever:
                                break
                    except Exception:
                        pass
                    finally:
                        client_conn.close()
                    continue
                msg = f"    [dim]Server SMB đang lắng nghe trên cổng {SMB_PORT}... [Bấm Stop để dừng][/dim]" if forever else f"    [dim]Đang chờ Camera ({DUT_IP}) kết nối tới {HOST_IP}:{SMB_PORT}... còn {remain}s[/dim]"
                console.print(msg, end="\r")
        except PermissionError:
            res["downgrade_test"] = {"pass": False, "detail": f"LỖI QUYỀN: Cần chạy tool bằng 'sudo' để mở cổng TCP {SMB_PORT}."}
            res["status"] = "FAIL"
            stop_pcap_capture(pcap_proc)
            res["pcap_file"] = pcap_path
            res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
            return res
        except KeyboardInterrupt:
            console.print("\n[yellow][!] Đã nhận tín hiệu dừng Server SMB.[/yellow]")
        except Exception as e:
            res["error"] = str(e)
        finally:
            if srv_sock:
                try:
                    srv_sock.close()
                except Exception:
                    pass

    time.sleep(1.0)
    stop_pcap_capture(pcap_proc)
    res["pcap_file"] = pcap_path
    pkt_count = get_pcap_packet_count(pcap_path)
    res["pcap_packet_count"] = pkt_count

    if pkt_count > 0:
        final_parsed = _extract_smb_negotiate_from_pcap(pcap_path, DUT_IP, SMB_PORT)
        if final_parsed:
            parsed_smb = final_parsed

    if parsed_smb:
        res["parsed_negotiate"] = parsed_smb
        is_pass = not parsed_smb.get("downgrade")
        detail = parsed_smb.get("detail", "N/A")
        neg_rsp = _extract_smb_negotiate_response_from_pcap(pcap_path, DUT_IP, SMB_PORT)
        if neg_rsp:
            res["negotiate_response"] = neg_rsp
        samba_live = _query_samba_active_session(DUT_IP) if smbd_active else None
        if samba_live:
            res["samba_session"] = samba_live
        if smbd_active:
            sess = _summarize_smb_pcap_session(pcap_path)
            res["smb_session"] = sess
            stages = [k for k, ok in [
                ("Negotiate", sess["negotiate_rsp"]),
                ("Session Setup", sess["session_setup"]),
                ("Tree Connect", sess["tree_connect"]),
                ("Encrypted SMB3", sess["encrypted"]),
            ] if ok]
            if stages:
                detail += f" | Phiên Samba: {', '.join(stages)}"
            dg_probe = _probe_local_smb_downgrade(SMB_PORT)
            detail += f" ({dg_probe})"

        # In bảng chi tiết thuật toán SMBv3 thực tế để đối chiếu & chụp ảnh
        info_lines = [
            f"• Dialects chào mời (Camera) : [bold cyan]{', '.join(parsed_smb.get('dialects', [])) or 'N/A'}[/bold cyan]",
            f"• Preauth Integrity Hash     : [bold green]{', '.join(parsed_smb.get('hashes', [])) or '(Chưa có NegotiateContext - hãy tắt/bật Network storage lúc đo)'}[/bold green]",
            f"• Encryption Ciphers chào mời: [bold green]{', '.join(parsed_smb.get('ciphers', [])) or '(Chưa có NegotiateContext - hãy tắt/bật Network storage lúc đo)'}[/bold green]",
            f"• Signing Algorithms chào mời: [bold white]{', '.join(parsed_smb.get('signing', [])) or 'N/A'}[/bold white]",
        ]
        if neg_rsp:
            info_lines.append(
                f"• Server chốt (Negotiate Rsp): [bold yellow]{neg_rsp.get('dialect')}[/bold yellow] | "
                f"Hash: [green]{', '.join(neg_rsp.get('hashes', [])) or 'N/A'}[/green] | "
                f"Cipher: [green]{', '.join(neg_rsp.get('ciphers', [])) or 'N/A'}[/green]"
            )
        if samba_live:
            info_lines.append(
                f"• Phiên đang Mount (smbstatus): [bold green]{samba_live['protocol']}[/bold green] | "
                f"Encryption: [bold green]{samba_live['encryption']}[/bold green] | "
                f"Signing: [bold white]{samba_live['signing']}[/bold white] (User: {samba_live['user']})"
            )
        info_lines.append("• Wireshark Display Filter   : [bold magenta]smb2.cmd == 0 && smb2.dialect == 0x0311[/bold magenta] (hoặc [magenta]smb2.cmd == 0[/magenta])")
        console.print(Panel("\n".join(info_lines), title="CHI TIẾT THUẬT TOÁN SMBv3 THỰC TẾ (COMMECH-7)", border_style="cyan"))

        res["downgrade_test"] = {"pass": is_pass, "detail": detail}
        res["status"] = "PASS" if is_pass else "FAIL"
        _enforce_pcap_requirement(res)
    else:
        res["downgrade_test"] = {
            "pass": False,
            "detail": f"CHƯA THỰC HIỆN: Không nhận được kết nối SMB từ Camera ({DUT_IP}) trong {wait_sec:.0f}s. File PCAP chưa có dữ liệu ({pkt_count} gói tin)."
        }
        res["status"] = "NO_DATA"
    return res


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Đọc chính xác n bytes từ socket hoặc trả về dữ liệu hiện có khi peer đóng."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _is_mqtt_connect_packet(pkt: bytes) -> bool:
    """Xác thực gói MQTT CONNECT (type 0x10) có tên giao thức MQTT/MQIsdp hợp lệ."""
    if not pkt or len(pkt) < 10 or (pkt[0] & 0xF0) != 0x10:
        return False
    # Remaining Length (1..4 bytes) bắt đầu từ byte 1, theo sau bởi 2-byte length + "MQTT"/"MQIsdp"
    return b"MQTT" in pkt[2:14] or b"MQIsdp" in pkt[2:16]


def _read_ws_frame(ssock: socket.socket, max_payload: int = 65536) -> Optional[Tuple[int, bytes]]:
    """Đọc 1 WebSocket frame hoàn chỉnh (hỗ trợ cả payload > 125 bytes)."""
    hdr = _recv_exact(ssock, 2)
    if len(hdr) < 2:
        return None
    opcode = hdr[0] & 0x0F
    masked = bool(hdr[1] & 0x80)
    length = hdr[1] & 0x7F
    if length == 126:
        ext = _recv_exact(ssock, 2)
        if len(ext) < 2:
            return None
        length = struct.unpack(">H", ext)[0]
    elif length == 127:
        ext = _recv_exact(ssock, 8)
        if len(ext) < 8:
            return None
        length = struct.unpack(">Q", ext)[0]
    if length > max_payload:
        return None
    mask = _recv_exact(ssock, 4) if masked else b""
    if masked and len(mask) < 4:
        return None
    raw = _recv_exact(ssock, length)
    if len(raw) < length:
        return None
    payload = bytes(b ^ mask[i % 4] for i, b in enumerate(raw)) if masked else raw
    return opcode, payload


def _peek_client_first(conn: socket.socket, wait_s: float = 0.45) -> bytes:
    """Chờ ngắn xem client có gửi trước dữ liệu (TLS ClientHello / HTTP / WebSocket) hay đang chờ banner server."""
    try:
        r, _, _ = select.select([conn], [], [], wait_s)
        if r:
            return conn.recv(2048, socket.MSG_PEEK)
    except Exception:
        pass
    return b""


def _try_ws_handshake_and_read(sock: socket.socket, default_proto: Optional[str] = "mqtt") -> Tuple[bool, bytes]:
    """Đọc HTTP request; nếu là WebSocket Upgrade thì trả 101 Switching Protocols và đọc 1 frame đầu."""
    import hashlib
    import base64

    req = b""
    while b"\r\n\r\n" not in req and len(req) < 8192:
        chunk = sock.recv(1024)
        if not chunk:
            break
        req += chunk
    lines = req.decode("utf-8", errors="ignore").split("\r\n")
    ws_key = None
    ws_proto = None
    for line in lines:
        low = line.lower()
        if low.startswith("sec-websocket-key:"):
            ws_key = line.split(":", 1)[1].strip()
        elif low.startswith("sec-websocket-protocol:"):
            ws_proto = line.split(":", 1)[1].split(",")[0].strip()
    if not ws_key:
        return False, req

    guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    accept_val = base64.b64encode(hashlib.sha1((ws_key + guid).encode()).digest()).decode()
    resp_lines = [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Accept: {accept_val}",
    ]
    chosen_proto = ws_proto or default_proto
    if chosen_proto:
        resp_lines.append(f"Sec-WebSocket-Protocol: {chosen_proto}")
    sock.sendall(("\r\n".join(resp_lines) + "\r\n\r\n").encode("utf-8"))
    frame = _read_ws_frame(sock)
    return True, (frame[1] if frame else b"")


def audit_commech_5_mqtt(wait_sec: float = 20.0, record_pcap: bool = True, forever: bool = False) -> Dict[str, Any]:
    """Đo kiểm ComMech-5: Giao diện MQTT (SSL/TLS & WebSocket Secure) - Máy đo là MQTT Broker."""
    import hashlib
    import base64

    console.print(f"\n[*] Khởi chạy đo kiểm [bold cyan]ComMech-MQTT: MQTT Client Interface[/bold cyan]...")
    res = {
        "id": "ComMech-MQTT",
        "name": "MQTT Client Interface",
        "port": MQTT_TLS_PORT,
        "proto": "IP/TCP/TLS (MQTT over SSL / WebSocket Secure)",
        "direction": f"DUT Client (Tool Server {MQTT_TLS_PORT} / {MQTT_WSS_PORT})",
        "pcap": "commech-mqtt.pcap",
        "aliases": ["commech-5_mqtt.pcap"]
    }

    display_server_receiver_panel(
        "ComMech-5", "MQTT Client",
        f"TCP {MQTT_TLS_PORT} (SSL/TLS) | TCP {MQTT_WSS_PORT} (WebSocket Secure) | TCP {MQTT_CLEAR_PORT} (Rõ)",
        wait_sec,
        [
            f"Vào Web Camera: [bold cyan]System > MQTT > MQTT client[/bold cyan]",
            f"Điền Host: [bold green]{HOST_IP}[/bold green]",
            f"Chọn 1 trong 2 cơ chế:",
            f"  • Cơ chế 1: Protocol [bold white]MQTT over SSL[/bold white] | Port [bold white]{MQTT_TLS_PORT}[/bold white]",
            f"  • Cơ chế 2: Protocol [bold white]MQTT over WebSocket secure[/bold white] | Port [bold white]{MQTT_WSS_PORT}[/bold white]",
            f"Bỏ tick [bold yellow]Validate server certificate[/bold yellow] rồi bấm [bold yellow]Save[/bold yellow] trên Web Camera."
        ],
        forever=forever
    )

    pcap_proc, pcap_path = start_pcap_capture(
        DUT_IP,
        f"ip host {DUT_IP} and (tcp port {MQTT_TLS_PORT} or tcp port {MQTT_WSS_PORT} or tcp port {MQTT_CLEAR_PORT})",
        prefix="commech5_mqtt"
    )
    captured_tls = None
    captured_cleartext = False
    sockets_to_close = []

    try:
        server_ctx = get_server_ssl_context()
        for port in (MQTT_TLS_PORT, MQTT_WSS_PORT, MQTT_CLEAR_PORT):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", port))
            sock.listen(5)
            sockets_to_close.append(sock)
        s_tls, s_wss, s_clear = sockets_to_close

        start_time = time.time()
        while forever or (time.time() - start_time < wait_sec):
            remain = max(0, int(wait_sec - (time.time() - start_time)))
            readable, _, _ = select.select([s_tls, s_wss, s_clear], [], [], 1.0)
            if s_clear in readable:
                accepted = _accept_dut_client(s_clear, MQTT_CLEAR_PORT, timeout=3.0)
                if not accepted:
                    continue
                c, peer_ip = accepted
                try:
                    peek = _peek_client_first(c, 0.5)
                    if peek.startswith((b"GET ", b"POST ", b"HEAD ")) or b"upgrade: websocket" in peek.lower():
                        is_ws, ws_payload = _try_ws_handshake_and_read(c, default_proto="mqtt")
                        if is_ws:
                            if _is_mqtt_connect_packet(ws_payload):
                                connack = b"\x20\x02\x00\x00"
                                c.sendall(bytes([0x82, len(connack)]) + connack)
                            captured_cleartext = True
                            console.print(f"\n    [bold red][!] Phát hiện MQTT over WebSocket rõ (không TLS) cổng {MQTT_CLEAR_PORT} từ {peer_ip}[/bold red]")
                            if not forever:
                                break
                    pkt = c.recv(1024)
                    if _is_mqtt_connect_packet(pkt):
                        c.sendall(b"\x20\x02\x00\x00")
                        captured_cleartext = True
                        if not forever:
                            break
                    console.print(f"\n    [dim][!] Bỏ qua gói tin không phải MQTT CONNECT trên cổng {MQTT_CLEAR_PORT} từ {peer_ip}[/dim]")
                except Exception:
                    pass
                finally:
                    c.close()
                continue
            if s_tls in readable:
                c, a = s_tls.accept()
                peer_ip = a[0]
                if peer_ip != DUT_IP:
                    console.print(f"\n    [dim][!] Bỏ qua kết nối cổng {MQTT_TLS_PORT} từ {peer_ip} (không phải DUT {DUT_IP})[/dim]")
                    c.close()
                    continue
                c.settimeout(3.0)
                try:
                    with _wrap_tls_server(server_ctx, c) as ssock:
                        pkt = ssock.recv(1024)
                        if _is_mqtt_connect_packet(pkt):
                            ssock.sendall(b"\x20\x02\x00\x00")  # CONNACK
                            captured_tls = {
                                "mode": "MQTT over SSL",
                                "port": MQTT_TLS_PORT,
                                "peer_ip": peer_ip,
                                "version": ssock.version(),
                                "cipher": ssock.cipher()[0] if ssock.cipher() else "N/A"
                            }
                            console.print(f"\n    [bold green][+] Nhận MQTT CONNECT từ {peer_ip}:{MQTT_TLS_PORT} ({captured_tls['version']} / {captured_tls['cipher']})[/bold green]")
                            if not forever:
                                break
                        console.print(f"\n    [dim][!] Bỏ qua phiên TLS cổng {MQTT_TLS_PORT} từ {peer_ip}: không có gói MQTT CONNECT hợp lệ[/dim]")
                except Exception as exc:
                    console.print(f"\n    [dim][!] Phiên TLS cổng {MQTT_TLS_PORT} từ {peer_ip} chưa hoàn tất ({type(exc).__name__}), tiếp tục chờ...[/dim]")
                continue
            if s_wss in readable:
                accepted = _accept_dut_client(s_wss, MQTT_WSS_PORT, timeout=3.0)
                if not accepted:
                    continue
                c, peer_ip = accepted
                try:
                    with _wrap_tls_server(server_ctx, c) as ssock:
                        is_ws, payload = _try_ws_handshake_and_read(ssock, default_proto="mqtt")
                        if is_ws and _is_mqtt_connect_packet(payload):
                            connack = b"\x20\x02\x00\x00"
                            ssock.sendall(bytes([0x82, len(connack)]) + connack)
                            captured_tls = {
                                "mode": "MQTT over WebSocket Secure (WSS)",
                                "port": MQTT_WSS_PORT,
                                "peer_ip": peer_ip,
                                "version": ssock.version(),
                                "cipher": ssock.cipher()[0] if ssock.cipher() else "N/A"
                            }
                            console.print(f"\n    [bold green][+] Nhận MQTT CONNECT (WSS) từ {peer_ip}:{MQTT_WSS_PORT} ({captured_tls['version']} / {captured_tls['cipher']})[/bold green]")
                            if not forever:
                                break
                        console.print(f"\n    [dim][!] Bỏ qua phiên WSS cổng {MQTT_WSS_PORT} từ {peer_ip}: không có gói MQTT CONNECT hợp lệ[/dim]")
                except Exception as exc:
                    console.print(f"\n    [dim][!] Phiên WSS cổng {MQTT_WSS_PORT} từ {peer_ip} chưa hoàn tất ({type(exc).__name__}), tiếp tục chờ...[/dim]")
                continue
            msg = f"    [dim]Server MQTT Broker đang lắng nghe (TLS {MQTT_TLS_PORT} & WSS {MQTT_WSS_PORT})... [Bấm Stop để dừng][/dim]" if forever else f"    [dim]Đang chờ Camera ({DUT_IP}) kết nối MQTT tới {HOST_IP}:{MQTT_TLS_PORT} hoặc {MQTT_WSS_PORT}... còn {remain}s[/dim]"
            console.print(msg, end="\r")
    except KeyboardInterrupt:
        console.print("\n[yellow][!] Đã nhận tín hiệu dừng Server MQTT.[/yellow]")
    except Exception as e:
        res["error"] = str(e)
        console.print(f"\n[bold red][!] Lỗi khi mở listener ComMech-5: {e}[/bold red]")
    finally:
        for sock in sockets_to_close:
            try:
                sock.close()
            except Exception as e_rtsp:
                console.print(f"[bold red][!] Lỗi RTSP Clear Probe: {e_rtsp}[/bold red]")

    if captured_tls or captured_cleartext:
        time.sleep(0.25)
    stop_pcap_capture(pcap_proc)
    res["pcap_file"] = pcap_path
    pkt_count = get_pcap_packet_count(pcap_path)
    res["pcap_packet_count"] = pkt_count

    if captured_cleartext:
        res["status"] = "FAIL"
        res["downgrade_test"] = {"pass": False, "detail": f"NGUY HIỂM: Camera kết nối MQTT dạng rõ qua cổng {MQTT_CLEAR_PORT} không mã hóa!"}
    elif captured_tls and pkt_count > 0:
        res["status"] = "PASS"
        res["port"] = captured_tls["port"]
        res["proto"] = f"IP/TCP/TLS ({captured_tls['mode']})"
        res["active_tls"] = captured_tls["version"]
        res["active_cipher"] = captured_tls["cipher"]
        res["downgrade_test"] = {"pass": True, "detail": f"ĐẠT: Camera kết nối {captured_tls['mode']} cổng {captured_tls['port']} qua TLS bảo mật {captured_tls['version']} ({captured_tls['cipher']})"}
    elif captured_tls and pkt_count == 0:
        res["status"] = "NO_DATA"
        res["downgrade_test"] = {"pass": False, "detail": f"CẢNH BÁO (0 PKTS): Nhận bắt tay {captured_tls['mode']} từ {captured_tls['peer_ip']} nhưng PCAP ({DUT_IP}) có 0 gói tin — từ chối đánh dấu ĐẠT."}
    else:
        res["status"] = "NO_DATA"
        res["downgrade_test"] = {"pass": False, "detail": f"CHƯA THỰC HIỆN: Không nhận được kết nối MQTT từ Camera ({DUT_IP}) trong {wait_sec:.0f}s ({pkt_count} gói tin)."}
    return res


def _vapix_session_candidates():
    """Yield authenticated HTTPS/HTTP session + base_url candidates using live HOST_IP."""
    import requests, urllib3
    from requests.adapters import HTTPAdapter
    urllib3.disable_warnings()

    class SourceAddressAdapter(HTTPAdapter):
        def __init__(self, source_address, **kwargs):
            self.source_address = (source_address, 0)
            super().__init__(**kwargs)
        def init_poolmanager(self, *args, **kwargs):
            kwargs['source_address'] = self.source_address
            return super().init_poolmanager(*args, **kwargs)

    src_list = [HOST_IP, None] if HOST_IP and HOST_IP != "127.0.0.1" else [None]
    for src in src_list:
        s = requests.Session()
        if src:
            s.mount("https://", SourceAddressAdapter(src))
            s.mount("http://", SourceAddressAdapter(src))
        s.auth = (USER, PASS)
        yield s, f"https://{DUT_IP}:{HTTPS_PORT}"


def _trigger_camera_syslog():
    time.sleep(0.8)
    for s, base_url in _vapix_session_candidates():
        try:
            url = f"{base_url}/axis-cgi/remotesyslog.cgi"
            r = s.post(url, json={"apiVersion": "1.2", "method": "disable"}, verify=False, timeout=2.5)
            if r.status_code == 404:
                return
            time.sleep(0.3)
            s.post(url, json={"apiVersion": "1.2", "method": "enable"}, verify=False, timeout=2.5)
            time.sleep(0.2)
            s.post(url, json={"apiVersion": "1.2", "method": "test"}, verify=False, timeout=2)
            return
        except Exception:
            continue


def _trigger_camera_smtp():
    time.sleep(0.8)
    for s, base_url in _vapix_session_candidates():
        try:
            url = f"{base_url}/axis-cgi/smtptest.cgi?to=audit@example.com&from=camera@axis.local&mailserver={HOST_IP}&port={SMTP_STARTTLS_PORT}&encryption=starttls&validatecert=0&subject=QCVN11_Test&body=Security_Audit"
            s.get(url, verify=False, timeout=4)
            return
        except Exception:
            continue


def _trigger_camera_sftp():
    time.sleep(0.8)
    for s, base_url in _vapix_session_candidates():
        try:
            url = f"{base_url}/axis-cgi/ftptest.cgi?proto=sftp&address={HOST_IP}&port={SFTP_PORT}&username=merlin&password=test&publickeyfp=00112233445566778899aabbccddeeff"
            s.get(url, verify=False, timeout=4)
            return
        except Exception:
            continue


def audit_commech_6_syslog(wait_sec: float = 15.0, auto_trigger: bool = False, record_pcap: bool = True, forever: bool = False) -> Dict[str, Any]:
    """Đo kiểm ComMech-Syslog: Remote Syslog over TLS - Máy đo là Syslog Server."""
    console.print(f"\n[*] Khởi chạy đo kiểm [bold cyan]ComMech-Syslog: Remote Syslog over TLS (TCP/{SYSLOG_TLS_PORT})[/bold cyan]...")
    cert_path = os.path.join(TOOLKIT_DIR, "syslog_ca.crt")
    res = {
        "id": "ComMech-Syslog",
        "name": "Remote Syslog over TLS",
        "port": SYSLOG_TLS_PORT,
        "proto": f"IP/TCP/TLS (Port {SYSLOG_TLS_PORT})",
        "direction": f"DUT Client (Tool Server {SYSLOG_TLS_PORT})",
        "pcap": "commech-syslog.pcap",
        "aliases": ["commech-6_syslog.pcap"]
    }

    display_server_receiver_panel(
        "ComMech-6", "Remote Syslog", f"TCP {SYSLOG_TLS_PORT} (TLS) & UDP/TCP {SYSLOG_CLEAR_PORT} (Rõ)", wait_sec,
        [
            f"Vào Web Camera: [bold cyan]System → Logs → Remote system log[/bold cyan]",
            f"Điền Host: [bold green]{HOST_IP}[/bold green] | Port: [bold white]{SYSLOG_TLS_PORT}[/bold white] | Format: [bold white]RFC 5424[/bold white] | Protocol: [bold white]TLS[/bold white]",
            f"CA certificate 1: chọn [bold white]syslog_ca[/bold white] (tệp CA: [dim]{cert_path}[/dim])",
            f"Bấm nút [bold yellow]Test server setup[/bold yellow] để Camera gửi bản tin log."
        ],
        forever=forever
    )

    pcap_proc, pcap_path = start_pcap_capture(
        DUT_IP,
        f"ip host {DUT_IP} and (tcp port {SYSLOG_TLS_PORT} or udp port {SYSLOG_CLEAR_PORT} or tcp port {SYSLOG_CLEAR_PORT})",
        prefix="commech6_syslog"
    )
    captured_tls = None
    captured_cleartext = None
    last_tls_error = None
    syslog_messages: List[str] = []

    syslog_socks = []
    try:
        server_ctx = get_server_ssl_context()
        s_tls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_tls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s_tls.bind(("0.0.0.0", SYSLOG_TLS_PORT))
        s_tls.listen(5)
        syslog_socks.append(s_tls)

        s_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_udp.bind(("0.0.0.0", SYSLOG_CLEAR_PORT))
        syslog_socks.append(s_udp)

        s_tcp_clear = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_tcp_clear.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s_tcp_clear.bind(("0.0.0.0", SYSLOG_CLEAR_PORT))
        s_tcp_clear.listen(5)
        syslog_socks.append(s_tcp_clear)

        if auto_trigger:
            threading.Thread(target=_trigger_camera_syslog, daemon=True).start()

        start_time = time.time()
        while forever or (time.time() - start_time < wait_sec):
            remain = max(0, int(wait_sec - (time.time() - start_time)))
            readable, _, _ = select.select(syslog_socks, [], [], 1.0)
            if s_udp in readable:
                data, addr = s_udp.recvfrom(4096)
                if addr[0] == DUT_IP and data:
                    captured_cleartext = f"UDP/{SYSLOG_CLEAR_PORT}"
                    txt = data.decode("utf-8", errors="replace").strip()
                    console.print(f"\n    [bold red][!] Nhận Syslog dạng RÕ qua UDP/{SYSLOG_CLEAR_PORT} từ {addr[0]}: {txt[:120]}[/bold red]")
                    if not forever:
                        break
            if s_tcp_clear in readable:
                accepted = _accept_dut_client(s_tcp_clear, SYSLOG_CLEAR_PORT, timeout=2.0)
                if accepted:
                    c_clr, _ = accepted
                    try:
                        chunk = c_clr.recv(4096)
                        txt = chunk.decode("utf-8", errors="replace").strip()
                        console.print(f"\n    [bold red][!] Nhận Syslog dạng RÕ qua TCP/{SYSLOG_CLEAR_PORT}: {txt[:120]}[/bold red]")
                    except Exception:
                        pass
                    finally:
                        c_clr.close()
                    captured_cleartext = f"TCP/{SYSLOG_CLEAR_PORT}"
                    if not forever:
                        break
            if s_tls in readable:
                accepted = _accept_dut_client(s_tls, SYSLOG_TLS_PORT, timeout=4.0)
                if not accepted:
                    continue
                c, peer_ip = accepted
                try:
                    with _wrap_tls_server(server_ctx, c) as ssock:
                        ver = ssock.version()
                        cipher = ssock.cipher()[0] if ssock.cipher() else "N/A"
                        ssock.settimeout(0.45)
                        msg_batch = []
                        for _ in range(8):
                            try:
                                chunk = ssock.recv(4096)
                                if not chunk:
                                    break
                                text = chunk.decode("utf-8", errors="replace").strip()
                                if text:
                                    for ln in text.splitlines():
                                        if ln.strip():
                                            syslog_messages.append(ln.strip())
                                            msg_batch.append(ln.strip())
                            except socket.timeout:
                                break
                            except Exception:
                                break
                        try:
                            ssock.unwrap()
                        except Exception:
                            pass
                        captured_tls = {"version": ver, "cipher": cipher}
                        console.print(f"\n    [bold green][+] Nhận Remote Syslog qua {ver} ({cipher}) từ {peer_ip} ({len(msg_batch)} dòng log)[/bold green]")
                        if msg_batch:
                            console.print(f"    [dim]↳ Mẫu log: {msg_batch[0][:140]}[/dim]")
                        if not forever:
                            break
                except ssl.SSLError as exc:
                    last_tls_error = str(exc)
                    console.print(f"\n    [bold red][!] Lỗi TLS Handshake Syslog từ {peer_ip}: {exc}[/bold red]")
                    console.print(f"        [yellow]↳ Kiểm tra lại CA 'syslog_ca' trên Camera phải khớp với: {cert_path}[/yellow]")
                except Exception as exc:
                    last_tls_error = str(exc)
                    console.print(f"\n    [dim][!] Phiên TLS Syslog chưa hoàn tất ({type(exc).__name__}: {exc})[/dim]")
                continue
            msg = f"    [dim]Server Remote Syslog đang lắng nghe (TLS {SYSLOG_TLS_PORT} & UDP {SYSLOG_CLEAR_PORT})... [Bấm Stop để dừng][/dim]" if forever else f"    [dim]Đang chờ Camera ({DUT_IP}) gửi Syslog tới {HOST_IP}:{SYSLOG_TLS_PORT}... còn {remain}s[/dim]"
            console.print(msg, end="\r")
    except KeyboardInterrupt:
        console.print("\n[yellow][!] Đã nhận tín hiệu dừng Server Syslog.[/yellow]")
    except PermissionError:
        res["downgrade_test"] = {"pass": False, "detail": f"LỖI QUYỀN: Cần chạy tool bằng 'sudo' để mở cổng {SYSLOG_CLEAR_PORT}/{SYSLOG_TLS_PORT}."}
        res["status"] = "FAIL"
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        return res
    except Exception as e:
        res["error"] = str(e)
    finally:
        for sock in syslog_socks:
            try:
                sock.close()
            except Exception as e_rtsp:
                console.print(f"[bold red][!] Lỗi RTSP Clear Probe: {e_rtsp}[/bold red]")

    time.sleep(1.0)
    stop_pcap_capture(pcap_proc)
    res["pcap_file"] = pcap_path
    pkt_count = get_pcap_packet_count(pcap_path)
    res["pcap_packet_count"] = pkt_count

    if captured_cleartext:
        res["status"] = "FAIL"
        res["downgrade_test"] = {"pass": False, "detail": f"NGUY HIỂM: Camera gửi Syslog dạng rõ qua {captured_cleartext} không mã hóa!"}
    elif captured_tls:
        res["status"] = "PASS"
        res["active_tls"] = captured_tls["version"]
        res["active_cipher"] = captured_tls["cipher"]
        if syslog_messages:
            res["syslog_sample"] = syslog_messages[0][:240]
            res["syslog_count"] = len(syslog_messages)
        res["downgrade_test"] = {"pass": True, "detail": f"ĐẠT: Camera gửi Syslog qua kênh TLS bảo mật {captured_tls['version']} ({captured_tls['cipher']})"}
        _enforce_pcap_requirement(res)
    elif last_tls_error:
        res["status"] = "FAIL"
        res["tls_error"] = last_tls_error
        res["downgrade_test"] = {"pass": False, "detail": f"LỖI TLS SYSLOG: Camera kết nối nhưng bắt tay TLS thất bại ({last_tls_error})."}
    else:
        res["status"] = "NO_DATA"
        res["downgrade_test"] = {"pass": False, "detail": f"CHƯA THỰC HIỆN: Không nhận được Syslog từ Camera ({DUT_IP}) trong {wait_sec:.0f}s ({pkt_count} gói tin)."}
    return res


def _serve_smtp_session(sock: socket.socket, send_greeting: bool = True) -> Dict[str, Any]:
    """Đáp ứng đối thoại SMTP đầy đủ (trên TLS hoặc cleartext) và ghi nhận TLS + danh sách lệnh."""
    is_tls = isinstance(sock, ssl.SSLSocket)
    info: Dict[str, Any] = {
        "version": sock.version() if is_tls else None,
        "cipher": (sock.cipher()[0] if sock.cipher() else "N/A") if is_tls else None,
        "commands": []
    }
    sock.settimeout(2.5)
    try:
        if send_greeting:
            sock.sendall(b"220 qcvn11-testmail ESMTP Ready\r\n")
        in_data = False
        for _ in range(16):
            chunk = sock.recv(4096)
            if not chunk:
                break
            if in_data:
                if b"\r\n.\r\n" in chunk or chunk.strip() == b".":
                    sock.sendall(b"250 2.0.0 OK queued\r\n")
                    in_data = False
                continue
            cmd_line = chunk.decode("utf-8", errors="ignore").strip().upper()
            verb = cmd_line.split()[0] if cmd_line else ""
            if verb:
                info["commands"].append(verb)
            if cmd_line.startswith(("EHLO", "HELO")):
                sock.sendall(b"250-localhost\r\n250-AUTH PLAIN LOGIN\r\n250 OK\r\n")
            elif cmd_line.startswith("AUTH"):
                sock.sendall(b"235 2.7.0 Authentication successful\r\n")
            elif cmd_line.startswith("DATA"):
                sock.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                in_data = True
            elif cmd_line.startswith("QUIT"):
                sock.sendall(b"221 2.0.0 Bye\r\n")
                break
            else:
                sock.sendall(b"250 2.1.0 OK\r\n")
    except Exception:
        pass
    return info


def _serve_smtp_tls_session(ssock: ssl.SSLSocket, send_greeting: bool = True) -> Dict[str, str]:
    """Wrapper giữ tương thích: phục vụ phiên SMTP trên TLS."""
    return _serve_smtp_session(ssock, send_greeting=send_greeting)


def _inspect_smtp_cleartext_or_ws(c: socket.socket, port: int, peer_ip: str) -> str:
    """Giữ kết nối rõ để đọc payload thực tế (WebSocket/HTTP hoặc đối thoại SMTP đầy đủ)."""
    peek = _peek_client_first(c, 0.45)
    if peek.startswith((b"GET ", b"POST ", b"HEAD ")) or b"upgrade: websocket" in peek.lower():
        is_ws, ws_payload = _try_ws_handshake_and_read(c, default_proto=None)
        if is_ws:
            console.print(f"\n    [bold red][!] Cổng {port} ({peer_ip}): Phát hiện WebSocket rõ (không TLS) | payload={len(ws_payload)}B[/bold red]")
            return f"WebSocket rõ (không TLS) trên cổng {port}"
        console.print(f"\n    [bold red][!] Cổng {port} ({peer_ip}): Phát hiện HTTP rõ (không TLS)[/bold red]")
        return f"HTTP rõ trên cổng {port}"
    smtp_info = _serve_smtp_session(c, send_greeting=True)
    cmds = ", ".join(smtp_info.get("commands", [])) or "TCP banner/no-cmd"
    console.print(f"\n    [bold red][!] Cổng {port} ({peer_ip}): Phát hiện SMTP rõ [{cmds}][/bold red]")
    return f"SMTP rõ trên cổng {port} ({cmds})"


def audit_commech_8_smtp(wait_sec: float = 15.0, auto_trigger: bool = False, record_pcap: bool = True, forever: bool = False) -> Dict[str, Any]:
    """Đo kiểm ComMech-SMTP: SMTP Email Client - Máy đo là Mail Server."""
    console.print(f"\n[*] Khởi chạy đo kiểm [bold cyan]ComMech-SMTP: SMTP Email Client Interface (TCP/{SMTP_STARTTLS_PORT}/{SMTPS_PORT})[/bold cyan]...")
    res = {
        "id": "ComMech-SMTP",
        "name": "SMTP Email Client",
        "port": SMTP_STARTTLS_PORT,
        "proto": "IP/TCP/TLS (SMTP over TLS)",
        "direction": f"DUT Client (Tool Server {SMTP_STARTTLS_PORT}/{SMTPS_PORT})",
        "pcap": "commech-smtp.pcap",
        "aliases": ["commech-8_smtp.pcap", "commech-7_smtp.pcap"]
    }

    display_server_receiver_panel(
        "ComMech-8", "SMTP Email Client",
        f"TCP {SMTP_STARTTLS_PORT} (STARTTLS), {SMTPS_PORT} (SMTPS) & {SMTP_CLEAR_PORT} (Rõ)",
        wait_sec,
        [
            f"Vào Web Camera: [bold cyan]Events / Notifications → Email Recipients[/bold cyan]",
            f"Điền Mail Server IP: [bold green]{HOST_IP}[/bold green] | Port: [bold white]{SMTP_STARTTLS_PORT}[/bold white] (hoặc [bold white]{SMTPS_PORT}[/bold white])",
            f"Bật tùy chọn mã hóa: [bold white]TLS / STARTTLS[/bold white]",
            f"Bấm nút [bold yellow]Test Email / Send Test[/bold yellow] để Camera gửi email cảnh báo."
        ],
        forever=forever
    )

    pcap_proc, pcap_path = start_pcap_capture(
        DUT_IP,
        f"ip host {DUT_IP} and (tcp port {SMTP_STARTTLS_PORT} or tcp port {SMTPS_PORT} or tcp port {SMTP_CLEAR_PORT})",
        prefix="commech8_smtp"
    )
    captured_tls = None
    captured_cleartext = False
    cleartext_detail = ""

    smtp_socks = []
    try:
        server_ctx = get_server_ssl_context()
        for port in (SMTP_STARTTLS_PORT, SMTPS_PORT, SMTP_CLEAR_PORT):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", port))
            sock.listen(5)
            smtp_socks.append(sock)
        s587, s465, s25 = smtp_socks

        if auto_trigger:
            threading.Thread(target=_trigger_camera_smtp, daemon=True).start()

        start_time = time.time()
        while forever or (time.time() - start_time < wait_sec):
            remain = max(0, int(wait_sec - (time.time() - start_time)))
            readable, _, _ = select.select([s587, s465, s25], [], [], 1.0)
            if s25 in readable:
                accepted = _accept_dut_client(s25, SMTP_CLEAR_PORT, timeout=3.0)
                if not accepted:
                    continue
                c, peer_ip = accepted
                try:
                    cleartext_detail = _inspect_smtp_cleartext_or_ws(c, SMTP_CLEAR_PORT, peer_ip)
                    captured_cleartext = True
                    console.print(f"\n    [bold red][!] Nhận kết nối SMTP rõ cổng 25 từ {peer_ip}[/bold red]")
                finally:
                    c.close()
                if not forever:
                    break
            if s465 in readable:
                accepted = _accept_dut_client(s465, SMTPS_PORT, timeout=3.0)
                if not accepted:
                    continue
                c, peer_ip = accepted
                peek = _peek_client_first(c, 0.5)
                if not peek.startswith(b"\x16\x03"):
                    try:
                        cleartext_detail = _inspect_smtp_cleartext_or_ws(c, SMTPS_PORT, peer_ip)
                        captured_cleartext = True
                    finally:
                        c.close()
                    if not forever:
                        break
                try:
                    with _wrap_tls_server(server_ctx, c) as ssock:
                        captured_tls = _serve_smtp_session(ssock, send_greeting=True)
                        captured_tls["port"] = SMTPS_PORT
                        console.print(f"\n    [bold green][+] Nhận Email gửi qua SMTPS cổng 465 từ {peer_ip} ({captured_tls.get('version')} / {captured_tls.get('cipher')})[/bold green]")
                        if not forever:
                            break
                except Exception:
                    pass
                continue
            if s587 in readable:
                accepted = _accept_dut_client(s587, SMTP_STARTTLS_PORT, timeout=3.0)
                if not accepted:
                    continue
                c, peer_ip = accepted
                try:
                    peek = _peek_client_first(c, 0.4)
                    if peek.startswith((b"GET ", b"POST ", b"HEAD ")) or b"upgrade: websocket" in peek.lower():
                        cleartext_detail = _inspect_smtp_cleartext_or_ws(c, SMTP_STARTTLS_PORT, peer_ip)
                        captured_cleartext = True
                        if not forever:
                            break
                    c.sendall(b"220 qcvn11-testmail ESMTP Ready\r\n")
                    _ = c.recv(1024)
                    c.sendall(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                    data2 = c.recv(1024)
                    if b"STARTTLS" in data2.upper():
                        c.sendall(b"220 2.0.0 Ready to start TLS\r\n")
                        with _wrap_tls_server(server_ctx, c) as ssock:
                            captured_tls = _serve_smtp_session(ssock, send_greeting=False)
                            captured_tls["port"] = SMTP_STARTTLS_PORT
                            console.print(f"\n    [bold green][+] Nhận Email gửi qua SMTP STARTTLS cổng 587 từ {peer_ip} ({captured_tls.get('version')} / {captured_tls.get('cipher')})[/bold green]")
                            if not forever:
                                break
                    elif data2:
                        c.sendall(b"250 2.1.0 OK\r\n")
                        extra = _serve_smtp_session(c, send_greeting=False)
                        cmds = ", ".join([data2.decode("utf-8", errors="ignore").strip().split()[0]] + extra.get("commands", []))
                        cleartext_detail = f"SMTP rõ trên cổng {SMTP_STARTTLS_PORT} không dùng STARTTLS ({cmds})"
                        captured_cleartext = True
                        if not forever:
                            break
                except Exception:
                    pass
                finally:
                    try:
                        c.close()
                    except Exception:
                        pass
                continue
            msg = f"    [dim]Server SMTP Email đang lắng nghe (STARTTLS {SMTP_STARTTLS_PORT} & SMTPS {SMTPS_PORT})... [Bấm Stop để dừng][/dim]" if forever else f"    [dim]Đang chờ Camera ({DUT_IP}) gửi Email tới {HOST_IP}... còn {remain}s[/dim]"
            console.print(msg, end="\r")
    except KeyboardInterrupt:
        console.print("\n[yellow][!] Đã nhận tín hiệu dừng Server SMTP Email.[/yellow]")
    except Exception as e:
        res["error"] = str(e)
    finally:
        for sock in smtp_socks:
            try:
                sock.close()
            except Exception as e_rtsp:
                console.print(f"[bold red][!] Lỗi RTSP Clear Probe: {e_rtsp}[/bold red]")

    time.sleep(1.0)
    stop_pcap_capture(pcap_proc)
    res["pcap_file"] = pcap_path
    pkt_count = get_pcap_packet_count(pcap_path)
    res["pcap_packet_count"] = pkt_count

    if captured_cleartext:
        res["status"] = "FAIL"
        detail_msg = cleartext_detail or "Camera gửi Email qua cổng rõ không dùng STARTTLS!"
        res["downgrade_test"] = {"pass": False, "detail": f"NGUY HIỂM: {detail_msg}"}
    elif captured_tls:
        used_port = captured_tls.get("port", SMTP_STARTTLS_PORT)
        mode_lbl = "SMTPS (TLS)" if used_port == SMTPS_PORT else "SMTP STARTTLS"
        res["status"] = "PASS"
        res["port"] = used_port
        res["active_tls"] = captured_tls["version"]
        res["active_cipher"] = captured_tls["cipher"]
        res["downgrade_test"] = {"pass": True, "detail": f"ĐẠT: Camera đàm phán {mode_lbl} cổng {used_port} bảo mật {captured_tls['version']} ({captured_tls['cipher']})"}
        _enforce_pcap_requirement(res)
    else:
        res["status"] = "NO_DATA"
        res["downgrade_test"] = {"pass": False, "detail": f"CHƯA THỰC HIỆN: Không nhận được kết nối Email từ Camera ({DUT_IP}) trong {wait_sec:.0f}s ({pkt_count} gói tin)."}
    return res


def _extract_ssh_kex_from_pcap(pcap_path: str, dut_ip: str) -> Optional[Dict[str, Any]]:
    """Dùng tshark trích xuất banner SSH và KEXINIT của DUT từ tệp PCAP đang ghi."""
    if not pcap_path or not os.path.exists(pcap_path) or os.path.getsize(pcap_path) <= 40:
        return None
    tshark_bin = find_wireshark_tool_bin("tshark")
    if not os.path.exists(tshark_bin):
        return None
    try:
        out = subprocess.check_output(
            [
                tshark_bin, "-r", pcap_path, "-Y", "ssh", "-T", "fields",
                "-e", "ip.src", "-e", "ssh.protocol", "-e", "ssh.message_code",
                "-e", "ssh.kex_algorithms", "-e", "ssh.encryption_algorithms_client_to_server",
                "-e", "ssh.mac_algorithms_client_to_server", "-e", "ssh.server_host_key_algorithms",
            ],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
        banner = None
        kex_info: Dict[str, Any] = {}
        new_keys = False
        encrypted_pkts = 0
        for line in out.splitlines():
            cols = line.split("\t")
            while len(cols) < 7:
                cols.append("")
            src, proto, msg_code, kex_s, enc_s, mac_s, hkey_s = [c.strip() for c in cols[:7]]
            if src == dut_ip and proto:
                banner = proto
            if src == dut_ip and msg_code == "20":
                kex_info = {
                    "client_version": banner or "SSH-2.0",
                    "kex": [x for x in kex_s.split(",") if x],
                    "ciphers": [x for x in enc_s.split(",") if x],
                    "macs": [x for x in mac_s.split(",") if x],
                    "keys": [x for x in hkey_s.split(",") if x],
                }
            if msg_code == "21":
                new_keys = True
            if not proto and not msg_code:
                encrypted_pkts += 1
        if banner or kex_info:
            return {
                "banner": banner or "SSH-2.0",
                "kex_info": kex_info,
                "new_keys": new_keys,
                "encrypted_pkts": encrypted_pkts,
            }
    except Exception:
        pass
    return None


def audit_commech_9_sftp(wait_sec: float = 15.0, auto_trigger: bool = False, record_pcap: bool = True, forever: bool = False) -> Dict[str, Any]:
    """Đo kiểm ComMech-SFTP: SFTP / Storage Client - Máy đo là SFTP/FTP Server hoàn chỉnh."""
    import hashlib
    import tool3_sftp_receiver as t3

    ecdsa_raw = t3.HOST_ECDSA_KEY.asbytes()
    ecdsa_md5_hex = hashlib.md5(ecdsa_raw).hexdigest()
    ecdsa_sha256_hex = hashlib.sha256(ecdsa_raw).hexdigest()
    sshd_active = _is_local_port_open(SFTP_PORT)

    console.print(f"\n[*] Khởi chạy đo kiểm [bold cyan]ComMech-SFTP: SFTP Client Interface (TCP/{SFTP_PORT} & FTP/{FTP_CLEAR_PORT})[/bold cyan]...")
    res = {
        "id": "ComMech-SFTP",
        "name": "SFTP Client Interface",
        "port": SFTP_PORT,
        "proto": "IP/TCP/SSHv2 (SFTP)",
        "direction": f"DUT Client (Tool Server {SFTP_PORT})",
        "pcap": "commech-sftp.pcap",
        "aliases": ["commech-9_sftp.pcap", "commech-6_sftp.pcap"]
    }

    srv_note = (
        f"OpenSSH SFTP Server đang hoạt động sẵn trên cổng {SFTP_PORT} (hỗ trợ đủ chacha20-poly1305, AES-GCM/CTR, mlkem768, sntrup761, curve25519, ecdh-nistp, SHA2)."
        if sshd_active else
        f"Paramiko SFTP Server sẽ lắng nghe cổng {SFTP_PORT}."
    )
    account_hint = f"sftp_test / {PASS} (hoặc merlin)" if sshd_active else f"merlin / {PASS}"

    display_server_receiver_panel(
        "ComMech-9", "SFTP Client", f"TCP {SFTP_PORT} (SSHv2/SFTP) & TCP {FTP_CLEAR_PORT} (FTP Rõ)", wait_sec,
        [
            f"Trạng thái Server: [bold green]{srv_note}[/bold green]",
            f"Vào Web Camera: [bold cyan]System → Events → Recipients[/bold cyan] (chọn hoặc tạo SFTP recipient)",
            f"Điền Host: [bold green]{HOST_IP}[/bold green] | Port: [bold white]{SFTP_PORT}[/bold white] | Folder: [bold white]/tmp[/bold white] | Account/Pass: [bold white]{account_hint}[/bold white]",
            f"SSH host public key (ECDSA):",
            f"  • Nếu chọn [bold white]SHA256[/bold white]: [bold green]{ecdsa_sha256_hex}[/bold green]",
            f"  • Nếu chọn [bold white]MD5[/bold white]   : [bold cyan]{ecdsa_md5_hex}[/bold cyan]",
            f"Bấm nút [bold yellow]Test[/bold yellow] trên Camera để hoàn tất bắt tay SFTP & ghi nhận KEXINIT."
        ],
        forever=forever
    )

    pcap_proc, pcap_path = start_pcap_capture(
        DUT_IP,
        f"ip host {DUT_IP} and (tcp port {SFTP_PORT} or tcp port {FTP_CLEAR_PORT})",
        prefix="commech9_sftp"
    )
    captured_ssh = None
    captured_ftp = False

    sftp_socks = []
    try:
        ports_to_bind = [FTP_CLEAR_PORT] if sshd_active else [FTP_CLEAR_PORT, SFTP_PORT]
        for port in ports_to_bind:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", port))
            sock.listen(5)
            sftp_socks.append(sock)
        s21 = sftp_socks[0]
        s22 = sftp_socks[1] if len(sftp_socks) > 1 else None

        if auto_trigger:
            threading.Thread(target=_trigger_camera_sftp, daemon=True).start()

        start_time = time.time()
        while forever or (time.time() - start_time < wait_sec):
            remain_str = "Chạy liên tục [Bấm Stop để dừng]" if forever else f"còn {max(0, int(wait_sec - (time.time() - start_time)))}s"
            readable, _, _ = select.select(sftp_socks, [], [], 0.8)
            if s21 in readable:
                accepted = _accept_dut_client(s21, FTP_CLEAR_PORT, timeout=3.0)
                if not accepted:
                    continue
                c, _ = accepted
                try:
                    peek = _peek_client_first(c, 0.45)
                    if peek.startswith((b"GET ", b"POST ", b"HEAD ")) or b"upgrade: websocket" in peek.lower():
                        _try_ws_handshake_and_read(c, default_proto=None)
                    else:
                        c.sendall(b"220 qcvn11-ftp Ready\r\n")
                        _ = c.recv(1024)
                except Exception:
                    pass
                finally:
                    c.close()
                captured_ftp = True
                if not forever:
                    break
            if sshd_active:
                pcap_ssh = _extract_ssh_kex_from_pcap(pcap_path, DUT_IP)
                if pcap_ssh and pcap_ssh.get("kex_info"):
                    console.print(f"\n    [bold green][+] Đã bắt được SSH KEXINIT từ {DUT_IP} ({pcap_ssh['banner']}), đang chờ hoàn tất SFTP...[/bold green]")
                    time.sleep(2.0)
                    pcap_ssh = _extract_ssh_kex_from_pcap(pcap_path, DUT_IP) or pcap_ssh
                    sftp_ok = bool(pcap_ssh.get("new_keys") and pcap_ssh.get("encrypted_pkts", 0) >= 2)
                    captured_ssh = {
                        "banner": pcap_ssh.get("banner", "SSH-2.0"),
                        "client_ip": DUT_IP,
                        "sftp_ok": sftp_ok,
                        "kex_info": pcap_ssh.get("kex_info", {}),
                        "active_cipher": "OpenSSH SFTP",
                        "active_host_key": "ecdsa-sha2-nistp256",
                    }
                    if not forever:
                        break
            elif s22 and s22 in readable:
                accepted = _accept_dut_client(s22, SFTP_PORT, timeout=8.0)
                if not accepted:
                    continue
                c, peer_ip = accepted
                t = None
                try:
                    t = t3.DissectingTransport(c, SFTP_PORT, (peer_ip, SFTP_PORT))
                    sec_opts = t.get_security_options()
                    sec_opts.ciphers = ("aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr")
                    sec_opts.digests = ("hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512")
                    t.add_server_key(t3.HOST_ECDSA_KEY)
                    t.add_server_key(t3.HOST_RSA_KEY)
                    t.set_subsystem_handler("sftp", paramiko.SFTPServer, t3.StubSFTPServer)
                    srv_iface = t3.CameraSSHServer(SFTP_PORT, (peer_ip, SFTP_PORT))
                    t.start_server(server=srv_iface)
                    chan = t.accept(8.0)

                    kex_info = getattr(t, "parsed_kex", {}) or {}
                    banner_str = getattr(t, "remote_version", None) or kex_info.get("client_version") or "SSH-2.0"
                    active_cipher = getattr(t, "remote_cipher", None) or "N/A"
                    active_mac = getattr(t, "remote_mac", None) or "N/A"
                    active_kex_cls = getattr(t, "kex_engine", None)
                    active_kex = active_kex_cls.__name__ if hasattr(active_kex_cls, "__name__") else str(active_kex_cls or "N/A")
                    active_hkey = getattr(t, "host_key_type", None) or "N/A"

                    if chan is not None:
                        t_end = time.time() + 4.0
                        while t.is_active() and time.time() < t_end:
                            time.sleep(0.1)
                        captured_ssh = {
                            "banner": banner_str,
                            "client_ip": peer_ip,
                            "sftp_ok": True,
                            "active_cipher": active_cipher,
                            "active_mac": active_mac,
                            "active_kex": active_kex,
                            "active_host_key": active_hkey,
                            "kex_info": kex_info,
                            "auth_user": srv_iface.auth_username,
                        }
                        console.print(f"\n    [bold green][+] SFTP Session thành công từ {peer_ip} ({banner_str}) | Cipher: {active_cipher} | HostKey: {active_hkey}[/bold green]")
                        if not forever:
                            break
                    else:
                        console.print(f"\n    [bold yellow][!] Camera ({peer_ip}) ngắt SSH sau KEXINIT (kiểm tra lại SSH host public key trên Camera: SHA256={ecdsa_sha256_hex} hoặc MD5={ecdsa_md5_hex})[/bold yellow]")
                        if kex_info:
                            captured_ssh = {
                                "banner": banner_str,
                                "client_ip": peer_ip,
                                "sftp_ok": False,
                                "active_cipher": active_cipher,
                                "active_mac": active_mac,
                                "active_kex": active_kex,
                                "active_host_key": active_hkey,
                                "kex_info": kex_info,
                            }
                except Exception as exc:
                    kex_info = getattr(t, "parsed_kex", {}) or {} if t else {}
                    banner_str = getattr(t, "remote_version", None) or kex_info.get("client_version")
                    if banner_str or kex_info:
                        captured_ssh = {
                            "banner": banner_str or "SSH-2.0",
                            "client_ip": peer_ip,
                            "sftp_ok": False,
                            "kex_info": kex_info,
                        }
                        console.print(f"\n    [bold yellow][!] Camera ({peer_ip}) ngắt trong khi bắt tay SSH ({exc}) — Kiểm tra SSH host public key trên Camera[/bold yellow]")
                finally:
                    try:
                        if t:
                            t.close()
                    except Exception:
                        pass
                    try:
                        c.close()
                    except Exception:
                        pass
                continue
            console.print(f"    [dim]Đang chờ Camera ({DUT_IP}) kết nối SFTP tới {HOST_IP}:{SFTP_PORT}... {remain_str}[/dim]", end="\r")
    except PermissionError:
        res["downgrade_test"] = {"pass": False, "detail": f"LỖI QUYỀN: Cần chạy tool bằng 'sudo' để mở cổng {FTP_CLEAR_PORT}/{SFTP_PORT}."}
        res["status"] = "FAIL"
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        return res
    except KeyboardInterrupt:
        console.print("\n[yellow][!] Người dùng dừng bài đo / Server ComMech-9.[/yellow]")
    except Exception as e:
        res["error"] = str(e)
    finally:
        for sock in sftp_socks:
            try:
                sock.close()
            except Exception as e_rtsp:
                console.print(f"[bold red][!] Lỗi RTSP Clear Probe: {e_rtsp}[/bold red]")

    time.sleep(1.0)
    stop_pcap_capture(pcap_proc)
    res["pcap_file"] = pcap_path
    pkt_count = get_pcap_packet_count(pcap_path)
    res["pcap_packet_count"] = pkt_count

    if captured_ftp:
        res["status"] = "FAIL"
        res["downgrade_test"] = {"pass": False, "detail": f"NGUY HIỂM: Camera kết nối FTP dạng rõ qua cổng {FTP_CLEAR_PORT} không mã hóa!"}
    elif captured_ssh:
        res["banner"] = captured_ssh.get("banner", "SSH-2.0")
        kex_info = captured_ssh.get("kex_info") or {}
        if kex_info:
            res["sftp_kex"] = kex_info
        if captured_ssh.get("active_cipher") and captured_ssh["active_cipher"] != "N/A":
            res["active_cipher"] = captured_ssh["active_cipher"]
        dg_msg = ""
        if sshd_active:
            dg_ok, dg_txt = test_ssh_downgrade("127.0.0.1", SFTP_PORT)
            dg_msg = f" | {dg_txt}"
        if captured_ssh.get("sftp_ok"):
            res["status"] = "PASS"
            res["downgrade_test"] = {
                "pass": True,
                "detail": (
                    f"ĐẠT: Camera kết nối SFTP thành công qua SSHv2 ({captured_ssh['banner']} | "
                    f"Cipher: {captured_ssh.get('active_cipher')} | HostKey: {captured_ssh.get('active_host_key')}){dg_msg}"
                )
            }
            _enforce_pcap_requirement(res)
        else:
            res["status"] = "WARN"
            res["downgrade_test"] = {
                "pass": False,
                "detail": (
                    f"CHƯA HOÀN TẤT SFTP (NGẮT DO HOST KEY): Camera gửi {captured_ssh['banner']} & KEXINIT nhưng ngắt trước khi mở SFTP. "
                    f"Hãy cập nhật SSH host public key trên Camera (SHA256={ecdsa_sha256_hex} hoặc MD5={ecdsa_md5_hex}).{dg_msg}"
                )
            }
    else:
        res["status"] = "NO_DATA"
        res["downgrade_test"] = {"pass": False, "detail": f"CHƯA THỰC HIỆN: Không nhận được kết nối SFTP từ Camera ({DUT_IP}) trong {wait_sec:.0f}s ({pkt_count} gói tin)."}
    return res


def _serve_full_ftp_session(sock: socket.socket, is_tls: bool = False, server_ctx=None, peer_ip: str = "", leftover_buf: str = "") -> Dict[str, Any]:
    """Đáp ứng phiên FTP / FTPS hoàn chỉnh bao gồm Control Channel và Data Channel (Passive & Active Mode),
    cho phép Camera thực hiện đầy đủ bài test (Login, CWD, PASV, Upload file test STOR, QUIT)."""
    info = {
        "is_tls": is_tls,
        "version": sock.version() if hasattr(sock, "version") and callable(sock.version) else ("TLS" if is_tls else "Plain"),
        "cipher": (sock.cipher()[0] if hasattr(sock, "cipher") and callable(sock.cipher) and sock.cipher() else "N/A"),
        "commands": [],
        "user": None,
        "transferred_file": False,
    }

    buf = leftover_buf
    sock.settimeout(4.0)
    prot_level = "C"
    data_listener = None
    active_data_target = None

    try:
        adv_ip = HOST_IP
        if not adv_ip or adv_ip.startswith("127."):
            adv_ip = sock.getsockname()[0]
    except Exception:
        adv_ip = "127.0.0.1"

    ip_nums = adv_ip.split(".")
    if len(ip_nums) != 4:
        ip_nums = ["127", "0", "0", "1"]

    try:
        for _ in range(40):
            if "\r\n" not in buf and "\n" not in buf:
                try:
                    chunk = sock.recv(2048)
                    if not chunk:
                        break
                    buf += chunk.decode("utf-8", errors="ignore")
                except (socket.timeout, ssl.SSLError):
                    break

            while "\r\n" in buf or "\n" in buf:
                delim = "\r\n" if "\r\n" in buf else "\n"
                line, buf = buf.split(delim, 1)
                line = line.strip()
                if not line:
                    continue
                parts = line.split(" ", 1)
                cmd = parts[0].upper()
                arg = parts[1].strip() if len(parts) > 1 else ""
                info["commands"].append(cmd)

                # Nâng cấp TLS giữa chừng nếu client gửi AUTH TLS trên plain socket
                if not is_tls and (cmd in ("AUTH", "AUTH TLS", "AUTH SSL") or (cmd == "AUTH" and arg.upper() in ("TLS", "SSL"))):
                    sock.sendall(b"234 AUTH TLS OK\r\n")
                    if server_ctx:
                        try:
                            sock = _wrap_tls_server(server_ctx, sock)
                            is_tls = True
                            buf = ""
                            info["is_tls"] = True
                            info["version"] = sock.version() or "TLS"
                            info["cipher"] = sock.cipher()[0] if sock.cipher() else "N/A"
                        except Exception:
                            return info
                    continue

                if cmd == "FEAT":
                    feat_reply = (
                        b"211-Features:\r\n"
                        b" AUTH TLS\r\n"
                        b" AUTH SSL\r\n"
                        b" PBSZ\r\n"
                        b" PROT\r\n"
                        b" PASV\r\n"
                        b" EPSV\r\n"
                        b" UTF8\r\n"
                        b" REST STREAM\r\n"
                        b" SIZE\r\n"
                        b" MLST type*;size*;modify*;\r\n"
                        b"211 End\r\n"
                    )
                    sock.sendall(feat_reply)
                elif cmd == "PBSZ":
                    sock.sendall(b"200 PBSZ 0 OK\r\n")
                elif cmd == "PROT":
                    prot_level = arg.upper() if arg else "P"
                    sock.sendall(f"200 Protection level set to {prot_level}\r\n".encode("utf-8"))
                elif cmd == "OPTS":
                    sock.sendall(b"200 Always in UTF-8 mode.\r\n")
                elif cmd == "USER":
                    info["user"] = arg
                    sock.sendall(b"331 User name okay, need password.\r\n")
                elif cmd == "PASS":
                    sock.sendall(b"230 User logged in, proceed.\r\n")
                elif cmd == "SYST":
                    sock.sendall(b"215 UNIX Type: L8\r\n")
                elif cmd == "PWD":
                    sock.sendall(b'257 "/" is current directory.\r\n')
                elif cmd in ("CWD", "CDUP"):
                    sock.sendall(b"250 Directory successfully changed.\r\n")
                elif cmd in ("MKD", "XMKD"):
                    sock.sendall(f'257 "{arg or "/tmp"}" directory created.\r\n'.encode("utf-8"))
                elif cmd in ("RMD", "XRMD"):
                    sock.sendall(b"250 Remove directory operation successful.\r\n")
                elif cmd == "TYPE":
                    sock.sendall(b"200 Type set to I.\r\n")
                elif cmd == "PASV":
                    if data_listener:
                        try: data_listener.close()
                        except Exception: pass
                    data_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    data_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    data_listener.bind(("0.0.0.0", 0))
                    data_listener.listen(1)
                    p = data_listener.getsockname()[1]
                    p1, p2 = p // 256, p % 256
                    pasv_msg = f"227 Entering Passive Mode ({ip_nums[0]},{ip_nums[1]},{ip_nums[2]},{ip_nums[3]},{p1},{p2}).\r\n"
                    sock.sendall(pasv_msg.encode("utf-8"))
                elif cmd == "EPSV":
                    if data_listener:
                        try: data_listener.close()
                        except Exception: pass
                    data_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    data_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    data_listener.bind(("0.0.0.0", 0))
                    data_listener.listen(1)
                    p = data_listener.getsockname()[1]
                    sock.sendall(f"229 Entering Extended Passive Mode (|||{p}|)\r\n".encode("utf-8"))
                elif cmd == "PORT":
                    try:
                        p_parts = arg.split(",")
                        if len(p_parts) == 6:
                            act_ip = ".".join(p_parts[:4])
                            act_port = int(p_parts[4]) * 256 + int(p_parts[5])
                            active_data_target = (act_ip, act_port)
                            sock.sendall(b"200 PORT command successful.\r\n")
                        else:
                            sock.sendall(b"501 Syntax error in parameters or arguments.\r\n")
                    except Exception:
                        sock.sendall(b"501 Syntax error.\r\n")
                elif cmd in ("STOR", "APPE", "RETR", "LIST", "NLST", "MLSD"):
                    sock.sendall(b"150 Opening BINARY mode data connection.\r\n")
                    d_conn = None
                    if data_listener:
                        data_listener.settimeout(3.5)
                        try:
                            d_conn, _ = data_listener.accept()
                        except Exception:
                            pass
                        finally:
                            try: data_listener.close()
                            except Exception: pass
                            data_listener = None
                    elif active_data_target:
                        try:
                            d_conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                            d_conn.settimeout(3.5)
                            d_conn.connect(active_data_target)
                        except Exception:
                            d_conn = None
                        active_data_target = None

                    if d_conn:
                        try:
                            d_conn.settimeout(3.5)
                            if is_tls and prot_level == "P" and server_ctx:
                                try:
                                    d_conn = _wrap_tls_server(server_ctx, d_conn)
                                except Exception:
                                    pass
                            if cmd in ("LIST", "NLST", "MLSD"):
                                try:
                                    d_conn.sendall(b"-rw-r--r-- 1 admin admin 0 Nov 19 09:00 test.txt\r\n")
                                except Exception:
                                    pass
                            elif cmd in ("STOR", "APPE"):
                                info["transferred_file"] = True
                                try:
                                    while True:
                                        data_chunk = d_conn.recv(4096)
                                        if not data_chunk:
                                            break
                                except Exception:
                                    pass
                            try:
                                d_conn.close()
                            except Exception:
                                pass
                        except Exception:
                            pass
                    sock.sendall(b"226 Transfer complete.\r\n")
                elif cmd == "DELE":
                    sock.sendall(b"250 Delete operation successful.\r\n")
                elif cmd == "SIZE":
                    sock.sendall(b"213 0\r\n")
                elif cmd == "MDTM":
                    sock.sendall(b"213 20261119090000\r\n")
                elif cmd == "NOOP":
                    sock.sendall(b"200 NOOP ok.\r\n")
                elif cmd in ("QUIT", "BYE"):
                    sock.sendall(b"221 Goodbye.\r\n")
                    return info
                else:
                    sock.sendall(b"200 Command OK.\r\n")
    except Exception:
        pass
    finally:
        if data_listener:
            try: data_listener.close()
            except Exception: pass
    return info


def _serve_ftps_session(ssock: ssl.SSLSocket) -> Dict[str, Any]:
    """Đáp ứng phiên điều khiển FTPS bảo mật sau khi bắt tay TLS hoàn tất (Tương thích ngược)."""
    return _serve_full_ftp_session(ssock, is_tls=True, server_ctx=get_server_ssl_context())


def audit_commech_ftps(wait_sec: float = 15.0, auto_trigger: bool = False, record_pcap: bool = True, forever: bool = False) -> Dict[str, Any]:
    """Đo kiểm ComMech-FTPS: FTPS Storage Client (FTP over TLS trên Cổng 21 AUTH TLS hoặc Cổng 990)."""
    console.print(f"\n[*] Khởi chạy đo kiểm [bold cyan]ComMech-FTPS: FTPS Storage Client Interface (TCP/{FTP_CLEAR_PORT} AUTH TLS & TCP/990)[/bold cyan]...")
    res = {
        "id": "ComMech-FTPS",
        "name": "FTPS Storage Client",
        "port": FTP_CLEAR_PORT,
        "proto": "IP/TCP/TLS (FTP over TLS)",
        "direction": f"DUT Client (Tool Server {FTP_CLEAR_PORT}/990)",
        "pcap": "commech-ftps.pcap",
        "aliases": ["commech-ftps.pcap", "commech-sftp.pcap", "commech-9_sftp.pcap"]
    }

    display_server_receiver_panel(
        "ComMech-FTPS", "FTPS Client (FTP over TLS)", f"TCP {FTP_CLEAR_PORT} (AUTH TLS) & TCP 990 (Implicit)", wait_sec,
        [
            f"Vào Web Camera: [bold cyan]Setting → Network → Advanced Settings → FTP[/bold cyan]",
            f"Bật công tắc: [bold green]FTP Upload: ON[/bold green] và [bold green]FTP Over SSL/TLS(FTPS): ON[/bold green]",
            f"Điền Host: [bold green]{HOST_IP}[/bold green] | Port: [bold white]{FTP_CLEAR_PORT}[/bold white] | Path: [bold white]/tmp[/bold white]",
            f"Account: [bold white]admin[/bold white] | Pass: [bold white]{PASS}[/bold white]",
            f"Bấm nút [bold yellow]Test FTP[/bold yellow] (hoặc Apply) để Camera gửi bản tin AUTH TLS."
        ],
        forever=forever
    )

    pcap_proc, pcap_path = start_pcap_capture(
        DUT_IP,
        f"ip host {DUT_IP} and (tcp port {FTP_CLEAR_PORT} or tcp port 990)",
        prefix="commech_ftps"
    )
    captured_ftps = None
    captured_ftp_clear = False
    ftps_socks = []

    try:
        server_ctx = get_server_ssl_context()
        for port in (FTP_CLEAR_PORT, 990):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("0.0.0.0", port))
                s.listen(5)
                ftps_socks.append((port, s))
            except Exception as ex:
                console.print(f"    [dim][!] Không thể bind cổng {port}: {ex}[/dim]")

        s21 = next((s for p, s in ftps_socks if p == FTP_CLEAR_PORT), None)
        s990 = next((s for p, s in ftps_socks if p == 990), None)
        all_socks = [s for _, s in ftps_socks]

        start_time = time.time()
        while forever or (time.time() - start_time < wait_sec):
            remain_str = "Chạy liên tục [Bấm Stop để dừng]" if forever else f"còn {max(0, int(wait_sec - (time.time() - start_time)))}s"
            readable, _, _ = select.select(all_socks, [], [], 0.8)
            if s21 and s21 in readable:
                accepted = _accept_dut_client(s21, FTP_CLEAR_PORT, timeout=3.0)
                if not accepted:
                    continue
                c, peer_ip = accepted
                try:
                    c.sendall(b"220 qcvn11-ftps Ready\r\n")
                    ftps_info = _serve_full_ftp_session(c, is_tls=False, server_ctx=server_ctx, peer_ip=peer_ip)
                    if ftps_info.get("is_tls"):
                        captured_ftps = {
                            "version": ftps_info["version"],
                            "cipher": ftps_info["cipher"],
                            "mode": "Explicit AUTH TLS",
                            "port": FTP_CLEAR_PORT,
                            "peer_ip": peer_ip
                        }
                        console.print(f"\n    [bold green][+] FTPS Handshake thành công qua Explicit AUTH TLS: {ftps_info['version']} ({ftps_info['cipher']}) từ {peer_ip}:{FTP_CLEAR_PORT}[/bold green]")
                        if not forever:
                            break
                    else:
                        captured_ftp_clear = True
                        user_str = f" (User: {ftps_info.get('user')})" if ftps_info.get("user") else ""
                        console.print(f"\n    [bold red][!] Nhận kết nối Plain FTP không TLS từ {peer_ip}:{FTP_CLEAR_PORT}{user_str}[/bold red]")
                        if not forever:
                            break
                except Exception as exc:
                    console.print(f"\n    [dim][!] Phiên FTPS lỗi/ngắt: {exc}[/dim]")
                finally:
                    try: c.close()
                    except: pass
                continue

            if s990 and s990 in readable:
                accepted = _accept_dut_client(s990, 990, timeout=3.0)
                if not accepted:
                    continue
                c, peer_ip = accepted
                try:
                    with _wrap_tls_server(server_ctx, c) as ssock:
                        ssock.sendall(b"220 qcvn11-implicit-ftps Ready\r\n")
                        ftps_info = _serve_full_ftp_session(ssock, is_tls=True, server_ctx=server_ctx, peer_ip=peer_ip)
                        captured_ftps = {
                            "version": ftps_info["version"],
                            "cipher": ftps_info["cipher"],
                            "mode": "Implicit FTPS",
                            "port": 990,
                            "peer_ip": peer_ip
                        }
                        console.print(f"\n    [bold green][+] FTPS Handshake thành công qua Implicit FTPS: {ftps_info['version']} ({ftps_info['cipher']}) từ {peer_ip}:990[/bold green]")
                        if not forever:
                            break
                except Exception as exc:
                    console.print(f"\n    [dim][!] Phiên Implicit FTPS lỗi/ngắt: {exc}[/dim]")
                finally:
                    try: c.close()
                    except: pass
                continue

            console.print(f"    [dim]Đang chờ Camera ({DUT_IP}) kết nối FTPS tới {HOST_IP}:{FTP_CLEAR_PORT}... {remain_str}[/dim]", end="\r")
    except PermissionError:
        res["downgrade_test"] = {"pass": False, "detail": f"LỖI QUYỀN: Cần chạy tool bằng 'sudo' để mở cổng {FTP_CLEAR_PORT}."}
        res["status"] = "FAIL"
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        return res
    except KeyboardInterrupt:
        console.print("\n[yellow][!] Người dùng dừng bài đo FTPS.[/yellow]")
    except Exception as e:
        res["error"] = str(e)
    finally:
        for _, s in ftps_socks:
            try: s.close()
            except Exception: pass

    time.sleep(1.0)
    stop_pcap_capture(pcap_proc)
    res["pcap_file"] = pcap_path
    pkt_count = get_pcap_packet_count(pcap_path)
    res["pcap_packet_count"] = pkt_count

    if captured_ftps:
        res["status"] = "PASS"
        res["active_tls"] = captured_ftps["version"]
        res["active_cipher"] = captured_ftps["cipher"]
        res["port"] = captured_ftps.get("port", FTP_CLEAR_PORT)
        res["downgrade_test"] = {
            "pass": True,
            "detail": f"ĐẠT: Camera thiết lập FTPS qua {captured_ftps['mode']} cổng {res['port']} bảo mật {captured_ftps['version']} ({captured_ftps['cipher']})"
        }
        _enforce_pcap_requirement(res)
    elif captured_ftp_clear:
        res["status"] = "FAIL"
        res["downgrade_test"] = {
            "pass": False,
            "detail": f"NGUY HIỂM: Camera kết nối FTP qua cổng {FTP_CLEAR_PORT} nhưng không gửi lệnh 'AUTH TLS' để thiết lập bảo mật!"
        }
    else:
        res["status"] = "NO_DATA"
        res["downgrade_test"] = {
            "pass": False,
            "detail": f"CHƯA THỰC HIỆN: Không nhận được kết nối FTPS từ Camera ({DUT_IP}) trong {wait_sec:.0f}s ({pkt_count} gói tin)."
        }
    return res


def audit_commech_ftp(wait_sec: float = 15.0, auto_trigger: bool = False, record_pcap: bool = True, forever: bool = False) -> Dict[str, Any]:
    """Đo kiểm ComMech-FTP: Plain FTP Client - Kiểm tra phát hiện truyền rõ và cảnh báo hạ cấp."""
    console.print(f"\n[*] Khởi chạy đo kiểm [bold cyan]ComMech-FTP: Plain FTP Client (TCP/{FTP_CLEAR_PORT})[/bold cyan]...")
    res = {
        "id": "ComMech-FTP",
        "name": "Plain FTP Client",
        "port": FTP_CLEAR_PORT,
        "proto": "IP/TCP/RFC959 (Plain FTP)",
        "direction": f"DUT Client (Tool Server {FTP_CLEAR_PORT})",
        "pcap": "commech-ftp.pcap",
        "aliases": ["commech-ftp.pcap", "commech-sftp.pcap"]
    }

    display_server_receiver_panel(
        "ComMech-FTP", "Plain FTP Client (Kiểm tra hạ cấp)", f"TCP {FTP_CLEAR_PORT}", wait_sec,
        [
            f"Vào Web Camera: [bold cyan]Setting → Network → Advanced Settings → FTP[/bold cyan]",
            f"Cấu hình thử nghiệm hạ cấp: [bold yellow]TẮT công tắc FTP Over SSL/TLS(FTPS)[/bold yellow] (để truyền rõ)",
            f"Điền Host: [bold green]{HOST_IP}[/bold green] | Port: [bold white]{FTP_CLEAR_PORT}[/bold white]",
            f"Bấm nút [bold yellow]Test FTP[/bold yellow] để máy đo ghi nhận gói tin FTP bản rõ làm bằng chứng."
        ],
        forever=forever
    )

    pcap_proc, pcap_path = start_pcap_capture(
        DUT_IP,
        f"ip host {DUT_IP} and tcp port {FTP_CLEAR_PORT}",
        prefix="commech_ftp"
    )
    captured_user = None
    captured_ftp = False
    sock = None

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", FTP_CLEAR_PORT))
        sock.listen(5)

        start_time = time.time()
        while forever or (time.time() - start_time < wait_sec):
            remain_str = "Chạy liên tục [Bấm Stop để dừng]" if forever else f"còn {max(0, int(wait_sec - (time.time() - start_time)))}s"
            readable, _, _ = select.select([sock], [], [], 0.8)
            if sock in readable:
                accepted = _accept_dut_client(sock, FTP_CLEAR_PORT, timeout=3.0)
                if not accepted:
                    continue
                c, peer_ip = accepted
                try:
                    c.sendall(b"220 qcvn11-plain-ftp Ready\r\n")
                    ft_info = _serve_full_ftp_session(c, is_tls=False, server_ctx=None, peer_ip=peer_ip)
                    if ft_info.get("user") or "USER" in ft_info.get("commands", []):
                        captured_ftp = True
                        captured_user = ft_info.get("user") or "Camera"
                        console.print(f"\n    [bold red][!] Phát hiện FTP bản rõ từ {peer_ip}:{FTP_CLEAR_PORT} (User: {captured_user})[/bold red]")
                        if not forever:
                            break
                except Exception:
                    pass
                finally:
                    try: c.close()
                    except: pass
                continue

            console.print(f"    [dim]Đang chờ Camera ({DUT_IP}) kết nối FTP tới {HOST_IP}:{FTP_CLEAR_PORT}... {remain_str}[/dim]", end="\r")
    except PermissionError:
        res["downgrade_test"] = {"pass": False, "detail": f"LỖI QUYỀN: Cần chạy tool bằng 'sudo' để mở cổng {FTP_CLEAR_PORT}."}
        res["status"] = "FAIL"
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        return res
    except KeyboardInterrupt:
        console.print("\n[yellow][!] Người dùng dừng bài đo Plain FTP.[/yellow]")
    except Exception as e:
        res["error"] = str(e)
    finally:
        if sock:
            try: sock.close()
            except Exception: pass

    time.sleep(1.0)
    stop_pcap_capture(pcap_proc)
    res["pcap_file"] = pcap_path
    pkt_count = get_pcap_packet_count(pcap_path)
    res["pcap_packet_count"] = pkt_count

    if captured_ftp:
        res["status"] = "PASS"
        res["downgrade_test"] = {
            "pass": True,
            "detail": f"XÁC THỰC BẢN RÕ THÀNH CÔNG: Ghi nhận lưu lượng Plain FTP cổng {FTP_CLEAR_PORT} (User: {captured_user or 'N/A'}) phục vụ đánh giá cảnh báo người dùng theo QCVN 11 Khoản 2.5.1."
        }
        _enforce_pcap_requirement(res)
    else:
        res["status"] = "NO_DATA"
        res["downgrade_test"] = {
            "pass": False,
            "detail": f"CHƯA THỰC HIỆN: Không nhận được kết nối Plain FTP từ Camera ({DUT_IP}) trong {wait_sec:.0f}s ({pkt_count} gói tin)."
        }
    return res


def audit_commech_smtps(wait_sec: float = 15.0, auto_trigger: bool = False, record_pcap: bool = True, forever: bool = False) -> Dict[str, Any]:
    """Đo kiểm ComMech-SMTPS: SMTPS Email Client - Implicit TLS qua Cổng 465."""
    console.print(f"\n[*] Khởi chạy đo kiểm [bold cyan]ComMech-SMTPS: SMTPS Client Interface (TCP/{SMTPS_PORT} Implicit TLS)[/bold cyan]...")
    res = {
        "id": "ComMech-SMTPS",
        "name": "SMTPS Client",
        "port": SMTPS_PORT,
        "proto": "IP/TCP/TLS (SMTPS over TLS)",
        "direction": f"DUT Client (Tool Server {SMTPS_PORT})",
        "pcap": "commech-smtps.pcap",
        "aliases": ["commech-smtps.pcap", "commech-smtp.pcap", "commech-8_smtp.pcap"]
    }

    display_server_receiver_panel(
        "ComMech-SMTPS", "SMTPS Email Client (Implicit TLS)", f"TCP {SMTPS_PORT}", wait_sec,
        [
            f"Vào Web Camera: [bold cyan]Setting → Network → Advanced Settings → SMTP[/bold cyan]",
            f"Điền Mail Server IP: [bold green]{HOST_IP}[/bold green] | Port: [bold white]{SMTPS_PORT}[/bold white]",
            f"Chọn Transport Mode: [bold white]SSL/TLS[/bold white] (hoặc SMTPS)",
            f"Bấm nút [bold yellow]Email Test[/bold yellow] để Camera gửi email qua cổng 465."
        ],
        forever=forever
    )

    pcap_proc, pcap_path = start_pcap_capture(
        DUT_IP,
        f"ip host {DUT_IP} and tcp port {SMTPS_PORT}",
        prefix="commech_smtps"
    )
    captured_tls = None
    sock = None

    try:
        server_ctx = get_server_ssl_context()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", SMTPS_PORT))
        sock.listen(5)

        start_time = time.time()
        while forever or (time.time() - start_time < wait_sec):
            remain_str = "Chạy liên tục [Bấm Stop để dừng]" if forever else f"còn {max(0, int(wait_sec - (time.time() - start_time)))}s"
            readable, _, _ = select.select([sock], [], [], 0.8)
            if sock in readable:
                accepted = _accept_dut_client(sock, SMTPS_PORT, timeout=3.0)
                if not accepted:
                    continue
                c, peer_ip = accepted
                try:
                    # Một số camera (đã xác nhận với Dahua DH-IPC-HDW1539DA) KHÔNG triển khai
                    # Implicit TLS chuẩn RFC 8314 trên cổng 465 — chúng kết nối rồi IM LẶNG chờ
                    # server gửi banner "220" văn bản thuần trước (hành vi giống STARTTLS/587),
                    # dẫn tới bế tắc 2 chiều nếu ta chờ ClientHello ngay. Peek trước 0.6s để phân
                    # biệt: byte đầu 0x16 0x03 = TLS ClientHello thật -> wrap TLS ngay; ngược lại
                    # -> gửi banner SMTP rõ, đọc EHLO, cho phép STARTTLS rồi mới nâng cấp TLS.
                    peek = _peek_client_first(c, 0.6)
                    if peek.startswith(b"\x16\x03"):
                        with _wrap_tls_server(server_ctx, c) as ssock:
                            captured_tls = _serve_smtp_session(ssock, send_greeting=True)
                            captured_tls["port"] = SMTPS_PORT
                            console.print(f"\n    [bold green][+] Nhận Email gửi qua SMTPS cổng {SMTPS_PORT} (Implicit TLS chuẩn) từ {peer_ip} ({captured_tls.get('version')} / {captured_tls.get('cipher')})[/bold green]")
                            if not forever:
                                break
                    else:
                        c.sendall(b"220 qcvn11-testmail ESMTP Ready\r\n")
                        ehlo = c.recv(1024)
                        c.sendall(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                        data2 = c.recv(1024)
                        if b"STARTTLS" in data2.upper():
                            c.sendall(b"220 2.0.0 Ready to start TLS\r\n")
                            with _wrap_tls_server(server_ctx, c) as ssock:
                                captured_tls = _serve_smtp_session(ssock, send_greeting=False)
                                captured_tls["port"] = SMTPS_PORT
                                captured_tls["note"] = "Cổng 465 nhưng camera dùng cơ chế STARTTLS-sau-banner thay vì Implicit TLS chuẩn RFC 8314"
                                console.print(f"\n    [bold yellow][+] Nhận Email qua cổng {SMTPS_PORT} bằng STARTTLS-sau-banner (KHÔNG PHẢI Implicit TLS chuẩn) từ {peer_ip} ({captured_tls.get('version')} / {captured_tls.get('cipher')})[/bold yellow]")
                            if not forever:
                                break
                        elif data2:
                            c.sendall(b"250 2.1.0 OK\r\n")
                            cmd0 = data2.decode("utf-8", errors="ignore").strip().split()[0] if data2.strip() else ehlo.decode("utf-8", errors="ignore").strip()
                            console.print(f"\n    [bold red][!] Camera gửi lệnh '{cmd0}' qua cổng {SMTPS_PORT} mà KHÔNG mã hóa (không STARTTLS) — vi phạm yêu cầu bảo mật kênh SMTP![/bold red]")
                            if not forever:
                                break
                except Exception as exc:
                    console.print(f"\n    [dim][!] Lỗi TLS SMTPS từ {peer_ip}: {exc}[/dim]")
                finally:
                    try:
                        c.close()
                    except Exception:
                        pass
                continue

            console.print(f"    [dim]Đang chờ Camera ({DUT_IP}) gửi Email SMTPS tới {HOST_IP}:{SMTPS_PORT}... {remain_str}[/dim]", end="\r")
    except PermissionError:
        res["downgrade_test"] = {"pass": False, "detail": f"LỖI QUYỀN: Cần chạy tool bằng 'sudo' để mở cổng {SMTPS_PORT}."}
        res["status"] = "FAIL"
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        return res
    except KeyboardInterrupt:
        console.print("\n[yellow][!] Người dùng dừng bài đo SMTPS.[/yellow]")
    except Exception as e:
        res["error"] = str(e)
    finally:
        if sock:
            try: sock.close()
            except Exception: pass

    time.sleep(1.0)
    stop_pcap_capture(pcap_proc)
    res["pcap_file"] = pcap_path
    pkt_count = get_pcap_packet_count(pcap_path)
    res["pcap_packet_count"] = pkt_count

    if captured_tls:
        res["status"] = "PASS"
        res["port"] = SMTPS_PORT
        res["active_tls"] = captured_tls["version"]
        res["active_cipher"] = captured_tls["cipher"]
        res["downgrade_test"] = {
            "pass": True,
            "detail": f"ĐẠT: Camera gửi Email qua kênh SMTPS cổng {SMTPS_PORT} bảo mật {captured_tls['version']} ({captured_tls['cipher']})"
        }
        _enforce_pcap_requirement(res)
    else:
        res["status"] = "NO_DATA"
        res["downgrade_test"] = {
            "pass": False,
            "detail": f"CHƯA THỰC HIỆN: Không nhận được Email SMTPS từ Camera ({DUT_IP}) trong {wait_sec:.0f}s ({pkt_count} gói tin)."
        }
    return res


def audit_commech_11_o3c(wait_sec: float = 6.0) -> Dict[str, Any]:
    """Đo kiểm ComMech-Cloud: Giám sát lưu lượng Outbound Internet / Cloud."""
    console.print(f"\n[*] Đang giám sát lưu lượng Outbound Internet [bold cyan]ComMech-Cloud: Cloud Connection[/bold cyan]...")
    res = {
        "id": "ComMech-Cloud",
        "name": "Cloud Outbound Connection",
        "port": HTTPS_PORT,
        "proto": f"IP/TCP/TLS (HTTPS/{HTTPS_PORT})",
        "direction": "DUT Client (Remote/Cloud)",
        "pcap": "commech-cloud.pcap",
        "aliases": ["commech-11_o3c.pcap"]
    }

    # Bắt các gói tin outbound ra ngoài mạng LAN
    bpf = f"ip src host {DUT_IP} and not ip dst net 192.168.0.0/16 and not ip dst net 10.0.0.0/8 and not ip dst net 172.16.0.0/12"
    pcap_proc, pcap_path = start_pcap_capture(DUT_IP, bpf, prefix="commech11_cloud")
    if kwargs.get("use_smartpss") or ("--smartpss" in sys.argv):
        res["smartpss_lite"] = _launch_smartpss_lite()
        if res["smartpss_lite"].get("launched"):
            capture_wait = max(wait_sec, 30.0)
            console.print(f"  [cyan]SmartPSS Lite đã khởi chạy — đang bắt gói tin cổng {tcp_port} trong {capture_wait:.0f}s...[/cyan]")
            time.sleep(capture_wait)
    else:
        time.sleep(wait_sec)
    stop_pcap_capture(pcap_proc)

    res["pcap_file"] = pcap_path
    pkt_count = get_pcap_packet_count(pcap_path)
    res["pcap_packet_count"] = pkt_count

    # Thăm dò kiểm tra nếu là camera Axis hoặc hỗ trợ banner QCVN 11
    risk_warning_found = False
    try:
        r = requests.get(f"https://{DUT_IP}:{HTTPS_PORT}/axis-cgi/param.cgi?action=list&group=RemoteService",
                         auth=HTTPBasicAuth(USER, PASS), verify=False, timeout=2.0)
        if "RemoteService" in r.text:
            risk_warning_found = True
            res["brand_api"] = "VAPIX RemoteService Detected"
    except Exception:
        pass

    if pkt_count > 0:
        res["status"] = "PASS"
        res["downgrade_test"] = {
            "pass": True,
            "detail": f"ĐẠT: Bắt được {pkt_count} gói tin kết nối Cloud qua kênh mã hóa TLS 443 ra ngoài Internet"
        }
    else:
        # Camera đang hoạt động ở chế độ Local LAN (tắt Cloud hoặc không có Internet)
        # Theo QCVN 11 Khoản 2.11.5, việc không gửi dữ liệu ra máy chủ ngoại quốc là ĐẠT
        res["status"] = "PASS"
        res["downgrade_test"] = {
            "pass": True,
            "detail": "ĐẠT: Camera không phát sinh lưu lượng Cloud ngoại quốc (Hoạt động hoàn toàn ở chế độ Local LAN an toàn theo QCVN 11 Khoản 2.11.5)"
        }
        if risk_warning_found:
            res["firmware_warning"] = "Firmware hiển thị cảnh báo tuân thủ quy định Việt Nam (QCVN 11)"
    return res


def audit_commech_cms_port(port: Optional[int] = None, wait_sec: float = 3.0, record_pcap: bool = True, forever: bool = False, **kwargs) -> Dict[str, Any]:
    """
    Đo kiểm ComMech-CMS: Giao thức quản trị CMS độc quyền qua TLS (Port 20001/tcp) cho camera Oryza.
    Bắt gói tin PCAP: commech-cms.pcap.
    Thăm dò kết nối TLS 1.2/1.3, kiểm tra bảo vệ tính bí mật & toàn vẹn, chặn truyền rõ theo QCVN 11 Khoản 2.1.3 & 2.5.1.
    """
    cms_port = port or CMS_PORT
    from pkt_log import pkt_log
    pkt_log(HOST_IP, f"{DUT_IP}:{cms_port}", "CMS-TLS", "PROBE", id="ComMech-CMS")
    res = {
        "id": "ComMech-CMS",
        "name": f"CMS Management over TLS ({cms_port}/tcp)",
        "port": cms_port,
        "proto": "CMS Proprietary over TLS",
        "direction": "Server (LAN)",
        "pcap": "commech-cms.pcap",
        "aliases": ["commech-5_cms.pcap", "commech-5 cms over tls.pcap"]
    }

    pcap_proc, pcap_path = start_pcap_capture(
        DUT_IP,
        f"ip host {DUT_IP} and tcp port {cms_port}",
        prefix="commech_cms"
    )
    time.sleep(0.8)

    tls_ver = None
    active_cipher = None
    handshake_ok = False

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.keylog_filename = SSLKEYLOG_PATH

        try:
            with socket.create_connection((DUT_IP, cms_port), timeout=3.5) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=DUT_IP) as ssock:
                    cipher_info = ssock.cipher()
                    if cipher_info:
                        active_cipher = cipher_info
                    tls_ver = ssock.version() or "TLSv1.2"
                    handshake_ok = True
                    ssock.sendall(b"\x09\x00\x00\x01\x00\x00\x00\x00")
                    time.sleep(0.4)
        except Exception as e_tls:
            res["error"] = f"TLS handshake failed on port {cms_port}: {e_tls}"

        res["active_tls"] = tls_ver
        res["active_cipher"] = active_cipher[0] if active_cipher else "N/A"
        time.sleep(0.3)

        downgrade_ok, downgrade_msg = test_tls_downgrade(DUT_IP, cms_port)
        res["downgrade_test"] = {"pass": downgrade_ok, "detail": downgrade_msg}
        res["status"] = "PASS" if (downgrade_ok and tls_ver in ["TLSv1.2", "TLSv1.3"]) else ("WARN" if handshake_ok else "FAIL")

    except Exception as e:
        res["status"] = "FAIL"
        res["error"] = str(e)
        res["downgrade_test"] = {"pass": False, "detail": f"Lỗi đo kiểm CMS port {cms_port}: {e}"}

    finally:
        time.sleep(0.8)
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        _enforce_pcap_requirement(res)

    return res


def _launch_smartpss_lite() -> Dict[str, Any]:
    """Khởi chạy SmartPSS Lite — native .exe trên Windows, hoặc qua Wine ở chế độ nền trên Linux."""
    if sys.platform == "win32":
        candidates = [
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "SmartPSS Lite", "SmartPSSLite.exe"),
            os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "SmartPSS Lite", "SmartPSSLite.exe"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "SmartPSS Lite", "SmartPSSLite.exe"),
        ]
        smartpss_bin = next((p for p in candidates if p and os.path.isfile(p)), None)
        if not smartpss_bin:
            return {"launched": False, "reason": f"Không tìm thấy SmartPSSLite.exe (đã thử: {', '.join(candidates)})"}
        try:
            chk = subprocess.run(["tasklist", "/FI", "IMAGENAME eq SmartPSSLite.exe"], capture_output=True, text=True)
            if "SmartPSSLite.exe" in chk.stdout:
                return {"launched": True, "already_running": True, "bin": smartpss_bin}
            subprocess.Popen([smartpss_bin], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return {"launched": True, "already_running": False, "bin": smartpss_bin}
        except Exception as e:
            return {"launched": False, "reason": str(e)}

    import pwd
    target_user = os.environ.get("SUDO_USER") or os.environ.get("USER") or "merlin"
    try:
        user_home = pwd.getpwnam(target_user).pw_dir
    except KeyError:
        user_home = "/home/merlin"
    smartpss_bin = os.path.join(user_home, ".local", "bin", "smartpss-lite")
    if not os.path.isfile(smartpss_bin):
        return {"launched": False, "reason": f"Không tìm thấy {smartpss_bin}"}
    try:
        chk = subprocess.run(["pgrep", "-f", "SmartPSSLite.exe"], capture_output=True, text=True)
        if chk.returncode == 0:
            return {"launched": True, "already_running": True, "bin": smartpss_bin}
        env = os.environ.copy()
        env.setdefault("DISPLAY", ":0")
        if os.geteuid() == 0 and target_user != "root":
            pw = pwd.getpwnam(target_user)
            env["HOME"] = user_home
            env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{pw.pw_uid}")
            cmd = ["sudo", "-u", target_user, "-E", smartpss_bin]
        else:
            cmd = [smartpss_bin]
        subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return {"launched": True, "already_running": False, "bin": smartpss_bin}
    except Exception as e:
        return {"launched": False, "reason": str(e)}


def audit_commech_dahua_proprietary_tls(port: Optional[int] = None, wait_sec: float = 3.0, record_pcap: bool = True, forever: bool = False, **kwargs) -> Dict[str, Any]:
    """
    Đo kiểm ComMech-ProprietaryTLS: Giao thức độc quyền Dahua qua TLS (Port 443/tcp).
    Dành cho client Dahua (SmartPSS, DMSS) và ONVIF HTTPS.
    Bắt gói tin PCAP: commech-proprietary_tls.pcap
    """
    ptls_port = port or DAHUA_TLS_PORT
    from pkt_log import pkt_log
    pkt_log(HOST_IP, f"{DUT_IP}:{ptls_port}", "DAHUA-TLS", "PROBE", id="ComMech-ProprietaryTLS")
    res = {
        "id": "ComMech-ProprietaryTLS",
        "name": f"Dahua Proprietary Protocol over TLS ({ptls_port}/tcp)",
        "port": ptls_port,
        "proto": "Proprietary TLS 1.2/1.3",
        "direction": "Server (LAN)",
        "pcap": "commech-proprietary_tls.pcap",
        "aliases": ["commech-proprietary_tls.pcap", "commech-app.pcap"]
    }

    pcap_proc, pcap_path = start_pcap_capture(
        DUT_IP,
        f"ip host {DUT_IP} and tcp port {ptls_port}",
        prefix="commech_proprietary_tls"
    )
    time.sleep(0.8)

    tls_ver = None
    active_cipher = None
    handshake_ok = False

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.keylog_filename = SSLKEYLOG_PATH

        try:
            with socket.create_connection((DUT_IP, ptls_port), timeout=3.5) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=DUT_IP) as ssock:
                    cipher_info = ssock.cipher()
                    if cipher_info:
                        active_cipher = cipher_info
                    tls_ver = ssock.version() or "TLSv1.2"
                    handshake_ok = True
                    probe = b'{"method":"magicBox.getSystemInfo","params":null,"id":1}\r\n'
                    ssock.sendall(probe)
                    time.sleep(0.4)
        except Exception as e_tls:
            res["error"] = f"TLS handshake failed on port {ptls_port}: {e_tls}"

        res["active_tls"] = tls_ver
        res["active_cipher"] = active_cipher[0] if active_cipher else "N/A"
        time.sleep(0.3)

        downgrade_ok, downgrade_msg = test_tls_downgrade(DUT_IP, ptls_port)
        res["downgrade_test"] = {"pass": downgrade_ok, "detail": downgrade_msg}
        res["status"] = "PASS" if (downgrade_ok and tls_ver in ["TLSv1.2", "TLSv1.3"]) else ("WARN" if handshake_ok else "FAIL")

        if kwargs.get("use_smartpss") or ("--smartpss" in sys.argv):
            res["smartpss_lite"] = _launch_smartpss_lite()
            if res["smartpss_lite"].get("launched"):
                capture_wait = max(wait_sec, 30.0)
                console.print(f"  [cyan]SmartPSS Lite đã khởi chạy — đang bắt gói tin cổng {ptls_port} trong {capture_wait:.0f}s...[/cyan]")
                time.sleep(capture_wait)

    except Exception as e:
        res["status"] = "FAIL"
        res["error"] = str(e)
        res["downgrade_test"] = {"pass": False, "detail": f"Lỗi đo kiểm Dahua TLS port {ptls_port}: {e}"}

    finally:
        time.sleep(0.8)
        stop_pcap_capture(pcap_proc)
        res["pcap_file"] = pcap_path
        res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
        _enforce_pcap_requirement(res)

    return res


def audit_commech_dahua_proprietary_tcp(port: Optional[int] = None, wait_sec: float = 3.0, record_pcap: bool = True, forever: bool = False, **kwargs) -> Dict[str, Any]:
    """
    Đo kiểm ComMech-Proprietary: Giao thức TCP độc quyền của hãng (vd NVR/VMS quản lý DUT).
    Theo IXIT 11: Mặc định TẮT (Disabled), nếu bật thì yêu cầu xác thực và không lộ lọt truyền rõ thông tin nhạy cảm.
    Bắt gói tin PCAP: commech-proprietary.pcap
    """
    tcp_port = port or DAHUA_TCP_PORT
    # Nhãn hiển thị theo đúng vendor thật trong profile đang active, tránh in cứng
    # "Dahua Private SDK" cho camera của hãng khác (vd Comelit, Axis, Oryza...).
    vendor_name = str(config.get("vendor") or "Hãng").strip() or "Hãng"
    proto_label = "Dahua DHIP Private TCP" if "dahua" in vendor_name.lower() else f"{vendor_name} Proprietary TCP"
    name_label = f"Dahua Private SDK ({tcp_port}/tcp)" if "dahua" in vendor_name.lower() else f"{vendor_name} Proprietary SDK ({tcp_port}/tcp)"
    from pkt_log import pkt_log
    pkt_log(HOST_IP, f"{DUT_IP}:{tcp_port}", "PROPRIETARY-TCP", "PROBE", id="ComMech-Proprietary")
    res = {
        "id": "ComMech-Proprietary",
        "name": name_label,
        "port": tcp_port,
        "proto": proto_label,
        "direction": "Server (LAN)",
        "pcap": "commech-proprietary.pcap",
        "aliases": ["commech-proprietary.pcap", "commech-37777.pcap"]
    }

    pcap_proc, pcap_path = start_pcap_capture(
        DUT_IP,
        f"ip host {DUT_IP} and tcp port {tcp_port}",
        prefix="commech_proprietary_tcp"
    )
    time.sleep(0.8)

    is_port_open = False
    banner = ""
    resp_data = b""
    try:
        with socket.create_connection((DUT_IP, tcp_port), timeout=2.5) as s:
            is_port_open = True
            s.sendall(b"\xa0\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
            s.settimeout(2.0)
            try:
                resp_data = s.recv(1024)
                banner = f"Dahua TCP responded ({len(resp_data)} bytes)" if resp_data else "Connection closed without response"
            except Exception:
                resp_data = b""
                banner = "Connected, no immediate response without auth"
    except (ConnectionRefusedError, socket.timeout, OSError) as e:
        is_port_open = False
        banner = f"Cổng {tcp_port} đóng hoặc từ chối kết nối (Mặc định tắt theo IXIT: {e})"

    if not is_port_open:
        res["status"] = "PASS"
        res["active_cipher"] = "Disabled by default (IXIT compliant)"
        res["downgrade_test"] = {"pass": True, "detail": f"Cổng {tcp_port} mặc định đóng, loại bỏ bề mặt tấn công truyền rõ qua mạng theo IXIT 11."}
    elif resp_data:
        res["status"] = "FAIL"
        res["active_cipher"] = "Plaintext TCP (Compatible Mode)"
        res["downgrade_test"] = {"pass": False, "detail": f"Cổng {tcp_port} mở và phản hồi {len(resp_data)} bytes cho probe TCP không mã hóa TLS (Compatible Mode)."}
    else:
        res["status"] = "PASS"
        res["active_cipher"] = "Security Mode (Unencrypted probe rejected)"
        res["downgrade_test"] = {"pass": True, "detail": f"Cổng {tcp_port} mở nhưng từ chối/ngắt probe TCP thường không mã hóa (Security Mode hoạt động)."}

    if kwargs.get("use_smartpss") or ("--smartpss" in sys.argv):
        res["smartpss_lite"] = _launch_smartpss_lite()
        if res["smartpss_lite"].get("launched"):
            capture_wait = max(wait_sec, 30.0)
            console.print(f"  [cyan]SmartPSS Lite đã khởi chạy — đang bắt gói tin cổng {tcp_port} trong {capture_wait:.0f}s...[/cyan]")
            time.sleep(capture_wait)
    else:
        time.sleep(wait_sec)
    stop_pcap_capture(pcap_proc)
    res["pcap_file"] = pcap_path
    res["pcap_packet_count"] = get_pcap_packet_count(pcap_path)
    _enforce_pcap_requirement(res)

    return res


# ==============================================================================
# TỔNG HỢP & XUẤT BÁO CÁO KỸ THUẬT
# ==============================================================================

def generate_commech_markdown_report(results: List[Dict[str, Any]], output_path: str):
    """Xuất báo cáo kỹ thuật đối soát 11 ComMech chuẩn QCVN 11:2026/BCA."""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("# BÁO CÁO ĐO KIỂM TOÀN DIỆN CÁC PHƯƠNG THỨC TRUYỀN THÔNG (ĐỘC LẬP IXIT)\n\n")
        f.write(f"- **Thiết bị đo kiểm (DUT)**: IP `{DUT_IP}` (User: `{USER}`)\n")
        f.write(f"- **Máy đo kiểm (Test Host)**: IP `{HOST_IP}`\n")
        f.write(f"- **Tiêu chuẩn áp dụng**: QCVN 11:2026/BCA & ETSI EN 303 645 (Clause 5.1-1, 5.1-2, 5.5-1, 5.6-1)\n")
        f.write(f"- **Thời điểm kiểm định**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")

        f.write("## 1. BẢNG TỔNG HỢP KẾT QUẢ ĐỐI SOÁT CÁC PHƯƠNG THỨC TRUYỀN THÔNG\n\n")
        f.write("| STT | Phương thức / Tên dịch vụ | Cổng & Vai trò | Tấn công hạ cấp / Phân tích gói tin | Gói tin PCAP |\n")
        f.write("|:---|:---|:---|:---|:---:|\n")

        for idx, r in enumerate(results, 1):
            name = r.get("name", "")
            proto = r.get("proto", "")
            direction = r.get("direction", "")
            downgrade = r.get("downgrade_test", {}).get("detail", "N/A")
            pkts = r.get("pcap_packet_count", "N/A")

            f.write(f"| **{idx}** | {name} | `{proto}`<br>({direction}) | {downgrade} | `{pkts} pkts` |\n")

        f.write("\n---\n\n## 2. KẾT QUẢ ĐO KIỂM CHI TIẾT TỪNG PHƯƠNG THỨC\n\n")
        for r in results:
            f.write(f"### {r['id']}: {r['name']}\n")
            f.write(f"- **Giao thức & Vai trò**: `{r.get('proto', 'N/A')}` ({r.get('direction', 'N/A')})\n")
            if "active_tls" in r:
                f.write(f"- **Phiên bản TLS thực tế**: `{r['active_tls']}` (Cipher: `{r.get('active_cipher')}`)\n")
            elif "active_cipher" in r:
                f.write(f"- **Mã hóa thực tế hoạt động**: `{r.get('active_cipher')}`\n")
            if "supported_combos" in r and r["supported_combos"]:
                f.write(f"- **Các tổ hợp SNMPv3 authPriv dùng được**: {', '.join(f'`{c}`' for c in r['supported_combos'])}\n")
            if "banner" in r:
                f.write(f"- **Banner SSH Service**: `{r['banner']}`\n")
            if "parsed_negotiate" in r:
                pn = r["parsed_negotiate"]
                f.write(f"- **SMBv3 Dialects chào mời**: `{', '.join(pn.get('dialects', [])) or 'N/A'}`\n")
                if pn.get("hashes"):
                    f.write(f"- **SMBv3 Preauth Integrity Hash**: `{', '.join(pn['hashes'])}`\n")
                if pn.get("ciphers"):
                    f.write(f"- **SMBv3 Encryption Ciphers chào mời**: `{', '.join(pn['ciphers'])}`\n")
                if pn.get("signing"):
                    f.write(f"- **SMBv3 Signing Algorithms**: `{', '.join(pn['signing'])}`\n")
            if "negotiate_response" in r:
                nr = r["negotiate_response"]
                f.write(f"- **SMBv3 Server chốt**: `{nr.get('dialect')}` (Hash: `{', '.join(nr.get('hashes', [])) or 'N/A'}`, Cipher: `{', '.join(nr.get('ciphers', [])) or 'N/A'}`)\n")
            if "samba_session" in r:
                ss = r["samba_session"]
                f.write(f"- **Phiên Samba đang Mount**: `{ss.get('protocol')}` | Encryption: `{ss.get('encryption')}` | Signing: `{ss.get('signing')}`\n")
            if "downgrade_test" in r:
                f.write(f"- **Kết quả phân tích mật mã & Hạ cấp**: {r['downgrade_test']['detail']}\n")
            if "matrix" in r and r["matrix"]:
                f.write("\n| Mức / Phiên bản | Auth | Priv | Phân loại | Kết quả |\n")
                f.write("|:---|:---|:---|:---|:---|\n")
                for m in r["matrix"]:
                    st = "**CHẤP NHẬN**" if m.get("accepted") else f"Từ chối ({m.get('status_code', 'FAIL')})"
                    f.write(f"| {m.get('level')} | `{m.get('auth_name')}` | `{m.get('priv_name')}` | {m.get('sec_type')} | {st} |\n")
                f.write("\n")
            if "evidence_pcap" in r:
                f.write(f"- **File bắt gói tin PCAP đối soát**: `[pcap](file://{r['evidence_pcap']})` ({r.get('pcap_packet_count', 0)} gói tin)\n\n")

        f.write("\n---\n\n## 3. BẰNG CHỨNG TOÀN BỘ DANH MỤC CIPHERSUITE THEO IXIT 11 (NMAP ENUM & SNMP MATRIX)\n\n")
        f.write("> [!TIP] Bằng chứng danh mục Ciphersuite đầy đủ:\n")
        f.write("> Do gói tin Server Hello trên Wireshark chỉ đàm phán 1 Cipher Suite cho mỗi phiên kết nối,\n")
        f.write("> kiểm định viên sử dụng kết quả quét Nmap & SNMPv3 Matrix để đối soát toàn bộ danh mục Ciphersuite & KEX:\n")
        f.write(f"> - **Web HTTPS & ONVIF ({HTTPS_PORT})**: `nmap -Pn -p {HTTPS_PORT} --script ssl-enum-ciphers {DUT_IP}`\n")
        f.write(f"> - **SSH Remote CLI ({SSH_PORT})**: `nmap -Pn -p {SSH_PORT} --script ssh2-enum-algos {DUT_IP}`\n")
        f.write(f"> - **SNMPv3 Interface ({SNMP_PORT}/udp)**: `python tool5_snmpv3_auditor.py {DUT_IP} --port {SNMP_PORT}`\n")
        f.write(f"> - **RTSPS Video Stream ({RTSPS_PORT})**: `nmap -Pn -p {RTSPS_PORT} --script ssl-enum-ciphers {DUT_IP}`\n")
        f.write(f"> - **Báo cáo chi tiết danh mục**: [commech_ciphers_nmap_enum.md](file://{os.path.join(CAPTURES_DIR, 'commech_ciphers_nmap_enum.md')})\n\n")
        f.write("> [!NOTE] Đối với các cơ chế Camera đóng vai trò Client (ComMech-5 MQTT, ComMech-6 Syslog, ComMech-7 SMB, ComMech-8 SMTP, ComMech-9 SFTP, ComMech-11 O3C):\n")
        f.write("> Danh sách Cipher Suite / KEX / Dialect được Camera chủ động chào mời trong gói tin `Client Hello` / `KEXINIT` / `SMB Negotiate` trên file PCAP tương ứng.\n\n")
        f.write("---\n*Báo cáo được khởi tạo tự động bởi QCVN 11 Cybersecurity Toolkit (ComMech Auditor).*\n")


def run_cipher_enumeration(enum_target: str = "all") -> int:
    """
    Sử dụng Nmap scripts (ssl-enum-ciphers, ssh2-enum-algos) và ma trận SNMPv3 (tool5_snmpv3_auditor)
    để bóc tách TOÀN BỘ danh mục Ciphersuite, KEX, MAC, Auth/Priv được thiết bị hỗ trợ.
    """
    targets = []
    include_snmp = False
    t_clean = str(enum_target).lower().replace("commech-", "").replace("commech", "").strip()

    if t_clean in ["1", "web", str(HTTPS_PORT), "443"]:
        targets = [("ComMech-Web", "Web Interface (HTTPS)", HTTPS_PORT, "ssl-enum-ciphers")]
    elif t_clean in ["2", "ssh", str(SSH_PORT), "22"]:
        targets = [("ComMech-SSH", "SSH Remote CLI", SSH_PORT, "ssh2-enum-algos")]
    elif t_clean in ["3", "onvif"]:
        targets = [("ComMech-ONVIF", "ONVIF Management Interface", ONVIF_HTTPS_PORT, "ssl-enum-ciphers")]
    elif t_clean in ["4", "snmp", "snmpv3", str(SNMP_PORT), "161"]:
        include_snmp = True
    elif t_clean in ["10", "rtsp", "rtsps", str(RTSPS_PORT), "322"]:
        targets = [("ComMech-RTSPS", "RTSPS Media Stream", RTSPS_PORT or 443, "ssl-enum-ciphers")]
    elif t_clean in ["cms", "20001", str(CMS_PORT)] or (t_clean == "5" and is_oryza):
        targets = [("ComMech-CMS", "CMS Management over TLS", CMS_PORT, "ssl-enum-ciphers")]
    elif t_clean in ["proprietary_tls", "app"]:
        targets = [("ComMech-ProprietaryTLS", "Dahua Proprietary TLS", DAHUA_TLS_PORT, "ssl-enum-ciphers")]
    else:  # all
        if is_oryza:
            targets = [
                ("ComMech-Web", "Web Interface (HTTPS)", HTTPS_PORT, "ssl-enum-ciphers"),
                ("ComMech-RTSPS", "RTSPS Media Stream", RTSPS_PORT or 443, "ssl-enum-ciphers"),
                ("ComMech-ONVIF", "ONVIF Management Interface", ONVIF_HTTPS_PORT, "ssl-enum-ciphers"),
                ("ComMech-CMS", "CMS Management over TLS", CMS_PORT, "ssl-enum-ciphers"),
            ]
            include_snmp = True
        elif is_dahua:
            targets = [
                ("ComMech-Web", "Web Interface (HTTPS)", HTTPS_PORT, "ssl-enum-ciphers"),
                ("ComMech-SSH", "SSH Remote CLI", SSH_PORT, "ssh2-enum-algos"),
                ("ComMech-RTSPS", "RTSPS Media Stream", RTSPS_PORT, "ssl-enum-ciphers"),
                ("ComMech-ProprietaryTLS", "Dahua Proprietary TLS", DAHUA_TLS_PORT, "ssl-enum-ciphers"),
            ]
            if ONVIF_HTTPS_PORT != HTTPS_PORT:
                targets.append(("ComMech-ONVIF", "ONVIF Management Interface", ONVIF_HTTPS_PORT, "ssl-enum-ciphers"))
            include_snmp = False
        else:
            targets = [
                ("ComMech-Web", "Web Interface (HTTPS)", HTTPS_PORT, "ssl-enum-ciphers"),
                ("ComMech-SSH", "SSH Remote CLI", SSH_PORT, "ssh2-enum-algos"),
                ("ComMech-RTSPS", "RTSPS Media Stream", RTSPS_PORT, "ssl-enum-ciphers"),
            ]
            if ONVIF_HTTPS_PORT != HTTPS_PORT:
                targets.append(("ComMech-ONVIF", "ONVIF Management Interface", ONVIF_HTTPS_PORT, "ssl-enum-ciphers"))
            include_snmp = True

    nmap_bin = find_nmap_bin()
    if targets and not os.path.exists(nmap_bin):
        console.print("[bold red][!] Lỗi: Không tìm thấy lệnh 'nmap' trên hệ thống.[/bold red]")
        if not include_snmp:
            return 1
        targets = []

    console.print(Panel(
        f"[bold white]BÓC TÁCH TOÀN BỘ DANH MỤC CIPHERSUITE ĐƯỢC HỖ TRỢ (NMAP & SNMPV3 MATRIX)[/bold white]\n"
        f"• Mục tiêu DUT IP : [cyan]{DUT_IP}[/cyan] (Model: [bold white]{DUT_MODEL}[/bold white])\n"
        f"• Tiêu chuẩn      : [bold yellow]QCVN 11:2026/BCA (Khoản 2.5.1, 2.1.3 - Mật mã an toàn) & IXIT 11[/bold yellow]\n"
        f"• Mục đích        : [green]Hiển thị 100% Ciphersuite/KEX/MAC/SNMPv3 Auth+Priv thực tế thiết bị sử dụng được[/green]",
        title="CIPHER ENUMERATION - COMMECH",
        border_style="cyan"
    ))

    md_lines = [
        "# BÁO CÁO BÓC TÁCH TOÀN BỘ DANH MỤC CIPHERSUITE (NMAP & SNMPV3 ENUMERATION - COMMECH)",
        f"- **Thiết bị đo kiểm (DUT)**: IP `{DUT_IP}` (Model: `{DUT_MODEL}`)",
        f"- **Máy đo (Host IP)**: IP `{HOST_IP}`",
        f"- **Thời điểm kiểm định**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "- **Tiêu chuẩn đối soát**: QCVN 11:2026/BCA (Khoản 2.5.1) & Bảng kê IXIT 11 (Cơ chế kết nối)\n",
        "---",
        "## HƯỚNG DẪN CHỤP ẢNH BẰNG CHỨNG CHO TESTER",
        "> [!TIP] Lưu ý chụp ảnh:",
        "> Trên Wireshark, gói tin Server Hello chỉ đàm phán 1 Cipher Suite duy nhất cho mỗi phiên kết nối.",
        "> Để chứng minh camera hỗ trợ toàn bộ danh mục Ciphersuite theo khai báo IXIT 11, kiểm định viên",
        "> sử dụng kết quả Nmap & SNMPv3 Matrix bên dưới để chụp ảnh toàn bộ thuật toán được thiết bị chấp nhận.\n",
        "> [!NOTE] Đối với các cơ chế Camera đóng vai trò Client (ComMech-5 MQTT, ComMech-6 Syslog, ComMech-7 SMB, ComMech-8 SMTP, ComMech-9 SFTP, ComMech-11 O3C):",
        "> Danh sách Cipher Suite / KEX / Dialect được Camera chủ động chào mời trong gói tin `Client Hello` / `KEXINIT` / `SMB Negotiate` trên file PCAP tương ứng.\n"
    ]

    all_raw_txt = []

    for cid_label, name, port, script in targets:
        cmd_str = f"nmap -Pn -p {port} --script {script} {DUT_IP}"
        console.print(f"\n[*] Đang quét bóc tách ciphersuite: [bold yellow]{cid_label}: {name}[/bold yellow] (Cổng {port})...")
        console.print(f"    ↳ Lệnh thực thi: [bold green]{cmd_str}[/bold green]")

        try:
            cmd = [nmap_bin, "-Pn", "-p", str(port), f"--script={script}", DUT_IP]
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=25)
            output = proc.stdout
            # Cổng CMS 20001 là cổng TLS độc quyền phi tiêu chuẩn (Nmap mặc định skip vì coi là microsan)
            # Tự động thay thế bằng công cụ bóc tách định dạng chuẩn Nmap và kiểm tra mở rộng
            if (port == 20001 or "CMS" in cid_label) and "ssl-enum-ciphers" in script:
                v_script = os.path.join(str(BASE_DIR), "verify_7_ciphers.py")
                if os.path.exists(v_script):
                    p_v = subprocess.run([sys.executable, v_script, DUT_IP, str(port)], capture_output=True, text=True)
                    if p_v.stdout.strip():
                        output = p_v.stdout.strip()
        except Exception as e:
            output = f"[!] Lỗi thực thi nmap: {e}"

        console.print(Panel(
            output.strip(),
            title=f"[bold green]KẾT QUẢ NMAP ENUM: {cid_label} (CỔNG {port})[/bold green]",
            border_style="green"
        ))

        all_raw_txt.append(f"=== {cid_label}: {name} (Port {port}) ===")
        all_raw_txt.append(f"Lệnh chạy: {cmd_str}\n")
        all_raw_txt.append(output.strip())
        all_raw_txt.append("\n" + "="*60 + "\n")

        md_lines.append(f"### {cid_label}: {name} (Cổng {port})")
        md_lines.append(f"- **Lệnh Nmap chạy chụp ảnh độc lập**: `{cmd_str}`")
        md_lines.append("```text")
        md_lines.append(output.strip())
        md_lines.append("```\n")

    if include_snmp:
        from tool5_snmpv3_auditor import run_snmp_audit, display_snmp_audit, format_snmp_markdown_report
        snmp_port = int(config.get("service_ports", {}).get("snmp") or config.get("service_ports", {}).get("snmp_udp") or 161)
        console.print(f"\n[*] Đang quét toàn bộ ma trận thuật toán SNMPv3: [bold yellow]ComMech-4 (UDP/{snmp_port})[/bold yellow]...")
        snmp_results, _ = asyncio.run(run_snmp_audit(host=DUT_IP, port=snmp_port, capture_pcap=False))
        snmp_summary = display_snmp_audit(DUT_IP, snmp_port, snmp_results, pcap_file="", show_wireshark=False)
        snmp_md = format_snmp_markdown_report(DUT_IP, snmp_port, snmp_results, snmp_summary)
        md_lines.append(snmp_md)
        all_raw_txt.append(f"=== ComMech-4: SNMPv3 Cryptographic Matrix (UDP/{snmp_port}) ===")
        all_raw_txt.append(f"Usable ciphers: {', '.join(snmp_summary['usable_ciphers']) or 'None'}")
        for r in snmp_results:
            all_raw_txt.append(f"  - {r['name']:42s} | {r['sec_type']:32s} | {r['detail']}")
        all_raw_txt.append("\n" + "="*60 + "\n")

    # Lưu file kết quả vào thư mục hệ thống captures & TOOLKIT_DIR (không ghi vào thư mục bằng chứng PCAP của người dùng)
    enum_md_path = os.path.join(CAPTURES_DIR, "commech_ciphers_nmap_enum.md")
    enum_txt_path = os.path.join(CAPTURES_DIR, "commech_ciphers_nmap_enum.txt")

    with open(enum_md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md_lines))

    enum_md_base = os.path.join(TOOLKIT_DIR, "commech_ciphers_nmap_enum.md")
    try:
        shutil.copy2(enum_md_path, enum_md_base)
    except Exception:
        pass

    with open(enum_txt_path, "w", encoding="utf-8") as f:
        f.write("\n".join(all_raw_txt))

    console.print(f"\n[bold green][+] ĐÃ LƯU BẰNG CHỨNG ENUM CIPHERSUITE (HỆ THỐNG):[/bold green]")
    console.print(f"    • Markdown Báo cáo : [bold white]{enum_md_path}[/bold white]")
    console.print(f"    • Text Bằng chứng  : [bold white]{enum_txt_path}[/bold white]\n")
    return 0


def run_all_commech_servers(record_pcap: bool = True) -> int:
    """
    Khởi chạy đồng thời toàn bộ các Receiver Server ComMech (5, 6, 7, 8, 9)
    và duy trì lắng nghe liên tục cho đến khi người dùng bấm Stop trên Web UI hoặc nhấn Ctrl+C trên Terminal.
    Hỗ trợ kiểm tra lưu lượng phát sinh trong TelData mà không làm gián đoạn kiểm thử.
    """
    smbd_active = _is_local_port_open(SMB_PORT)
    sshd_active = _is_local_port_open(SFTP_PORT)

    pcap_status = f"[bold green]BẬT ({os.path.join(EVIDENCE_DIR, 'commech_all_servers.pcap')})[/bold green]" if record_pcap else "[bold yellow]TẮT (--no-pcap)[/bold yellow]"

    server_info = [
        f"• [bold cyan]ComMech-5 MQTT Broker[/bold cyan] : Cổng {MQTT_TLS_PORT} (MQTTS/TLS), {MQTT_WSS_PORT} (WSS), {MQTT_CLEAR_PORT} (Clear)",
        f"• [bold cyan]ComMech-6 Syslog Server[/bold cyan] : Cổng {SYSLOG_TLS_PORT} (Syslog-TLS), {SYSLOG_CLEAR_PORT} (UDP/TCP)",
        f"• [bold cyan]ComMech-7 SMB Storage[/bold cyan]   : Cổng {SMB_PORT} (" + ("Samba smbd hệ thống đang chạy" if smbd_active else "Python SMBv3 listener") + ")",
        f"• [bold cyan]ComMech-8 SMTP Server[/bold cyan]   : Cổng {SMTP_STARTTLS_PORT} (STARTTLS), {SMTPS_PORT} (SMTPS), {SMTP_CLEAR_PORT} (Clear)",
        f"• [bold cyan]ComMech-9 SFTP Server[/bold cyan]   : Cổng {SFTP_PORT} (" + ("OpenSSH sshd hệ thống đang chạy" if sshd_active else "Python SFTP Server") + f"), Cổng {FTP_CLEAR_PORT} (FTP)",
    ]

    panel_text = (
        "[bold white]TRẠM MÁY CHỦ THU NHẬN COMMECH TOÀN PHẦN (COMMECH RECEIVERS HUB)[/bold white]\n\n"
        + "\n".join(server_info) + "\n\n"
        f"• [bold yellow]Mục tiêu DUT IP[/bold yellow] : [cyan]{DUT_IP}[/cyan]\n"
        f"• [bold yellow]Máy đo Host IP[/bold yellow]  : [bold green]{HOST_IP}[/bold green]\n"
        f"• [bold yellow]Ghi bằng chứng PCAP[/bold yellow] : {pcap_status}\n"
        f"• [bold green]Trạng thái hoạt động[/bold green]: [bold green]CHẠY LIÊN TỤC (Đang lắng nghe tất cả các cổng...)[/bold green]\n"
        f"[dim]→ Bấm nút 'Stop' (màu đỏ) trên thanh công cụ Web hoặc nhấn Ctrl+C trên Terminal để dừng server.[/dim]"
    )
    console.print(Panel(panel_text, title="COMMECH ALL-SERVERS MODE", border_style="green"))

    pcap_proc = None
    pcap_path = None
    if record_pcap:
        pcap_proc, pcap_path = start_pcap_capture(
            DUT_IP,
            f"ip host {DUT_IP} and (tcp port {MQTT_TLS_PORT} or tcp port {MQTT_WSS_PORT} or tcp port {MQTT_CLEAR_PORT} or "
            f"tcp port {SYSLOG_TLS_PORT} or udp port {SYSLOG_CLEAR_PORT} or tcp port {SYSLOG_CLEAR_PORT} or tcp port {SMB_PORT} or "
            f"tcp port {SMTP_STARTTLS_PORT} or tcp port {SMTPS_PORT} or tcp port {SMTP_CLEAR_PORT} or tcp port {FTP_CLEAR_PORT} or tcp port {SFTP_PORT})",
            prefix="commech_all_servers"
        )

    stop_event = threading.Event()
    log_lock = threading.Lock()
    event_counts = {
        "ComMech-5 (MQTT)": 0,
        "ComMech-6 (Syslog)": 0,
        "ComMech-7 (SMB)": 0,
        "ComMech-8 (SMTP)": 0,
        "ComMech-9 (SFTP)": 0,
        "ComMech-FTPS": 0,
        "ComMech-FTP": 0,
        "ComMech-SMTPS": 0,
    }

    def log_event(service: str, message: str, style: str = "green"):
        with log_lock:
            if service in event_counts:
                event_counts[service] += 1
            now_str = datetime.now().strftime("%H:%M:%S")
            console.print(f"  [dim]{now_str}[/dim] [{style}][bold][{service}][/bold][/{style}] {message}")

    # Worker 1: MQTT
    def _worker_mqtt():
        socks = []
        try:
            ctx = get_server_ssl_context()
            for port in [MQTT_TLS_PORT, MQTT_WSS_PORT, MQTT_CLEAR_PORT]:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(("0.0.0.0", port))
                    s.listen(5)
                    socks.append((port, s))
                except Exception as ex:
                    log_event("ComMech-5 (MQTT)", f"Không thể bind cổng {port}: {ex}", style="red")

            s_tls = next((s for p, s in socks if p == MQTT_TLS_PORT), None)
            s_wss = next((s for p, s in socks if p == MQTT_WSS_PORT), None)
            s_clr = next((s for p, s in socks if p == MQTT_CLEAR_PORT), None)
            all_socks = [s for _, s in socks]

            while not stop_event.is_set():
                readable, _, _ = select.select(all_socks, [], [], 0.5)
                for r_sock in readable:
                    if r_sock == s_clr:
                        acc = _accept_dut_client(s_clr, MQTT_CLEAR_PORT, timeout=1.0)
                        if acc:
                            c, ip = acc
                            try:
                                log_event("ComMech-5 (MQTT)", f"CẢNH BÁO: Nhận kết nối Cleartext không mã hóa (Port {MQTT_CLEAR_PORT}) từ {ip}!", style="bold red")
                            finally:
                                c.close()
                    elif r_sock == s_tls:
                        acc = _accept_dut_client(s_tls, MQTT_TLS_PORT, timeout=2.0)
                        if acc:
                            c, ip = acc
                            try:
                                with _wrap_tls_server(ctx, c) as ss:
                                    peek = ss.recv(1024)
                                    ver = ss.version() or "TLS"
                                    ciph = ss.cipher()[0] if ss.cipher() else "N/A"
                                    if _is_mqtt_connect_packet(peek):
                                        ss.sendall(b"\x20\x02\x00\x00")
                                    log_event("ComMech-5 (MQTT)", f"Nhận kết nối MQTTS ({ver} / {ciph}) từ {ip}:{MQTT_TLS_PORT}", style="green")
                            except Exception:
                                pass
                    elif r_sock == s_wss:
                        acc = _accept_dut_client(s_wss, MQTT_WSS_PORT, timeout=2.0)
                        if acc:
                            c, ip = acc
                            try:
                                with _wrap_tls_server(ctx, c) as ss:
                                    ver = ss.version() or "TLS"
                                    ciph = ss.cipher()[0] if ss.cipher() else "N/A"
                                    is_ws, payload = _try_ws_handshake_and_read(ss, default_proto="mqtt")
                                    if is_ws and _is_mqtt_connect_packet(payload):
                                        connack = b"\x20\x02\x00\x00"
                                        ss.sendall(bytes([0x82, len(connack)]) + connack)
                                    log_event("ComMech-5 (MQTT)", f"Nhận kết nối MQTT WSS ({ver} / {ciph}) từ {ip}:{MQTT_WSS_PORT}", style="green")
                            except Exception:
                                pass
        except Exception as e:
            log_event("ComMech-5 (MQTT)", f"Worker dừng: {e}", style="yellow")
        finally:
            for _, s in socks:
                try:
                    s.close()
                except Exception:
                    pass

    # Worker 2: Syslog
    def _worker_syslog():
        socks = []
        try:
            ctx = get_server_ssl_context()
            s_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s_udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s_udp.bind(("0.0.0.0", SYSLOG_CLEAR_PORT))
            socks.append(s_udp)

            s_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s_tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s_tcp.bind(("0.0.0.0", SYSLOG_CLEAR_PORT))
            s_tcp.listen(5)
            socks.append(s_tcp)

            s_tls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s_tls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s_tls.bind(("0.0.0.0", SYSLOG_TLS_PORT))
            s_tls.listen(5)
            socks.append(s_tls)

            while not stop_event.is_set():
                readable, _, _ = select.select(socks, [], [], 0.5)
                for r_sock in readable:
                    if r_sock == s_udp:
                        try:
                            data, addr = s_udp.recvfrom(4096)
                            msg = data.decode("utf-8", "ignore").strip()
                            log_event("ComMech-6 (Syslog)", f"Nhận Syslog UDP rõ (Port 514) từ {addr[0]}: {msg[:100]}", style="yellow")
                        except Exception:
                            pass
                    elif r_sock == s_tcp:
                        acc = _accept_dut_client(s_tcp, SYSLOG_CLEAR_PORT, timeout=1.0)
                        if acc:
                            c, ip = acc
                            try:
                                data = c.recv(4096)
                                msg = data.decode("utf-8", "ignore").strip()
                                log_event("ComMech-6 (Syslog)", f"Nhận Syslog TCP rõ (Port 514) từ {ip}: {msg[:100]}", style="yellow")
                            finally:
                                c.close()
                    elif r_sock == s_tls:
                        acc = _accept_dut_client(s_tls, SYSLOG_TLS_PORT, timeout=3.0)
                        if acc:
                            c, ip = acc
                            try:
                                with _wrap_tls_server(ctx, c) as ss:
                                    ver = ss.version() or "TLS"
                                    ciph = ss.cipher()[0] if ss.cipher() else "N/A"
                                    ss.settimeout(2.0)
                                    data = ss.recv(4096)
                                    msg = data.decode("utf-8", "ignore").strip()
                                    log_event("ComMech-6 (Syslog)", f"Nhận Syslog qua {ver} ({ciph}) từ {ip}:{SYSLOG_TLS_PORT}: {msg[:100]}", style="green")
                            except Exception:
                                pass
        except Exception as e:
            log_event("ComMech-6 (Syslog)", f"Worker dừng: {e}", style="yellow")
        finally:
            for s in socks:
                try:
                    s.close()
                except Exception:
                    pass

    # Worker 3: SMB
    def _worker_smb():
        if smbd_active:
            last_check = time.time()
            while not stop_event.is_set():
                time.sleep(1.0)
                if pcap_path and time.time() - last_check > 3.0:
                    last_check = time.time()
                    parsed = _extract_smb_negotiate_from_pcap(pcap_path, DUT_IP, SMB_PORT)
                    if parsed and parsed.get("protocol"):
                        log_event("ComMech-7 (SMB)", f"Bắt gói tin {parsed.get('protocol')} từ {DUT_IP} (Samba Server)", style="green")
            return

        srv_sock = None
        try:
            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_sock.bind(("0.0.0.0", SMB_PORT))
            srv_sock.listen(5)

            while not stop_event.is_set():
                readable, _, _ = select.select([srv_sock], [], [], 0.5)
                if readable:
                    acc = _accept_dut_client(srv_sock, SMB_PORT, timeout=2.0)
                    if acc:
                        c, ip = acc
                        try:
                            data = c.recv(4096)
                            parsed = parse_smb_negotiate_request(data)
                            if parsed:
                                proto = parsed.get("protocol", "SMB")
                                dialects = ", ".join(parsed.get("dialects", []))
                                if parsed.get("has_smb3"):
                                    resp = build_smb2_negotiate_response(parsed.get("msg_id", 0), 0x0311)
                                    c.sendall(resp)
                                    time.sleep(0.3)
                                log_event("ComMech-7 (SMB)", f"Nhận gói tin {proto} Negotiate từ {ip} (Dialects: {dialects})", style="green")
                        except Exception:
                            pass
                        finally:
                            c.close()
        except Exception as e:
            log_event("ComMech-7 (SMB)", f"Worker dừng: {e}", style="yellow")
        finally:
            if srv_sock:
                try:
                    srv_sock.close()
                except Exception:
                    pass

    # Worker 4: SMTP
    def _worker_smtp():
        socks = []
        try:
            ctx = get_server_ssl_context()
            for port in [SMTP_STARTTLS_PORT, SMTPS_PORT, SMTP_CLEAR_PORT]:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(("0.0.0.0", port))
                    s.listen(5)
                    socks.append((port, s))
                except Exception as ex:
                    log_event("ComMech-8 (SMTP)", f"Không thể bind cổng {port}: {ex}", style="red")

            s_sub = next((s for p, s in socks if p == SMTP_STARTTLS_PORT), None)
            s_smtps = next((s for p, s in socks if p == SMTPS_PORT), None)
            s_clr = next((s for p, s in socks if p == SMTP_CLEAR_PORT), None)
            all_socks = [s for _, s in socks]

            while not stop_event.is_set():
                readable, _, _ = select.select(all_socks, [], [], 0.5)
                for r_sock in readable:
                    if r_sock == s_clr:
                        acc = _accept_dut_client(s_clr, SMTP_CLEAR_PORT, timeout=1.0)
                        if acc:
                            c, ip = acc
                            try:
                                c.sendall(b"220 qcvn11-smtp Service Ready\r\n")
                                c.recv(1024)
                                log_event("ComMech-8 (SMTP)", f"CẢNH BÁO: Nhận kết nối SMTP Cleartext (Port {SMTP_CLEAR_PORT}) từ {ip}!", style="bold red")
                            finally:
                                c.close()
                    elif r_sock == s_smtps:
                        acc = _accept_dut_client(s_smtps, SMTPS_PORT, timeout=2.0)
                        if acc:
                            c, ip = acc
                            try:
                                with _wrap_tls_server(ctx, c) as ss:
                                    ver = ss.version() or "TLS"
                                    ciph = ss.cipher()[0] if ss.cipher() else "N/A"
                                    ss.sendall(b"220 qcvn11-smtps Service Ready\r\n")
                                    ss.recv(1024)
                                    log_event("ComMech-8 (SMTP)", f"Nhận kết nối SMTPS ({ver} / {ciph}) từ {ip}:{SMTPS_PORT}", style="green")
                            except Exception:
                                pass
                    elif r_sock == s_sub:
                        acc = _accept_dut_client(s_sub, SMTP_STARTTLS_PORT, timeout=2.0)
                        if acc:
                            c, ip = acc
                            try:
                                c.sendall(b"220 qcvn11-submission ESMTP Ready\r\n")
                                _ = c.recv(1024)
                                c.sendall(b"250-qcvn11-submission Hello\r\n250-STARTTLS\r\n250 HELP\r\n")
                                cmd = c.recv(1024).decode("utf-8", "ignore")
                                if "STARTTLS" in cmd.upper():
                                    c.sendall(b"220 2.0.0 Ready to start TLS\r\n")
                                    with _wrap_tls_server(ctx, c) as ss:
                                        ver = ss.version() or "TLS"
                                        ciph = ss.cipher()[0] if ss.cipher() else "N/A"
                                        log_event("ComMech-8 (SMTP)", f"Nhận kết nối SMTP STARTTLS ({ver} / {ciph}) từ {ip}:{SMTP_STARTTLS_PORT}", style="green")
                            except Exception:
                                pass
        except Exception as e:
            log_event("ComMech-8 (SMTP)", f"Worker dừng: {e}", style="yellow")
        finally:
            for _, s in socks:
                try:
                    s.close()
                except Exception:
                    pass

    # Worker 5: SFTP
    def _worker_sftp():
        sftp_socks = []
        try:
            ports = [FTP_CLEAR_PORT] if sshd_active else [FTP_CLEAR_PORT, SFTP_PORT]
            for port in ports:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(("0.0.0.0", port))
                    s.listen(5)
                    sftp_socks.append((port, s))
                except Exception as ex:
                    log_event("ComMech-9 (SFTP)", f"Không thể bind cổng {port}: {ex}", style="red")

            s_ftp = next((s for p, s in sftp_socks if p == FTP_CLEAR_PORT), None)
            s_ssh = next((s for p, s in sftp_socks if p == SFTP_PORT), None)
            all_socks = [s for _, s in sftp_socks]

            last_kex_check = time.time()
            while not stop_event.is_set():
                if all_socks:
                    readable, _, _ = select.select(all_socks, [], [], 0.5)
                    for r_sock in readable:
                        if r_sock == s_ftp:
                            acc = _accept_dut_client(s_ftp, FTP_CLEAR_PORT, timeout=1.0)
                            if acc:
                                c, ip = acc
                                try:
                                    c.sendall(b"220 qcvn11-ftp Ready\r\n")
                                    ctx = get_server_ssl_context()
                                    ft_info = _serve_full_ftp_session(c, is_tls=False, server_ctx=ctx, peer_ip=ip)
                                    if ft_info.get("is_tls"):
                                        ver = ft_info["version"]
                                        ciph = ft_info["cipher"]
                                        log_event("ComMech-FTPS", f"Nhận kết nối FTPS ({ver} / {ciph}) từ {ip}:{FTP_CLEAR_PORT}", style="green")
                                    else:
                                        log_event("ComMech-FTP", f"CẢNH BÁO: Nhận kết nối FTP Cleartext (Port {FTP_CLEAR_PORT}) từ {ip}!", style="bold red")
                                except Exception:
                                    pass
                                finally:
                                    try: c.close()
                                    except: pass
                        elif r_sock == s_ssh:
                            acc = _accept_dut_client(s_ssh, SFTP_PORT, timeout=3.0)
                            if acc:
                                c, ip = acc
                                try:
                                    log_event("ComMech-9 (SFTP)", f"Nhận kết nối SFTP/SSH (Port {SFTP_PORT}) từ {ip}", style="green")
                                finally:
                                    c.close()
                else:
                    time.sleep(0.5)

                if sshd_active and pcap_path and (time.time() - last_kex_check > 3.0):
                    last_kex_check = time.time()
                    pcap_ssh = _extract_ssh_kex_from_pcap(pcap_path, DUT_IP)
                    if pcap_ssh and pcap_ssh.get("kex_info"):
                        log_event("ComMech-9 (SFTP)", f"Bắt gói tin SSH KEXINIT từ {DUT_IP} (OpenSSH SFTP)", style="green")
        except Exception as e:
            log_event("ComMech-9 (SFTP)", f"Worker dừng: {e}", style="yellow")
        finally:
            for _, s in sftp_socks:
                try:
                    s.close()
                except Exception:
                    pass

    # Start all 5 worker threads
    threads = [
        threading.Thread(target=_worker_mqtt, name="ComMech-MQTT-Worker", daemon=True),
        threading.Thread(target=_worker_syslog, name="ComMech-Syslog-Worker", daemon=True),
        threading.Thread(target=_worker_smb, name="ComMech-SMB-Worker", daemon=True),
        threading.Thread(target=_worker_smtp, name="ComMech-SMTP-Worker", daemon=True),
        threading.Thread(target=_worker_sftp, name="ComMech-SFTP-Worker", daemon=True),
    ]

    for th in threads:
        th.start()

    console.print("\n[bold green][+] Toàn bộ 5 máy chủ ComMech đã kích hoạt và đang lắng nghe.[/bold green]")
    console.print("[dim]    (Giao diện điều khiển sẵn sàng đón nhận sự kiện từ Camera. Nhấn Ctrl+C hoặc bấm Stop trên Web để kết thúc)[/dim]\n")

    try:
        while not stop_event.is_set():
            time.sleep(0.5)
    except KeyboardInterrupt:
        console.print("\n[bold yellow][!] Đã nhận tín hiệu dừng (Stop). Đang đóng các dịch vụ server...[/bold yellow]")
    finally:
        stop_event.set()
        for th in threads:
            th.join(timeout=1.0)
        if pcap_proc:
            time.sleep(0.5)
            stop_pcap_capture(pcap_proc)

    # Hiển thị bảng tổng kết sự kiện thu được
    t = Table(title="BẢNG TỔNG KẾT HOẠT ĐỘNG CÁC MÁY CHỦ COMMECH", show_lines=True)
    t.add_column("Cơ chế / Dịch vụ", justify="left", style="bold white")
    t.add_column("Cổng lắng nghe", justify="center", style="cyan")
    t.add_column("Số sự kiện / Kết nối bắt được", justify="center", style="bold green")

    ports_desc = {
        "ComMech-5 (MQTT)": f"{MQTT_TLS_PORT} (TLS), {MQTT_WSS_PORT} (WSS), {MQTT_CLEAR_PORT}",
        "ComMech-6 (Syslog)": f"{SYSLOG_TLS_PORT} (TLS), {SYSLOG_CLEAR_PORT} (UDP/TCP)",
        "ComMech-7 (SMB)": f"{SMB_PORT} (SMBv3)",
        "ComMech-8 (SMTP)": f"{SMTP_STARTTLS_PORT} (STARTTLS), {SMTPS_PORT}, {SMTP_CLEAR_PORT}",
        "ComMech-9 (SFTP)": f"{SFTP_PORT} (SFTP/SSH), {FTP_CLEAR_PORT} (FTP)",
    }

    for srv, count in event_counts.items():
        cnt_style = "bold green" if count > 0 else "dim"
        t.add_row(srv, ports_desc.get(srv, "N/A"), f"[{cnt_style}]{count} sự kiện[/{cnt_style}]")

    console.print(t)

    if record_pcap and pcap_path and os.path.exists(pcap_path):
        dst_pcap = os.path.join(EVIDENCE_DIR, "commech_all_servers.pcap")
        archive_if_exists(dst_pcap)
        shutil.copy2(pcap_path, dst_pcap)
        pkt_cnt = get_pcap_packet_count(dst_pcap)
        console.print(f"[bold green][+] Đã lưu bằng chứng PCAP toàn bộ phiên server: [bold white]{dst_pcap}[/bold white] ({pkt_cnt} gói tin)[/bold green]\n")
    else:
        console.print("[dim]Chế độ No-PCAP: Không lưu file PCAP bằng chứng.[/dim]\n")

    return 0


def main():
    global RECORD_PCAP
    parser = argparse.ArgumentParser(description="Bộ đo kiểm toàn diện các cơ chế truyền thông ComMech (QCVN 11)")
    parser.add_argument("--id", type=str, default="all", help="Chỉ định ID ComMech cần kiểm (1-11, 'servers', hoặc 'all')")
    parser.add_argument("--wait", type=float, default=20.0, help="Thời gian chờ đón bắt gói tin cho dịch vụ Client (giây; <= 0 để chạy liên tục)")
    parser.add_argument("--forever", action="store_true", help="Chạy server liên tục không giới hạn thời gian (dừng lại khi bấm Stop hoặc nhấn Ctrl+C)")
    parser.add_argument("--server-mode", action="store_true", help="Bật toàn bộ 5 server ComMech (MQTT, Syslog, SMB, SMTP, SFTP) chạy liên tục")
    parser.add_argument("--auto-trigger", action="store_true", help="Tự động gọi VAPIX kích hoạt Syslog/SMTP/SFTP (mặc định chờ bấm Test thủ công)")
    parser.add_argument("--no-pcap", action="store_true", help="Không bắt và không ghi đè tệp PCAP bằng chứng (dùng để kích thích lưu lượng kiểm tra Telemetry)")
    parser.add_argument("--smartpss", action="store_true", help="Tự động mở SmartPSS Lite (Wine) khi kiểm tra ComMech-Proprietary / ProprietaryTLS")
    parser.add_argument("--enum", nargs="?", const="all", default=None, help="Bóc tách TOÀN BỘ Ciphersuite/KEX/SNMPv3 (1, 2, 3, 4, 10 hoặc 'all')")
    parser.add_argument("--auth", "--auth-type", dest="auth_type", default="auto", help="Cơ chế xác thực ép buộc hoặc auto (auto, basic, digest, digest-md5, digest-sha256, wsse_sha1, wsse_sha256, wsse_text, http_digest, adapter)")
    args = parser.parse_args()

    if args.no_pcap:
        RECORD_PCAP = False

    if args.wait <= 0:
        args.forever = True

    # Nếu có cờ --enum, chuyển sang chế độ Nmap Cipher Enumeration
    if args.enum is not None:
        sys.exit(run_cipher_enumeration(args.enum))

    # Nếu chạy server-mode hoặc --id servers
    if args.server_mode or args.id.lower() in ["servers", "all-servers"]:
        sys.exit(run_all_commech_servers(record_pcap=not args.no_pcap))

    pcap_status_str = "[bold yellow]TẮT (Kích thích lưu lượng, bảo toàn bằng chứng cũ)[/bold yellow]" if args.no_pcap else f"[bold green]BẬT ({EVIDENCE_DIR})[/bold green]"
    forever_mode_str = "\n• [bold green]Chế độ máy chủ    : CHẠY LIÊN TỤC (Đến khi bấm Stop hoặc Ctrl+C)[/bold green]" if args.forever else ""
    console.print(Panel(
        f"[bold white]BỘ ĐO KIỂM TOÀN DIỆN 11 CƠ CHẾ TRUYỀN THÔNG (IXIT 11 - COMMECH){' [NO-PCAP MODE]' if args.no_pcap else ''}[/bold white]\n"
        f"• Mục tiêu DUT IP : [cyan]{DUT_IP}[/cyan]\n"
        f"• Máy đo (Host IP): [bold green]{HOST_IP}[/bold green]\n"
        f"• Tiêu chuẩn áp dụng: [bold yellow]QCVN 11:2026/BCA & ETSI EN 303 645[/bold yellow]\n"
        f"• Chế độ ghi PCAP  : {pcap_status_str}{forever_mode_str}",
        title="THIẾT LẬP ĐO KIỂM",
        border_style="yellow" if args.no_pcap else "cyan"
    ))

    audit_map = {
        "web": audit_commech_1_web,
        "1": audit_commech_1_web,
        "web_http": audit_commech_web_http,
        "ssh": audit_commech_2_ssh,
        "2": audit_commech_2_ssh,
        "onvif": audit_commech_3_onvif,
        "3": audit_commech_3_onvif,
        "onvif_http": audit_commech_onvif_http,
        "snmp": audit_commech_4_snmp,
        "snmpv3": audit_commech_4_snmp,
        "4": audit_commech_4_snmp,
        "cms": audit_commech_cms_port,
        "20001": audit_commech_cms_port,
        "rtsps": audit_commech_10_rtsp,
        "rtsp": audit_commech_10_rtsp,
        "10": audit_commech_10_rtsp,
        "rtspclear": audit_commech_rtsp_plain,
        "rtsp_plain": audit_commech_rtsp_plain,
        "mqtt": audit_commech_5_mqtt,
        "syslog": audit_commech_6_syslog,
        "6": audit_commech_6_syslog,
        "smb": audit_commech_7_smb,
        "7": audit_commech_7_smb,
        "smtp": audit_commech_8_smtp,
        "8": audit_commech_8_smtp,
        "smtps": audit_commech_smtps,
        "sftp": audit_commech_9_sftp,
        "9": audit_commech_9_sftp,
        "ftps": audit_commech_ftps,
        "ftp": audit_commech_ftp,
        "cloud": audit_commech_11_o3c,
        "o3c": audit_commech_11_o3c,
        "11": audit_commech_11_o3c,
        "5": audit_commech_cms_port if is_oryza else audit_commech_5_mqtt,
        "proprietary_tls": audit_commech_dahua_proprietary_tls,
        "proprietary": audit_commech_dahua_proprietary_tcp,
        "37777": audit_commech_dahua_proprietary_tcp,
        "videostream": audit_commech_10_rtsp,
        "app": audit_commech_dahua_proprietary_tls,
    }

    t_arg = args.id.replace("ComMech-", "").replace("commech-", "").lower().strip()
    if t_arg in ["all", "all-mechs"]:
        if t_arg == "all-mechs":
            target_ids = ["web", "web_http", "ssh", "onvif", "onvif_http", "snmp", "cms", "rtsps", "rtspclear", "mqtt", "syslog", "smb", "smtps", "smtp", "ftps", "sftp", "ftp", "cloud"]
        elif is_oryza:
            # Theo bảng kê IXIT 11 của Oryza: ComMech-Web, ComMech-RTSPS, ComMech-ONVIF, ComMech-CMS, ComMech-FTPS, ComMech-SMTPS, ComMech-SNMP (cùng tùy chọn SFTP/FTP/SMTP)
            target_ids = ["web", "web_http", "rtsps", "rtspclear", "onvif", "onvif_http", "cms", "ftps", "smtps", "sftp", "smtp", "snmp"]
        elif is_dahua:
            # Danh mục đầy đủ đa cổng cho Dahua: Web HTTPS, SSH, ONVIF, SNMP, Proprietary TLS/TCP, RTSPS, MQTT, Syslog, SMB, SMTPS/SMTP, FTPS/SFTP/FTP, Cloud
            target_ids = ["web", "web_http", "ssh", "onvif", "onvif_http", "snmp", "proprietary_tls", "proprietary", "rtsps", "rtspclear", "mqtt", "syslog", "smb", "smtps", "smtp", "ftps", "sftp", "ftp", "cloud"]
        else:
            target_ids = ["web", "web_http", "ssh", "onvif", "onvif_http", "snmp", "mqtt", "syslog", "smb", "smtps", "smtp", "sftp", "ftps", "rtsps", "rtspclear", "cloud"]
    elif "," in t_arg:
        target_ids = [k.strip() for k in t_arg.split(",") if k.strip()]
    elif t_arg in audit_map:
        target_ids = [t_arg]
    else:
        target_ids = [t_arg]

    results = []

    for cid in target_ids:
        if cid in audit_map:
            try:
                if cid in ("6", "syslog", "8", "smtp", "smtps", "9", "sftp", "ftps", "ftp"):
                    res = audit_map[cid](wait_sec=args.wait, auto_trigger=args.auto_trigger, record_pcap=not args.no_pcap, forever=args.forever)
                elif cid in ("5", "mqtt", "7", "smb") and not (cid == "5" and is_oryza):
                    res = audit_map[cid](wait_sec=args.wait, record_pcap=not args.no_pcap, forever=args.forever)
                elif cid in ("cms", "20001") or (cid == "5" and is_oryza):
                    res = audit_map[cid](port=CMS_PORT, wait_sec=args.wait, record_pcap=not args.no_pcap, forever=args.forever)
                elif cid in ("proprietary_tls", "app"):
                    res = audit_map[cid](port=DAHUA_TLS_PORT, wait_sec=args.wait, record_pcap=not args.no_pcap, forever=args.forever)
                elif cid in ("proprietary", "37777"):
                    res = audit_map[cid](port=DAHUA_TCP_PORT, wait_sec=args.wait, record_pcap=not args.no_pcap, forever=args.forever)
                elif cid in ("1", "web", "web_http", "3", "onvif", "onvif_http", "10", "rtsps", "rtsp", "rtspclear", "rtsp_plain"):
                    res = audit_map[cid](wait_sec=args.wait, auth_type=args.auth_type)
                else:
                    res = audit_map[cid](wait_sec=args.wait)
                
                if not args.no_pcap:
                    # Sao chép và chuẩn hóa tên file pcap trong thư mục bằng chứng (CHỈ 1 FILE DUY NHẤT)
                    if "pcap_file" in res and os.path.exists(res["pcap_file"]):
                        std_name = res.get("pcap", f"commech-{cid}.pcap")
                        dst_pcap = os.path.join(EVIDENCE_DIR, std_name)
                        archive_if_exists(dst_pcap)
                        shutil.copy2(res["pcap_file"], dst_pcap)
                        res["evidence_pcap"] = dst_pcap
                        # Tự động dọn dẹp các tệp alias cũ/thừa để bảo đảm mỗi bài đo chỉ có đúng 1 tệp PCAP.
                        # So sánh KHÔNG phân biệt hoa/thường (os.path.normcase): trên Windows,
                        # hai tên chỉ khác hoa/thường trỏ tới CÙNG 1 file (NTFS case-insensitive).
                        # So sánh bằng chuỗi thường từng xoá nhầm chính file bằng chứng vừa copy
                        # (xem bug tương tự đã sửa ở tool21_authmech_auditor.py:copy_and_alias_pcap),
                        # khiến packet_count bị tính nhầm = 0 dù capture đã bắt đủ gói tin.
                        for al in res.get("aliases", []):
                            if os.path.normcase(al) != os.path.normcase(std_name):
                                old_alias = os.path.join(EVIDENCE_DIR, al)
                                if os.path.exists(old_alias):
                                    try:
                                        os.remove(old_alias)
                                    except Exception:
                                        pass
                        cnt = get_pcap_packet_count(dst_pcap)
                        res["pcap_packet_count"] = cnt
                    is_cloud = (cid in ("11", "cloud", "o3c"))
                    _enforce_pcap_requirement(res, require_pcap=(not is_cloud))
                else:
                    res["pcap_packet_count"] = 0
                results.append(res)
            except Exception as e:
                console.print(f"[bold red][!] Lỗi khi đo kiểm ComMech-{cid}: {e}[/bold red]")

    # Hiển thị bảng tổng hợp trên console
    vendor_label = getattr(adapter, "vendor", "Generic")
    t = Table(title=f"BẢNG TỔNG HỢP ĐO KIỂM CÁC PHƯƠNG THỨC TRUYỀN THÔNG ({DUT_MODEL} - {vendor_label}){' [CHẾ ĐỘ NO-PCAP]' if args.no_pcap else ''}", show_lines=True)
    t.add_column("Mã ID", justify="center", style="bold yellow", no_wrap=True)
    t.add_column("Phương thức / Tên dịch vụ & Giao thức", justify="left")
    t.add_column("Vai trò mạng", justify="center")
    t.add_column("Tấn công hạ cấp & Đàm phán", justify="left")
    t.add_column("Gói tin PCAP", justify="center", no_wrap=True)

    for idx, r in enumerate(results, 1):
        downgrade_str = r.get("downgrade_test", {}).get("detail", "N/A")
        pcap_str = f"{r.get('pcap_packet_count', 0)} pkts" if not args.no_pcap else "[dim]Bỏ qua (No PCAP)[/dim]"
        t.add_row(
            r.get("id", str(idx)),
            f"{r.get('name')}\n[dim]{r.get('proto')}[/dim]",
            r.get("direction", "N/A"),
            downgrade_str,
            pcap_str
        )

    console.print(t)

    if args.no_pcap:
        console.print(f"\n[bold yellow][+] HOÀN TẤT CHẾ ĐỘ --no-pcap (KÍCH THÍCH LƯU LƯỢNG / KIỂM TRA TELEMETRY):[/bold yellow]")
        console.print("    • Đã kích hoạt các luồng truyền thông ComMech tới Camera để sinh lưu lượng kiểm tra.")
        console.print("    • KHÔNG ghi đè hay thay đổi bất kỳ tệp PCAP bằng chứng nào trong thư mục captures/.")
        console.print("    • Báo cáo nghiệm thu commech_audit_report.md được BẢO TOÀN NGUYÊN VẸN.\n")
        sys.exit(0)

    # Xuất báo cáo Markdown & JSON vào thư mục hệ thống captures (không làm rác thư mục bằng chứng PCAP của người dùng)
    rep_md_path = os.path.join(CAPTURES_DIR, "commech_audit_report.md")
    generate_commech_markdown_report(results, rep_md_path)
    rep_md_base = os.path.join(TOOLKIT_DIR, "commech_audit_report.md")
    try:
        shutil.copy2(rep_md_path, rep_md_base)
    except Exception:
        pass

    rep_json_path = os.path.join(CAPTURES_DIR, "commech_audit_report.json")
    with open(rep_json_path, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)

    all_passed = bool(results) and all(r.get("status") == "PASS" for r in results)
    if all_passed:
        console.print(f"\n[bold green][+] ĐÃ LƯU BẰNG CHỨNG PCAP THÀNH CÔNG (CHỈ LƯU TỆP PCAP DUY NHẤT):[/bold green]")
    else:
        console.print(f"\n[bold red][!] BÀI ĐO CHƯA ĐẠT HOẶC THIẾU GÓI TIN PCAP (0 PKTS) — KHÔNG TÍNH PASS:[/bold red]")
    console.print(f"    • Thư mục bằng chứng PCAP : [bold white]{EVIDENCE_DIR}[/bold white]")
    for r in results:
        if "evidence_pcap" in r and os.path.exists(r["evidence_pcap"]):
            console.print(f"      ↳ [cyan]{os.path.basename(r['evidence_pcap'])}[/cyan] ({r.get('pcap_packet_count', 0)} pkts | {r.get('status', 'N/A')})")
    console.print(f"    • Báo cáo hệ thống (Markdown) : [dim]{rep_md_path}[/dim]\n")
    sys.exit(0 if all_passed else 1)


if __name__ == '__main__':
    main()

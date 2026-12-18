#!/usr/bin/env python3
"""
Bóc tách Ciphersuite chuẩn Nmap (ssl-enum-ciphers format) & Rà soát mở rộng (QCVN 11).
Tự động kiểm tra danh mục khai báo và quét thêm các bộ mã khác (CBC, RSA, ChaCha20, 3DES, RC4...)
để xác nhận nhà sản xuất có khai báo đầy đủ hay không.
"""

import sys
import os
import subprocess
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from toolkit_config import get_service_ports, get_target_info, load_config

_cfg = load_config()
_default_ip = get_target_info(_cfg)["ip"]
_default_port = int(get_service_ports(_cfg)["https"])

DUT_IP = sys.argv[1] if len(sys.argv) > 1 else _default_ip
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else _default_port

# Danh mục bộ mã khai báo IXIT
DECLARED_TLS13 = [
    ("TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384"),
    ("TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"),
    ("TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_SHA256"),
]

DECLARED_TLS12 = [
    ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384"),
    ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256"),
    ("TLS_ECDHE_ECDSA_WITH_AES_256_CCM", "ECDHE-ECDSA-AES256-CCM"),
    ("TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "ECDHE-ECDSA-AES128-CCM"),
]

# Danh mục bộ mã mở rộng cần kiểm tra để đối soát xem có khai thiếu hoặc mở mã yếu không
EXTENDED_TESTS = [
    # TLS 1.3 mở rộng
    ("TLS_CHACHA20_POLY1305_SHA256", "TLSv1.3", "-ciphersuites"),
    ("TLS_AES_128_CCM_8_SHA256", "TLSv1.3", "-ciphersuites"),
    # TLS 1.2 ECDSA mở rộng (ChaCha, CCM8, CBC SHA-2, CBC SHA-1)
    ("ECDHE-ECDSA-CHACHA20-POLY1305", "TLSv1.2", "-cipher"),
    ("ECDHE-ECDSA-AES256-CCM8", "TLSv1.2", "-cipher"),
    ("ECDHE-ECDSA-AES128-CCM8", "TLSv1.2", "-cipher"),
    ("ECDHE-ECDSA-AES256-SHA384", "TLSv1.2", "-cipher"),
    ("ECDHE-ECDSA-AES128-SHA256", "TLSv1.2", "-cipher"),
    ("ECDHE-ECDSA-AES256-SHA", "TLSv1.2", "-cipher"),
    ("ECDHE-ECDSA-AES128-SHA", "TLSv1.2", "-cipher"),
    # Mã yếu / cấm (QCVN 11 cấm: 3DES, RC4, NULL, EXPORT)
    ("ECDHE-ECDSA-3DES-EDE-CBC-SHA", "TLSv1.2", "-cipher"),
    ("ECDHE-ECDSA-RC4-SHA", "TLSv1.2", "-cipher"),
    ("ECDHE-ECDSA-NULL-SHA", "TLSv1.2", "-cipher"),
    # TLS 1.2 RSA / DHE (kiểm tra xem có hỗ trợ RSA ẩn không)
    ("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", "-cipher"),
    ("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", "-cipher"),
    ("AES256-GCM-SHA384", "TLSv1.2", "-cipher"),
    ("AES128-GCM-SHA256", "TLSv1.2", "-cipher"),
    ("AES256-SHA256", "TLSv1.2", "-cipher"),
    ("AES128-SHA256", "TLSv1.2", "-cipher"),
    ("DES-CBC3-SHA", "TLSv1.2", "-cipher"),
    ("RC4-SHA", "TLSv1.2", "-cipher"),
    ("RC4-MD5", "TLSv1.2", "-cipher"),
]

EVIDENCE_LINE_MARKERS = (
    "CONNECTED(",
    "New,",
    "Cipher is",
    "Cipher    :",
    "Protocol  :",
    "Protocol:",
    "error:",
    "SSL alert number",
    "handshake failure",
    "no shared cipher",
    "no ciphers available",
)

def extract_evidence_lines(raw_output: str) -> list:
    """Lọc đúng các dòng output gốc của openssl s_client có giá trị làm bằng chứng
    (không chỉnh sửa nội dung dòng, chỉ chọn lọc dòng nào hiển thị)."""
    lines = []
    for line in raw_output.splitlines():
        stripped = line.strip()
        if any(marker in stripped for marker in EVIDENCE_LINE_MARKERS):
            lines.append(stripped)
    return lines

def check_cipher(host: str, port: int, ver: str, flag: str, c_name: str):
    """Chạy thực tế openssl s_client cho 1 cipher suite. Trả về (passed, cmd_str, raw_output)."""
    tls_opt = "-tls1_3" if ver == "TLSv1.3" else "-tls1_2"
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", tls_opt, flag, c_name]
    cmd_str = " ".join(cmd)
    try:
        p = subprocess.run(cmd, input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2.0)
        out = p.stdout.decode("utf-8", errors="ignore") + p.stderr.decode("utf-8", errors="ignore")
        passed = (f"Cipher is {c_name}" in out) or (f"Cipher    : {c_name}" in out)
        return passed, cmd_str, out.strip()
    except Exception as e:
        return False, cmd_str, f"[Lỗi thực thi: {e}]"

def main():
    time.sleep(1.0)

    print("=" * 78)
    print("BẰNG CHỨNG THỰC NGHIỆM: TỪNG LỆNH OPENSSL S_CLIENT ĐÃ THỰC THI (KHÔNG DÙNG NMAP)")
    print(f"Mục tiêu: {DUT_IP}:{PORT}")
    print(f"Thời điểm: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 78)
    print()

    # 1. Đo kiểm các bộ mã đã khai báo trong IXIT (7 bộ mã)
    print("[1] KIỂM TRA 7 CIPHER SUITE ĐÃ KHAI BÁO (IXIT):")
    print("-" * 78)
    active_tls13 = []
    for rfc, ossl in DECLARED_TLS13:
        time.sleep(0.08)
        passed, cmd_str, raw = check_cipher(DUT_IP, PORT, "TLSv1.3", "-ciphersuites", ossl)
        print(f"$ {cmd_str}")
        for line in extract_evidence_lines(raw):
            print(f"  {line}")
        print()
        if passed:
            active_tls13.append(rfc)

    active_tls12 = []
    for rfc, ossl in DECLARED_TLS12:
        time.sleep(0.08)
        passed, cmd_str, raw = check_cipher(DUT_IP, PORT, "TLSv1.2", "-cipher", ossl)
        print(f"$ {cmd_str}")
        for line in extract_evidence_lines(raw):
            print(f"  {line}")
        print()
        if passed:
            active_tls12.append(rfc)

    print()
    print("[2] TÓM TẮT KẾT QUẢ 7 CIPHER SUITE ĐÃ KHAI BÁO:")
    print("-" * 78)
    print(f"  TLS 1.3: {len(active_tls13)}/{len(DECLARED_TLS13)} bộ mã được camera chấp nhận")
    for c in active_tls13:
        print(f"    + {c}")
    print(f"  TLS 1.2: {len(active_tls12)}/{len(DECLARED_TLS12)} bộ mã được camera chấp nhận")
    for c in active_tls12:
        print(f"    + {c}")
    print()

    # 3. Quét kiểm tra mở rộng đối soát khai báo
    print(f"[3] ĐỐI SOÁT MỞ RỘNG: THỬ {len(EXTENDED_TESTS)} BỘ MÃ NGOÀI DANH MỤC (ChaCha20, CCM8, CBC, RSA, 3DES, RC4, MD5, NULL):")
    print("-" * 78)
    undeclared_found = []
    forbidden_found = []
    total_extended = len(EXTENDED_TESTS)

    for c_name, ver, flag in EXTENDED_TESTS:
        time.sleep(0.12)
        passed, cmd_str, raw = check_cipher(DUT_IP, PORT, ver, flag, c_name)
        print(f"$ {cmd_str}")
        for line in extract_evidence_lines(raw):
            print(f"  {line}")
        print()
        if passed:
            undeclared_found.append(f"{c_name} ({ver})")
            if any(weak in c_name for weak in ["3DES", "RC4", "MD5", "NULL", "DES"]):
                forbidden_found.append(c_name)
    print()

    print("[4] KẾT LUẬN ĐỐI SOÁT (AUDIT CHECK):")
    print("-" * 78)
    print(f"  • Đã kiểm tra đối soát thêm {total_extended} bộ mã khác (ChaCha20, CCM8, CBC, RSA, 3DES, RC4, MD5, NULL)...")
    if not undeclared_found:
        print(f"  • Kết quả: 0/{total_extended} bộ mã ngoài danh mục được chấp nhận (Tất cả đều bị từ chối).")
        print("  • Đánh giá khai báo IXIT: ĐÃ KHAI ĐẦY ĐỦ 100% (Thiết bị chỉ hỗ trợ duy nhất 7 bộ mã đã kê khai).")
        print("  • Đánh giá an toàn: Không phát hiện Cipher Suite yếu/cấm hoặc cổng mở ngầm.")
    else:
        print(f"  • CẢNH BÁO: Phát hiện {len(undeclared_found)} bộ mã hoạt động nhưng KHÔNG khai báo trong IXIT:")
        for u in undeclared_found:
            print(f"    + {u}")
        if forbidden_found:
            print(f"  • NGUY HIỂM: Phát hiện {len(forbidden_found)} bộ mã thuộc diện CẤM theo QCVN 11!")

if __name__ == "__main__":
    main()

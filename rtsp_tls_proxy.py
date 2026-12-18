#!/usr/bin/env python3
"""Minimal local RTSP proxy: serves plain rtsp://127.0.0.1:<port> to VLC,
forwards over TLS (raw RTSPS or RTSP-over-HTTPS tunnel on 443) with Digest auth."""
import base64
import hashlib
import os
import re
import socket
import ssl
import sys
import threading


def _digest_header(user: str, pw: str, method: str, uri: str, www_auth: str) -> str:
    is_sha256 = "sha-256" in www_auth.lower()
    h = hashlib.sha256 if is_sha256 else hashlib.md5
    alg = "SHA-256" if is_sha256 else "MD5"
    realm = (re.search(r'realm="([^"]*)"', www_auth) or [None, "IP Camera"])[1]
    nonce = (re.search(r'nonce="([^"]*)"', www_auth) or [None, ""])[1]
    qop_m = re.search(r'qop="([^"]*)"', www_auth)
    ha1 = h(f"{user}:{realm}:{pw}".encode()).hexdigest()
    ha2 = h(f"{method}:{uri}".encode()).hexdigest()
    if qop_m and "auth" in qop_m.group(1):
        cn = os.urandom(8).hex()
        nc = "00000001"
        resp = h(f"{ha1}:{nonce}:{nc}:{cn}:auth:{ha2}".encode()).hexdigest()
        return f'Digest username="{user}", realm="{realm}", nonce="{nonce}", uri="{uri}", qop=auth, nc={nc}, cnonce="{cn}", response="{resp}", algorithm={alg}'
    resp = h(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
    return f'Digest username="{user}", realm="{realm}", nonce="{nonce}", uri="{uri}", response="{resp}", algorithm={alg}'


def _open_upstream(ip: str, port: int, path: str):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if port == 443:
        cookie = "tun_" + os.urandom(6).hex()
        s_get = ctx.wrap_socket(socket.create_connection((ip, port), timeout=5), server_hostname=ip)
        s_get.sendall(f"GET {path} HTTP/1.0\r\nHost: {ip}\r\nx-sessioncookie: {cookie}\r\nAccept: application/x-rtsp-tunnelled\r\nPragma: no-cache\r\nCache-Control: no-cache\r\n\r\n".encode())
        s_get.recv(2048)
        s_post = ctx.wrap_socket(socket.create_connection((ip, port), timeout=5), server_hostname=ip)
        s_post.sendall(f"POST {path} HTTP/1.0\r\nHost: {ip}\r\nx-sessioncookie: {cookie}\r\nContent-Type: application/x-rtsp-tunnelled\r\nPragma: no-cache\r\nCache-Control: no-cache\r\nContent-Length: 32767\r\n\r\n".encode())
        return s_get, s_post, True
    s = ctx.wrap_socket(socket.create_connection((ip, port), timeout=5), server_hostname=ip)
    return s, s, False


def _handle(client: socket.socket, ip: str, port: int, path: str, user: str, pw: str, local_port: int):
    s_get, s_post, is_tunnel = _open_upstream(ip, port, path)
    auth_challenge = [""]
    streaming = [False]
    last_req = [b""]

    def send_up(raw_req: bytes):
        s_post.sendall(base64.b64encode(raw_req) if is_tunnel else raw_req)

    def _sign_req(raw_req: bytes, www_auth: str) -> bytes:
        first_line = raw_req.split(b"\r\n", 1)[0].decode("latin1").split()
        if len(first_line) >= 2:
            hdr = _digest_header(user, pw, first_line[0], first_line[1], www_auth)
            return raw_req.replace(b"\r\n\r\n", f"\r\nAuthorization: {hdr}\r\n\r\n".encode(), 1)
        return raw_req

    def up_to_client():
        try:
            while True:
                data = s_get.recv(65536)
                if not data:
                    break
                if not streaming[0] and b"401 Unauthorized" in data:
                    m = re.search(rb"WWW-Authenticate:\s*([^\r\n]+)", data)
                    if m and last_req[0]:
                        auth_challenge[0] = m.group(1).decode("latin1")
                        send_up(_sign_req(last_req[0], auth_challenge[0]))
                        continue
                if b"RTP/AVP" in data or data.startswith(b"$"):
                    streaming[0] = True
                local_ref = f"rtsp://127.0.0.1:{local_port}".encode()
                data = data.replace(f"rtsps://{ip}:{port}".encode(), local_ref)
                data = data.replace(f"rtsp://{ip}:{port}".encode(), local_ref)
                client.sendall(data)
        except Exception:
            pass
        finally:
            for x in (client, s_get, s_post):
                try:
                    x.close()
                except Exception:
                    pass

    threading.Thread(target=up_to_client, daemon=True).start()
    try:
        while True:
            req = client.recv(65536)
            if not req:
                break
            req = req.replace(f"rtsp://127.0.0.1:{local_port}".encode(), f"rtsps://{ip}:{port}".encode())
            if auth_challenge[0] and b"Authorization:" not in req and req.startswith((b"OPTIONS", b"DESCRIBE", b"SETUP", b"PLAY", b"TEARDOWN")):
                req = _sign_req(req, auth_challenge[0])
            last_req[0] = req
            send_up(req)
    except Exception:
        pass


def main():
    local_port, ip, port, user, pw, path = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6]
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", local_port))
    srv.listen(4)
    srv.settimeout(30)
    try:
        c, _ = srv.accept()
        _handle(c, ip, port, path, user, pw, local_port)
    except Exception:
        pass
    finally:
        srv.close()


if __name__ == "__main__":
    main()

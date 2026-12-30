#!/usr/bin/env python3
"""
RTMP protocol helpers (handshake, chunk stream, AMF0) shared by the receiver
daemon and the standalone RTMP receiver tool.

Minimal server-side implementation: enough to complete the handshake, accept
a camera's `connect` / `createStream` / `publish` invoke sequence, and read
back what app/stream key/codec it is pushing. Not a general RTMP server.
"""

import os
import socket
import struct
import time
from typing import Any, Dict, List, Optional, Tuple

HANDSHAKE_SIZE = 1536


# ----------------------------- AMF0 -----------------------------

def amf0_encode_number(val: float) -> bytes:
    return b"\x00" + struct.pack(">d", float(val))


def amf0_encode_boolean(val: bool) -> bytes:
    return b"\x01" + (b"\x01" if val else b"\x00")


def amf0_encode_string(val: str) -> bytes:
    data = val.encode("utf-8")
    return b"\x02" + struct.pack(">H", len(data)) + data


def amf0_encode_null() -> bytes:
    return b"\x05"


def amf0_encode_object(props: Dict[str, Any]) -> bytes:
    out = bytearray(b"\x03")
    for k, v in props.items():
        kb = k.encode("utf-8")
        out += struct.pack(">H", len(kb)) + kb
        out += amf0_encode_value(v)
    out += b"\x00\x00\x09"
    return bytes(out)


def amf0_encode_value(val: Any) -> bytes:
    if isinstance(val, bool):
        return amf0_encode_boolean(val)
    if isinstance(val, (int, float)):
        return amf0_encode_number(val)
    if isinstance(val, str):
        return amf0_encode_string(val)
    if isinstance(val, dict):
        return amf0_encode_object(val)
    if val is None:
        return amf0_encode_null()
    return amf0_encode_null()


def amf0_decode_value(buf: bytes, pos: int) -> Tuple[Any, int]:
    if pos >= len(buf):
        return None, pos
    marker = buf[pos]
    pos += 1
    if marker == 0x00:  # Number
        val = struct.unpack(">d", buf[pos:pos + 8])[0]
        return val, pos + 8
    if marker == 0x01:  # Boolean
        return bool(buf[pos]), pos + 1
    if marker == 0x02:  # String
        ln = struct.unpack(">H", buf[pos:pos + 2])[0]
        pos += 2
        return buf[pos:pos + ln].decode("utf-8", errors="ignore"), pos + ln
    if marker == 0x03:  # Object
        obj = {}
        while pos < len(buf):
            ln = struct.unpack(">H", buf[pos:pos + 2])[0]
            pos += 2
            if ln == 0 and pos < len(buf) and buf[pos] == 0x09:
                pos += 1
                break
            key = buf[pos:pos + ln].decode("utf-8", errors="ignore")
            pos += ln
            val, pos = amf0_decode_value(buf, pos)
            obj[key] = val
        return obj, pos
    if marker == 0x05:  # Null
        return None, pos
    if marker == 0x06:  # Undefined
        return None, pos
    if marker == 0x08:  # ECMA array
        count = struct.unpack(">I", buf[pos:pos + 4])[0]
        pos += 4
        obj = {}
        while pos < len(buf):
            ln = struct.unpack(">H", buf[pos:pos + 2])[0]
            pos += 2
            if ln == 0 and pos < len(buf) and buf[pos] == 0x09:
                pos += 1
                break
            key = buf[pos:pos + ln].decode("utf-8", errors="ignore")
            pos += ln
            val, pos = amf0_decode_value(buf, pos)
            obj[key] = val
        return obj, pos
    if marker == 0x0A:  # Strict array
        count = struct.unpack(">I", buf[pos:pos + 4])[0]
        pos += 4
        items = []
        for _ in range(count):
            val, pos = amf0_decode_value(buf, pos)
            items.append(val)
        return items, pos
    if marker == 0x0C:  # Long string
        ln = struct.unpack(">I", buf[pos:pos + 4])[0]
        pos += 4
        return buf[pos:pos + ln].decode("utf-8", errors="ignore"), pos + ln
    # Unknown marker: bail out
    return None, len(buf)


def amf0_decode_all(buf: bytes) -> List[Any]:
    out = []
    pos = 0
    while pos < len(buf):
        val, new_pos = amf0_decode_value(buf, pos)
        if new_pos <= pos:
            break
        pos = new_pos
        out.append(val)
    return out


# ----------------------------- Handshake -----------------------------

def do_server_handshake(sock: socket.socket, timeout: float = 10.0) -> bool:
    """Perform the RTMP server-side handshake (C0/C1 -> S0/S1/S2 -> C2)."""
    sock.settimeout(timeout)
    c0 = _recv_exact(sock, 1)
    if not c0:
        return False
    c1 = _recv_exact(sock, HANDSHAKE_SIZE)
    if c1 is None:
        return False

    s0 = b"\x03"
    s1 = struct.pack(">II", 0, 0) + os.urandom(HANDSHAKE_SIZE - 8)
    s2 = c1  # echo client's C1 back as S2 (uncompressed/simple handshake)
    sock.sendall(s0 + s1 + s2)

    c2 = _recv_exact(sock, HANDSHAKE_SIZE)
    return c2 is not None


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    buf = b""
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except socket.timeout:
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


# ----------------------------- Chunk stream -----------------------------

class RTMPChunkReader:
    """Reassembles RTMP chunks (fmt 0-3) into complete messages."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.chunk_size = 128
        self._streams: Dict[int, Dict[str, Any]] = {}

    def _recv(self, n: int) -> bytes:
        data = _recv_exact(self.sock, n)
        if data is None:
            raise ConnectionError("RTMP peer closed connection")
        return data

    def read_message(self) -> Tuple[int, int, int, bytes]:
        """Return (csid, type_id, msg_stream_id, payload) for the next full message."""
        while True:
            first = self._recv(1)[0]
            fmt = (first & 0xC0) >> 6
            csid = first & 0x3F
            if csid == 0:
                csid = 64 + self._recv(1)[0]
            elif csid == 1:
                b2 = self._recv(2)
                csid = 64 + b2[0] + (b2[1] * 256)

            st = self._streams.setdefault(csid, {
                "timestamp": 0, "length": 0, "type_id": 0, "stream_id": 0, "buf": b""
            })

            if fmt == 0:
                hdr = self._recv(11)
                ts = int.from_bytes(hdr[0:3], "big")
                length = int.from_bytes(hdr[3:6], "big")
                type_id = hdr[6]
                stream_id = struct.unpack("<I", hdr[7:11])[0]
                if ts == 0xFFFFFF:
                    ts = struct.unpack(">I", self._recv(4))[0]
                st.update({"timestamp": ts, "length": length, "type_id": type_id,
                           "stream_id": stream_id, "buf": b""})
            elif fmt == 1:
                hdr = self._recv(7)
                delta = int.from_bytes(hdr[0:3], "big")
                length = int.from_bytes(hdr[3:6], "big")
                type_id = hdr[6]
                if delta == 0xFFFFFF:
                    delta = struct.unpack(">I", self._recv(4))[0]
                st["timestamp"] += delta
                st["length"] = length
                st["type_id"] = type_id
                st["buf"] = b""
            elif fmt == 2:
                hdr = self._recv(3)
                delta = int.from_bytes(hdr[0:3], "big")
                if delta == 0xFFFFFF:
                    delta = struct.unpack(">I", self._recv(4))[0]
                st["timestamp"] += delta
                st["buf"] = b""
            else:  # fmt == 3: continuation or repeat of previous header
                if not st["buf"]:
                    # Continuation header carries no extended timestamp handling here;
                    # acceptable for our narrow use (connect/createStream/publish).
                    pass

            remaining = st["length"] - len(st["buf"])
            to_read = min(remaining, self.chunk_size)
            if to_read > 0:
                st["buf"] += self._recv(to_read)

            if len(st["buf"]) >= st["length"]:
                payload = st["buf"]
                type_id = st["type_id"]
                stream_id = st["stream_id"]
                st["buf"] = b""
                if type_id == 1 and len(payload) >= 4:  # Set Chunk Size
                    self.chunk_size = struct.unpack(">I", payload[:4])[0] or self.chunk_size
                return csid, type_id, stream_id, payload


def send_chunk_message(sock: socket.socket, csid: int, type_id: int, stream_id: int,
                        payload: bytes, chunk_size: int = 128) -> None:
    out = bytearray()
    out.append(csid & 0x3F)  # fmt=0, csid<64
    out += struct.pack(">I", 0)[1:]  # timestamp (3 bytes)
    out += struct.pack(">I", len(payload))[1:]  # length (3 bytes)
    out.append(type_id)
    out += struct.pack("<I", stream_id)

    pos = 0
    first = True
    while pos < len(payload) or (not payload and first):
        if not first:
            out.append(0xC0 | (csid & 0x3F))  # fmt=3
        take = payload[pos:pos + chunk_size]
        out += take
        pos += len(take)
        first = False
        if not take:
            break
    sock.sendall(bytes(out))


def send_window_ack_size(sock: socket.socket, size: int = 2500000) -> None:
    send_chunk_message(sock, 2, 5, 0, struct.pack(">I", size))


def send_set_peer_bandwidth(sock: socket.socket, size: int = 2500000, limit_type: int = 2) -> None:
    send_chunk_message(sock, 2, 6, 0, struct.pack(">I", size) + bytes([limit_type]))


def send_set_chunk_size(sock: socket.socket, size: int = 4096) -> None:
    send_chunk_message(sock, 2, 1, 0, struct.pack(">I", size))


def send_amf0_command(sock: socket.socket, csid: int, stream_id: int, values: List[Any]) -> None:
    payload = b"".join(amf0_encode_value(v) for v in values)
    send_chunk_message(sock, csid, 20, stream_id, payload)


def send_connect_result(sock: socket.socket, transaction_id: float) -> None:
    send_amf0_command(sock, 3, 0, [
        "_result",
        transaction_id,
        {"fmsVer": "FMS/3,5,7,7009", "capabilities": 31},
        {"level": "status", "code": "NetConnection.Connect.Success",
         "description": "Connection succeeded.", "objectEncoding": 0},
    ])


def send_create_stream_result(sock: socket.socket, transaction_id: float, stream_id: float = 1.0) -> None:
    send_amf0_command(sock, 3, 0, ["_result", transaction_id, None, stream_id])


def send_publish_start(sock: socket.socket, stream_id: int) -> None:
    send_amf0_command(sock, 4, stream_id, [
        "onStatus",
        0.0,
        None,
        {"level": "status", "code": "NetStream.Publish.Start", "description": "Start publishing"},
    ])

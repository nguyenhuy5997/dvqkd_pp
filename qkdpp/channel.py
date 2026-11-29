"""
Kenh co dien co xac thuc (Bai 9) tren TCP.

Khung tin:  [u32 do dai payload][payload][tag 16 byte]
payload  :  [u32 do dai header][header JSON][cac blob nhi phan noi tiep]
header   :  type, from, seq, block, meta (so lieu nho), blobs (ten + do dai)

Xac thuc Wegman-Carter:  tag = (polyhash_r(payload) + s) mod p
  r : khoa hash bi mat, dung lai duoc, lay tu khoa ban dau
  s : 16 byte khoa bi mat MOI cho moi tin, lay tu kho theo chieu (A->B hoac B->A), khong bao gio dung lai
Moi chieu co kho rieng nen hai ben luon tieu thu khoa dong bo, ke ca khi tin hai chieu xen ke tuy y.
Tag duoc kiem tra TRUOC khi giai ma JSON.
"""
import hmac
import json
import socket
import struct
import time
from collections import defaultdict

from .crypto import P127, TAG_BYTES, polyhash


class AuthError(Exception):
    pass


class AuthState:
    def __init__(self, seed: bytes):
        self.r = int.from_bytes(seed[:16], "little") % P127 or 1
        half = (len(seed) - 16) // 2
        self.pool = {"A2B": bytearray(seed[16:16 + half]), "B2A": bytearray(seed[16 + half:16 + 2 * half])}
        self.ptr = {"A2B": 0, "B2A": 0}
        self.used_total = {"A2B": 0, "B2A": 0}

    def take(self, direction: str) -> int:
        p = self.ptr[direction]
        buf = self.pool[direction]
        if p + TAG_BYTES > len(buf):
            raise AuthError(f"het khoa xac thuc chieu {direction}: can nap lai khoa ban dau")
        s = bytes(buf[p:p + TAG_BYTES])
        buf[p:p + TAG_BYTES] = b"\0" * TAG_BYTES     # xoa khoa da dung
        self.ptr[direction] = p + TAG_BYTES
        self.used_total[direction] += TAG_BYTES
        return int.from_bytes(s, "little") % P127

    def remaining(self, direction):
        return len(self.pool[direction]) - self.ptr[direction]

    def refill(self, direction, data: bytes):
        self.pool[direction] += data


class Channel:
    def __init__(self, sock: socket.socket, me: str, auth: AuthState):
        assert me in ("A", "B")
        self.sock, self.me, self.auth = sock, me, auth
        self.tx_dir = "A2B" if me == "A" else "B2A"
        self.rx_dir = "B2A" if me == "A" else "A2B"
        self.seq_tx = 0
        self.seq_rx = 0
        self.stats = defaultdict(lambda: {"msgs": 0, "bytes": 0})   # theo loai tin, ca hai chieu
        self.wait_s = 0.0
        self.trace = None        # file JSONL (tuy chon): ghi moi tin gui/nhan va ghi chu xu ly

    # ---------- trace (chi de quan sat, khong anh huong giao thuc) ----------
    def _log(self, ev: dict):
        if self.trace is not None:
            ev = {"t": time.time(), "side": self.me, **ev}
            self.trace.write(json.dumps(ev, default=_jsonable, ensure_ascii=False) + "\n")
            self.trace.flush()

    def note(self, block: int, step: str, text: str, **data):
        """Ghi chu buoc xu ly noi bo cua ben nay vao trace."""
        self._log({"kind": "note", "block": block, "step": step, "text": text, "data": data})

    def _log_msg(self, kind, header, blobs, frame_len, key_ptr, tag):
        self._log({"kind": kind, "type": header["type"], "seq": header["seq"], "block": header["block"],
                   "meta": header["meta"], "frame_bytes": frame_len, "auth_key_offset": key_ptr,
                   "tag": f"{tag:032x}",
                   "blobs": {k: {"bytes": len(v), "head_hex": v[:12].hex()} for k, v in blobs.items()}})

    # ---------- gui ----------
    def send(self, mtype: str, block: int, meta=None, blobs=None):
        blobs = blobs or {}
        header = {"type": mtype, "from": self.me, "seq": self.seq_tx, "block": block,
                  "meta": meta or {}, "blobs": [[k, len(v)] for k, v in blobs.items()]}
        hj = json.dumps(header, separators=(",", ":")).encode()
        payload = struct.pack("<I", len(hj)) + hj + b"".join(blobs.values())
        key_ptr = self.auth.ptr[self.tx_dir]
        tag = (polyhash(self.auth.r, payload) + self.auth.take(self.tx_dir)) % P127
        frame = struct.pack("<I", len(payload)) + payload + tag.to_bytes(TAG_BYTES, "little")
        self.sock.sendall(frame)
        self.seq_tx += 1
        self.stats[mtype]["msgs"] += 1
        self.stats[mtype]["bytes"] += len(frame)
        self._log_msg("send", header, blobs, len(frame), key_ptr, tag)

    # ---------- nhan ----------
    def _read(self, n):
        out = bytearray()
        while len(out) < n:
            chunk = self.sock.recv(min(1 << 20, n - len(out)))
            if not chunk:
                raise ConnectionError("doi phuong dong ket noi")
            out += chunk
        return bytes(out)

    def recv(self, expect=None):
        t0 = time.perf_counter()
        (plen,) = struct.unpack("<I", self._read(4))
        payload = self._read(plen)
        tag = int.from_bytes(self._read(TAG_BYTES), "little")
        self.wait_s += time.perf_counter() - t0
        key_ptr = self.auth.ptr[self.rx_dir]
        want = (polyhash(self.auth.r, payload) + self.auth.take(self.rx_dir)) % P127
        if not hmac.compare_digest(want.to_bytes(TAG_BYTES, "little"), tag.to_bytes(TAG_BYTES, "little")):
            raise AuthError("tag xac thuc sai: tin bi sua hoac gia mao")
        (hlen,) = struct.unpack("<I", payload[:4])
        header = json.loads(payload[4:4 + hlen])
        if header["seq"] != self.seq_rx or header["from"] == self.me:
            raise AuthError("sai so thu tu tin (lap lai hoac mat tin)")
        self.seq_rx += 1
        blobs, off = {}, 4 + hlen
        for name, ln in header["blobs"]:
            blobs[name] = payload[off:off + ln]
            off += ln
        if expect is not None and header["type"] != expect:
            raise RuntimeError(f"cho tin {expect} nhung nhan {header['type']}")
        self.stats[header["type"]]["msgs"] += 1
        self.stats[header["type"]]["bytes"] += 4 + plen + TAG_BYTES
        self._log_msg("recv", header, blobs, 4 + plen + TAG_BYTES, key_ptr, tag)
        return header["meta"], blobs


def _jsonable(o):
    """Cho phep ghi so/mang numpy vao trace."""
    if hasattr(o, "tolist"):
        return o.tolist()
    return str(o)

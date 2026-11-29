"""Phan dung chung cho Alice va Bob: cau hinh, dem theo cuong do, do thoi gian, nap lai khoa xac thuc."""
import json
import time
import zlib

import numpy as np

from .crypto import TAG_BYTES


def load_protocol(path="config.json"):
    return json.load(open(path))["protocol"]


def counts(intensity, mask=None):
    """So phan tu moi cuong do k = 0, 1, 2 (tuy chon chi dem nhung vi tri mask = True)."""
    if mask is not None:
        intensity = intensity[mask]
    return np.bincount(intensity, minlength=3)[:3].astype(int).tolist()


def zpack(arr: np.ndarray) -> bytes:
    return zlib.compress(arr.tobytes(), 6)


def zunpack(buf: bytes, dtype) -> np.ndarray:
    return np.frombuffer(zlib.decompress(buf), dtype=dtype)


VERIFY_TAG_BITS = TAG_BYTES * 8


class Timer:
    def __init__(self):
        self.t = {}
        self._name, self._t0 = None, None

    def start(self, name):
        self.stop()
        self._name, self._t0 = name, time.perf_counter()

    def stop(self):
        if self._name:
            self.t[self._name] = self.t.get(self._name, 0) + time.perf_counter() - self._t0
            self._name = None


def refill_auth(auth, used_before, key_bits):
    """Nap lai kho khoa xac thuc bang dung so byte da tieu thu trong khoi nay (moi chieu).
    Hai ben goi voi cung du lieu nen ket qua giong het. Tra ve (so byte da nap, phan khoa con lai cho ung dung)."""
    key_bytes = np.packbits(key_bits[: len(key_bits) // 8 * 8]).tobytes()
    pos, refilled = 0, {}
    for d in ("A2B", "B2A"):
        need = auth.used_total[d] - used_before[d]
        take = key_bytes[pos:pos + need]
        auth.refill(d, take)
        refilled[d] = len(take)
        pos += len(take)
    return refilled, key_bytes[pos:]


def bits_str(arr, n=32) -> str:
    """Chuoi xem truoc n phan tu dau cua mang bit/so nho (dung cho trace)."""
    a = np.asarray(arr)[:n].tolist()
    s = "".join(str(int(v)) for v in a) if all(0 <= int(v) <= 9 for v in a) else " ".join(map(str, a))
    return s + ("..." if len(arr) > n else "")

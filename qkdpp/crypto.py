"""
Cac ham bam (hash) pho quat dung trong hau xu ly.

polyhash  : hash da thuc tren truong nguyen to GF(p), p = 2^127 - 1.
            Dung cho xac minh loi (Bai 7, seed cong khai) va xac thuc Wegman-Carter (Bai 9, khoa bi mat).
            Giao trinh minh hoa bang GF(2^64); o day dung GF(2^127-1) vi Python nhan so nguyen lon rat nhanh,
            con nhan khong nho (carry-less) bang Python thuan thi cham. Tinh chat giong nhau:
            hai thong diep khac nhau va cham voi xac suat <= (L+1)/p, L = so tu 64 bit.
toeplitz_hash : khuech dai bao mat (Bai 8), nhan ma tran Toeplitz qua FFT.
"""
import numpy as np

P127 = (1 << 127) - 1
TAG_BYTES = 16


def polyhash(key: int, data: bytes) -> int:
    """h_key(M) = sum c_i * key^(L+2-i)  (mod p), voi c_i la cac tu 64 bit, tu cuoi cung la do dai M."""
    if not 0 < key < P127:
        raise ValueError("khoa hash phai nam trong [1, p)")
    n = len(data)
    if n % 8:
        data = data + b"\0" * (8 - n % 8)
    t = 0
    for w in np.frombuffer(data, dtype="<u8").tolist():
        t = ((t + w) * key) % P127
    return ((t + n) * key) % P127      # tron do dai vao: chuoi dem 0 khac do dai khong va cham


def collision_bound(n_bytes: int) -> float:
    return ((n_bytes + 7) // 8 + 1) / P127


def toeplitz_hash(seed_bits: np.ndarray, x: np.ndarray, ell: int) -> np.ndarray:
    """k = T x (mod 2), T[i, j] = seed[i - j + n - 1], T kich thuoc ell x n, seed dai n + ell - 1.

    Tuong duong: k_i = (seed * x)[i + n - 1]  (tich chap). Tinh tich chap bang FFT so thuc
    roi lam tron; kiem tra sai so lam tron de chac ket qua la so nguyen dung.
    """
    n = len(x)
    if len(seed_bits) != n + ell - 1:
        raise ValueError("seed Toeplitz phai dai n + ell - 1")
    size = 1 << int(np.ceil(np.log2(len(seed_bits) + n - 1)))
    conv = np.fft.irfft(np.fft.rfft(seed_bits.astype(np.float64), size) *
                        np.fft.rfft(x.astype(np.float64), size), size)[n - 1:n - 1 + ell]
    r = np.rint(conv)
    err = float(np.max(np.abs(conv - r))) if ell else 0.0
    if err > 0.25:
        raise ArithmeticError(f"sai so FFT qua lon ({err}), khong tin duoc ket qua")
    return (r.astype(np.int64) & 1).astype(np.uint8)


def toeplitz_hash_direct(seed_bits, x, ell):
    """Ban tinh truc tiep O(n * ell), chi dung de kiem thu ban FFT."""
    n = len(x)
    out = np.zeros(ell, np.uint8)
    for i in range(ell):
        row = seed_bits[i:i + n][::-1]          # T[i, j] = seed[i - j + n - 1]
        out[i] = int(np.dot(row.astype(np.int64), x.astype(np.int64)) & 1)
    return out


def pack(bits: np.ndarray) -> bytes:
    return np.packbits(bits.astype(np.uint8)).tobytes()


def unpack(buf: bytes, n: int) -> np.ndarray:
    return np.unpackbits(np.frombuffer(buf, np.uint8), count=n)

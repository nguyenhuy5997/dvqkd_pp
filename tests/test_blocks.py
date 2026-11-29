"""Kiem thu tung khoi, khong can mang. Chay: python3 -m pytest -q tests  (hoac python3 tests/test_blocks.py)"""
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from qkdpp.cascade import CascadeAlice, CascadeBob, choose_k0          # noqa: E402
from qkdpp.crypto import polyhash, toeplitz_hash, toeplitz_hash_direct, P127  # noqa: E402
from qkdpp.estimation import decoy_bounds, h2                          # noqa: E402


def run_cascade(x, y, qber, passes=4, seed=7):
    k0 = choose_k0(qber)
    A, B = CascadeAlice(x, seed, k0), CascadeBob(y, seed, k0)
    for p in range(passes):
        B.start_pass(p, A.top_parities(p))
        while (q := B.make_queries()) is not None:
            B.apply_answers(A.answer(*q))
    return A, B


def test_cascade_corrects_and_counts_leak():
    rng = np.random.default_rng(1)
    for qber in (0.01, 0.03, 0.06):
        n = 200_000
        x = rng.integers(0, 2, n, dtype=np.uint8)
        err = rng.random(n) < qber
        y = x ^ err.astype(np.uint8)
        A, B = run_cascade(x, y, qber)
        assert np.array_equal(A.x, B.y), f"con loi o QBER={qber}"
        assert A.leak == B.leak
        assert B.flips == err.sum()
        f = A.leak / (n * h2(err.mean()))
        print(f"  Cascade QBER={qber:.2f}: loi={err.sum()}, leak={A.leak}, f={f:.3f}, vong={B.rounds}")


def test_toeplitz_fft_matches_direct():
    rng = np.random.default_rng(2)
    for n, ell in ((50, 20), (777, 300), (2048, 1024)):
        x = rng.integers(0, 2, n, dtype=np.uint8)
        s = rng.integers(0, 2, n + ell - 1, dtype=np.uint8)
        assert np.array_equal(toeplitz_hash(s, x, ell), toeplitz_hash_direct(s, x, ell))


def test_polyhash_differs():
    k = 123456789123456789 % P127
    assert polyhash(k, b"abc") != polyhash(k, b"abd")
    assert polyhash(k, b"abc") != polyhash(k, b"abc\0")      # do dai duoc tron vao


def test_decoy_bounds_below_truth_asymptotic():
    # So dem ky vong (khong nhieu thong ke) cho mot kenh eta = 0.05, Y0 = 0: can phai <= gia tri that.
    mu, p = [0.5, 0.1, 0.0002], [0.7, 0.2, 0.1]
    eta, N = 0.05, 1e9
    pz = 0.85 * 0.85
    Q = [1 - np.exp(-eta * m) for m in mu]
    nZ = [N * p[k] * pz * Q[k] for k in range(3)]
    nX = [N * p[k] * 0.15 * 0.15 * Q[k] for k in range(3)]
    mX = [0.015 * c for c in nX]
    b = decoy_bounds(nZ, nX, mX, mu, p, 1e-9)
    true_sZ1 = sum(N * p[k] * pz * mu[k] * np.exp(-mu[k]) * eta for k in range(3))
    assert b["ok"] and b["sZ1_L"] <= true_sZ1
    print(f"  sZ1_L / sZ1_that = {b['sZ1_L'] / true_sZ1:.4f}, phi_U = {b['phiZ_U']:.4f}")


def test_channel_rejects_tamper_and_replay():
    import socket
    from qkdpp.channel import AuthError, AuthState, Channel
    seed = np.random.default_rng(3).bytes(4096)

    # tin hop le di qua
    sa, sb = socket.socketpair()
    A, B = Channel(sa, "A", AuthState(seed)), Channel(sb, "B", AuthState(seed))
    A.send("X", 0, {"v": 1}, {"d": b"hello"})
    meta, bl = B.recv("X")
    assert meta["v"] == 1 and bl["d"] == b"hello"

    # Eve sua 1 bit trong khung tin -> bi tu choi
    sa, sb = socket.socketpair()
    A, B = Channel(sa, "A", AuthState(seed)), Channel(sb, "B", AuthState(seed))
    A.sock = type("Tap", (), {"sendall": lambda self, f: sa.sendall(f[:-20] + bytes([f[-20] ^ 1]) + f[-19:])})()
    A.send("X", 0, {"v": 1}, {"d": b"hello"})
    try:
        B.recv("X")
        raise AssertionError("tin bi sua ma van duoc chap nhan")
    except AuthError:
        pass

    # Eve phat lai tin cu -> bi tu choi (khoa OTP da khac)
    sa, sb = socket.socketpair()
    A, B = Channel(sa, "A", AuthState(seed)), Channel(sb, "B", AuthState(seed))
    frames = []
    A.sock = type("Tap", (), {"sendall": lambda self, f: (frames.append(f), sa.sendall(f))})()
    A.send("X", 0, {"v": 1})
    B.recv("X")
    sa.sendall(frames[0])
    try:
        B.recv("X")
        raise AssertionError("tin phat lai ma van duoc chap nhan")
    except AuthError:
        pass


def test_high_qber_aborts():
    mu, p = [0.5, 0.1, 0.0002], [0.5, 0.3, 0.2]
    nZ, nX = [400000, 50000, 2000], [50000, 6000, 300]
    mX = [int(0.15 * c) for c in nX]           # QBER 15%: giong Eve chan-gui lai mot phan
    assert not decoy_bounds(nZ, nX, mX, mu, p, 1e-9)["ok"]


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("OK", name)

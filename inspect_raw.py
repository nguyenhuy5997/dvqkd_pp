"""
Xem du lieu tho dau vao cua hau xu ly (do quantum_sim.py sinh ra).

  python inspect_raw.py                    # khoi 0, thu muc data/
  python inspect_raw.py --block 1 --n 30   # khoi 1, in 30 click dau
  python inspect_raw.py --csv out/raw0.csv --n 100000   # xuat N click dau ra CSV (mo bang Excel)
"""
import argparse
import os

import numpy as np

BASIS = "ZX"
INTEN = ("mu1", "mu2", "mu3")


def show_side(a):
    """Du lieu goc cua MOT ben, dung nhu ben do thay (khong biet gi ve ben kia)."""
    if a.side == "alice":
        D = np.load(os.path.join(a.data, f"alice_raw_{a.block}.npz"))
        bit, basis, inten = D["bit"], D["basis"], D["intensity"]
        n_all = len(bit)
        print(f"=== ALICE, khoi {a.block}: {n_all:,} xung (moi xung Alice phat, ke ca xung Bob khong click) ===")
        print(f"Cuong do mu1/mu2/mu3: {np.bincount(inten, minlength=3).tolist()}   "
              f"co so X: {basis.mean():.4f}   bit 1: {bit.mean():.4f}")
        hdr = ["pulse_idx", "intensity", "basis", "bit"]
        sl = slice(a.start, min(n_all, a.start + a.n))
        rows = [[i, INTEN[k], BASIS[s], int(v)] for i, k, s, v in
                zip(range(sl.start, sl.stop), inten[sl].tolist(), basis[sl].tolist(), bit[sl].tolist())]
    else:
        D = np.load(os.path.join(a.data, f"bob_raw_{a.block}.npz"))
        idx, basis, bit = D["idx"], D["basis"], D["bit"]
        n_all = len(idx)
        print(f"=== BOB, khoi {a.block}: {n_all:,} click (chi xung co detector click) ===")
        print(f"co so X: {basis.mean():.4f}   bit 1: {bit.mean():.4f}   "
              f"khoang cach TB giua 2 click: {np.diff(idx).mean():.1f} xung")
        hdr = ["click_no", "pulse_idx", "basis", "bit"]
        sl = slice(a.start, min(n_all, a.start + a.n))
        rows = [[c, int(i), BASIS[s], int(v)] for c, i, s, v in
                zip(range(sl.start, sl.stop), idx[sl].tolist(), basis[sl].tolist(), bit[sl].tolist())]

    if a.csv:
        os.makedirs(os.path.dirname(a.csv) or ".", exist_ok=True)
        with open(a.csv, "w") as f:
            f.write(",".join(hdr) + "\n")
            f.writelines(",".join(map(str, r)) + "\n" for r in rows)
        print(f"Da xuat {len(rows):,} dong ra {a.csv}")
    else:
        print("  ".join(f"{h:>10}" for h in hdr))
        for r in rows:
            print("  ".join(f"{str(v):>10}" for v in r))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--block", type=int, default=0)
    ap.add_argument("--n", type=int, default=20, help="so click dau tien can in / xuat")
    ap.add_argument("--csv", help="duong dan file CSV de xuat")
    ap.add_argument("--side", choices=("join", "alice", "bob"), default="join",
                    help="join = ghep Alice-Bob tai click (mac dinh); alice / bob = du lieu goc tung ben")
    ap.add_argument("--start", type=int, default=0, help="bat dau tu dong thu may (xung voi alice, click voi bob)")
    a = ap.parse_args()
    if a.side != "join":
        return show_side(a)

    A = np.load(os.path.join(a.data, f"alice_raw_{a.block}.npz"))
    B = np.load(os.path.join(a.data, f"bob_raw_{a.block}.npz"))
    tpath = os.path.join(a.data, f"truth_{a.block}.npz")
    nph = np.load(tpath)["nph"] if os.path.exists(tpath) else None

    a_bit, a_basis, a_int = A["bit"], A["basis"], A["intensity"]
    idx, b_basis, b_bit = B["idx"], B["basis"], B["bit"]

    print(f"=== Khoi {a.block} ===")
    print("Alice (moi xung):  ", {k: (A[k].shape, str(A[k].dtype)) for k in A.files})
    print("Bob (moi click):   ", {k: (B[k].shape, str(B[k].dtype)) for k in B.files})
    if nph is not None:
        print("Truth (moi click): ", {"nph": (nph.shape, str(nph.dtype))}, " <- giao thuc KHONG doc")

    n_p, n_c = len(a_bit), len(idx)
    print(f"\nXung: {n_p:,}   Click: {n_c:,}   Ti le click: {n_c / n_p:.4%}")
    print("Alice cuong do (mu1/mu2/mu3):", np.bincount(a_int, minlength=3).tolist())
    print(f"Alice co so X: {a_basis.mean():.3f}   Bob co so X: {b_basis.mean():.3f}")

    ab, ai, abit = a_basis[idx], a_int[idx], a_bit[idx]
    match = ab == b_basis
    err = abit != b_bit
    for name, m in (("Z", match & (ab == 0)), ("X", match & (ab == 1))):
        print(f"Sifted {name}: {m.sum():,}   QBER {name}: {err[m].mean():.4f}   "
              f"theo cuong do: {[int((m & (ai == k)).sum()) for k in range(3)]}")
    if nph is not None:
        print("So photon tai click (0,1,2,3+):",
              [int((nph == k).sum()) for k in range(3)] + [int((nph >= 3).sum())])

    n = min(a.n, n_c)
    hdr = ["pulse_idx", "alice_int", "alice_basis", "alice_bit", "bob_basis", "bob_bit", "match", "error"]
    if nph is not None:
        hdr.append("nph")
    rows = []
    for i in range(n):
        r = [int(idx[i]), INTEN[ai[i]], BASIS[ab[i]], int(abit[i]), BASIS[b_basis[i]], int(b_bit[i]),
             int(match[i]), int(err[i]) if match[i] else ""]
        if nph is not None:
            r.append(int(nph[i]))
        rows.append(r)

    if a.csv:
        os.makedirs(os.path.dirname(a.csv) or ".", exist_ok=True)
        with open(a.csv, "w") as f:
            f.write(",".join(hdr) + "\n")
            for r in rows:
                f.write(",".join(map(str, r)) + "\n")
        print(f"\nDa xuat {n:,} click ra {a.csv}")
    else:
        print(f"\n{n} click dau tien (ghep Alice tai vi tri click):")
        print("  ".join(f"{h:>11}" for h in hdr))
        for r in rows:
            print("  ".join(f"{str(v):>11}" for v in r))


if __name__ == "__main__":
    main()

"""
Tien trinh ALICE: may chu TCP, chay nua phia Alice cua toan bo hau xu ly cho tung khoi.

  python3 alice.py --port 50555 --data data --out out
"""
import argparse
import json
import os
import secrets
import socket

import numpy as np

from qkdpp.cascade import CascadeAlice, choose_k0
from qkdpp.channel import AuthState, Channel
from qkdpp.crypto import P127, pack, polyhash, toeplitz_hash, unpack
from qkdpp.estimation import decoy_bounds, key_length
from qkdpp.protocol import VERIFY_TAG_BITS, Timer, bits_str, counts, load_protocol, refill_auth, zpack, zunpack


def qrng_bits(n):
    """Thay bang QRNG phan cung tren thiet bi that."""
    return unpack(secrets.token_bytes((n + 7) // 8), n)


def run_block(ch: Channel, b: int, raw, P, T: Timer):
    rep = {"block": b, "pulses": int(len(raw["bit"]))}
    used_before = dict(ch.auth.used_total)

    # ---- 1. Sifting ----
    T.start("1_sifting")
    meta, bl = ch.recv("CLICKS")
    idx = np.cumsum(zunpack(bl["didx"], np.uint32).astype(np.int64))
    b_basis = unpack(bl["basis"], meta["n"])
    a_basis = raw["basis"][idx]
    match = (a_basis == b_basis).astype(np.uint8)
    inten = raw["intensity"][idx]
    ch.send("SIFT", b, {"n": len(idx)}, {"match": pack(match), "inten": zpack(inten)})
    zmask = (match == 1) & (a_basis == 0)
    xmask = (match == 1) & (a_basis == 1)
    a_bits = raw["bit"][idx]
    x_key, int_Z = a_bits[zmask], inten[zmask]
    x_test, int_X = a_bits[xmask], inten[xmask]
    rep.update(clicks=int(len(idx)), sifted_Z=int(len(x_key)), sifted_X=int(len(x_test)))
    ch.note(b, "1_sifting", "Ghep click cua Bob voi xung cua minh, so co so",
            clicks=len(idx), idx_dau=idx[:8], co_so_Alice=bits_str(a_basis), co_so_Bob=bits_str(b_basis),
            trung=bits_str(match), sifted_Z=len(x_key), sifted_X=len(x_test), khoa_tho_Alice=bits_str(x_key, 48))

    # ---- 2. Uoc luong tham so ----
    T.start("2_param_est")
    meta, bl = ch.recv("XBITS")
    bob_x = unpack(bl["bits"], len(x_test))
    err = x_test != bob_x
    nZ, nX, mX = counts(int_Z), counts(int_X), counts(int_X, err)
    est = decoy_bounds(nZ, nX, mX, P["mu"], P["p_mu"], P["eps_sec"])
    qber_X = float(err.mean()) if len(err) else 1.0
    rep.update(nZ=nZ, nX=nX, mX=mX, qber_X=qber_X, estimation=est)
    ch.note(b, "2_param_est", "So bit X cua Bob voi cua minh, uoc luong decoy",
            loi_X=bits_str(err.astype(np.uint8), 64), nZ=nZ, nX=nX, mX=mX, qber_X=qber_X,
            sZ0_L=est["sZ0_L"], sZ1_L=est["sZ1_L"], sX1_L=est["sX1_L"], vX1_U=est["vX1_U"],
            phiZ_U=est["phiZ_U"], ok=est["ok"])
    if not est["ok"]:
        ch.send("PE", b, {"abort": True, "mX": mX})
        rep["result"] = "abort: uoc luong khong hop le"
        return rep, None
    seed = secrets.randbits(63)
    k0 = choose_k0(qber_X)
    ch.send("PE", b, {"abort": False, "mX": mX, "cascade_seed": seed, "k0": k0})

    # ---- 3. Sua loi (Cascade) ----
    T.start("3_error_corr")
    A = CascadeAlice(x_key, seed, k0)
    ch.note(b, "3_error_corr", "Bat dau Cascade", seed=seed, k0=k0, n=len(x_key))
    for p in range(P["cascade_passes"]):
        top = A.top_parities(p)
        ch.note(b, "3_error_corr", f"Luot {p}: tinh parity {len(top)} khoi kich thuoc {k0 << p}",
                parity_dau=bits_str(top, 48), leak=A.leak)
        ch.send("TOPPAR", b, {"p": p}, {"par": pack(top)})
        while True:
            meta, bl = ch.recv("QUERY")
            if meta["done"]:
                break
            q = [zunpack(bl[k], np.int64) for k in ("p", "s", "e")]
            ans = A.answer(*q)
            ch.note(b, "3_error_corr", f"Tra loi {len(ans)} parity doan [s, mid)",
                    vi_du_p_s_mid_par=[[int(q[0][i]), int(q[1][i]), int(q[2][i]), int(ans[i])]
                                       for i in range(min(4, len(ans)))], leak=A.leak)
            ch.send("PARITY", b, {}, {"par": pack(ans)})
    rep["leak_EC"] = A.leak
    ch.note(b, "3_error_corr", "Xong Cascade (Alice khong doi bit nao)", leak_EC=A.leak)

    # ---- 4. Xac minh ----
    T.start("4_verify")
    vkey = secrets.randbelow(P127 - 1) + 1
    tag = polyhash(vkey, pack(x_key) + len(x_key).to_bytes(8, "little"))
    ch.note(b, "4_verify", "Hash da thuc khoa cua minh voi khoa ngau nhien", key=hex(vkey), tag=hex(tag))
    ch.send("VERIFY", b, {"key": str(vkey), "tag": str(tag)})
    meta, _ = ch.recv("VERIFY_RES")
    if not meta["ok"]:
        rep["result"] = "abort: xac minh that bai"
        return rep, None

    # ---- 5. Khuech dai bao mat ----
    T.start("5_privacy_amp")
    leak = A.leak + VERIFY_TAG_BITS
    ell = key_length(est, leak, P["eps_sec"], P["eps_cor"])
    rep.update(leak_total=leak, ell=ell)
    ch.note(b, "5_privacy_amp", "Tinh do dai khoa ell", leak_EC=A.leak, leak_tong=leak, ell=ell,
            n=len(x_key), ti_le=ell / max(1, len(x_key)))
    if ell <= 0:
        ch.send("PA", b, {"abort": True, "ell": 0})
        rep["result"] = "abort: ell <= 0"
        return rep, None
    tseed = qrng_bits(len(x_key) + ell - 1)
    ch.send("PA", b, {"abort": False, "ell": ell}, {"seed": pack(tseed)})
    key = toeplitz_hash(tseed, x_key, ell)
    ch.note(b, "5_privacy_amp", "Nhan Toeplitz (FFT)", seed_dau=bits_str(tseed, 48), khoa_cuoi=bits_str(key, 64))
    meta, _ = ch.recv("CONFIRM")
    if not meta["ok"]:
        rep["result"] = "abort: Bob tu choi (ell khong khop)"
        return rep, None

    # ---- Nap lai khoa xac thuc, phan con lai giao cho ung dung ----
    T.stop()
    refilled, out = refill_auth(ch.auth, used_before, key)
    rep.update(auth_used={d: ch.auth.used_total[d] - used_before[d] for d in refilled},
               auth_refilled=refilled, key_out_bytes=len(out), result="ok")
    ch.note(b, "6_refill", "Nap lai kho khoa xac thuc, phan con lai giao ung dung",
            da_dung=rep["auth_used"], da_nap=refilled, giao_ung_dung_byte=len(out), khoa_hex_dau=out[:16].hex())
    return rep, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=50555)
    ap.add_argument("--data", default="data")
    ap.add_argument("--out", default="out")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--trace", action="store_true", help="ghi <out>/alice_trace.jsonl de xem tung buoc")
    a = ap.parse_args()
    P = load_protocol(a.config)
    os.makedirs(a.out, exist_ok=True)
    auth = AuthState(open(os.path.join(a.data, "auth_seed.bin"), "rb").read())

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", a.port))
    srv.listen(1)
    print(f"[Alice] dang cho Bob o cong {a.port}", flush=True)
    sock, _ = srv.accept()
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    ch = Channel(sock, "A", auth)
    if a.trace:
        ch.trace = open(os.path.join(a.out, "alice_trace.jsonl"), "w", encoding="utf8")

    meta, _ = ch.recv("HELLO")
    n_blocks = meta["n_blocks"]
    reports, T = [], Timer()
    with open(os.path.join(a.out, "alice_key.bin"), "wb") as fkey:
        for b in range(n_blocks):
            raw = dict(np.load(os.path.join(a.data, f"alice_raw_{b}.npz")))
            rep, out = run_block(ch, b, raw, P, T)
            T.stop()
            if out:
                fkey.write(out)
            reports.append(rep)
            print(f"[Alice] khoi {b}: {rep['result']}, ell = {rep.get('ell')}", flush=True)
    summary = {"blocks": reports, "time_s": T.t, "wait_net_s": ch.wait_s,
               "messages": dict(ch.stats), "auth_remaining": {d: ch.auth.remaining(d) for d in ("A2B", "B2A")}}
    json.dump(summary, open(os.path.join(a.out, "alice_report.json"), "w"), indent=1, default=float)
    sock.close()


if __name__ == "__main__":
    main()

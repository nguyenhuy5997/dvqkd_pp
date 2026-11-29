"""
Tien trinh BOB: ket noi toi Alice, chay nua phia Bob cua hau xu ly.

  python3 bob.py --host 127.0.0.1 --port 50555 --data data --out out
"""
import argparse
import json
import os
import socket
import time

import numpy as np

from qkdpp.cascade import CascadeBob
from qkdpp.channel import AuthState, Channel
from qkdpp.crypto import pack, polyhash, toeplitz_hash, unpack
from qkdpp.estimation import decoy_bounds, key_length
from qkdpp.protocol import VERIFY_TAG_BITS, Timer, bits_str, counts, load_protocol, refill_auth, zpack, zunpack


def run_block(ch: Channel, b: int, raw, P, T: Timer):
    rep = {"block": b}
    used_before = dict(ch.auth.used_total)

    # ---- 1. Sifting ----
    T.start("1_sifting")
    idx = raw["idx"]
    didx = np.diff(idx, prepend=0).astype(np.uint32)
    ch.note(b, "1_sifting", "Gui danh sach click (delta + zlib) va co so cua minh",
            clicks=len(idx), idx_dau=idx[:8], delta_dau=didx[:8], co_so_Bob=bits_str(raw["basis"]))
    ch.send("CLICKS", b, {"n": len(idx)}, {"didx": zpack(didx), "basis": pack(raw["basis"])})
    meta, bl = ch.recv("SIFT")
    match = unpack(bl["match"], len(idx))
    inten = zunpack(bl["inten"], np.uint8)
    zmask = (match == 1) & (raw["basis"] == 0)
    xmask = (match == 1) & (raw["basis"] == 1)
    y, int_Z = raw["bit"][zmask], inten[zmask]
    y_test, int_X = raw["bit"][xmask], inten[xmask]
    ch.note(b, "1_sifting", "Nhan ket qua trung co so, tach bit Z (khoa) va X (kiem tra)",
            trung=bits_str(match), cuong_do=bits_str(inten), sifted_Z=len(y), sifted_X=len(y_test),
            khoa_tho_Bob=bits_str(y, 48))

    # ---- 2. Uoc luong tham so ----
    T.start("2_param_est")
    ch.send("XBITS", b, {}, {"bits": pack(y_test)})
    meta, _ = ch.recv("PE")
    mX = meta["mX"]
    nZ, nX = counts(int_Z), counts(int_X)
    est = decoy_bounds(nZ, nX, mX, P["mu"], P["p_mu"], P["eps_sec"])
    rep.update(nZ=nZ, nX=nX, mX=mX, estimation=est)
    ch.note(b, "2_param_est", "Tu tinh lai uoc luong voi mX Alice gui (phai ra giong Alice)",
            nZ=nZ, nX=nX, mX=mX, sZ1_L=est["sZ1_L"], phiZ_U=est["phiZ_U"], ok=est["ok"],
            alice_abort=meta["abort"])
    if meta["abort"] or not est["ok"]:
        rep["result"] = "abort: uoc luong khong hop le"
        return rep, None

    # ---- 3. Sua loi (Cascade) ----
    T.start("3_error_corr")
    B = CascadeBob(y, meta["cascade_seed"], meta["k0"])
    for p in range(P["cascade_passes"]):
        m2, bl = ch.recv("TOPPAR")
        nblk = -(-len(y) // (meta["k0"] << p))
        B.start_pass(p, unpack(bl["par"], nblk))
        if ch.trace is not None:
            mism = int((B._bob_top(p) != B.alice_top[p]).sum())
            ch.note(b, "3_error_corr", f"Luot {p}: so parity {nblk} khoi, {mism} khoi lech", flips=B.flips)
        while (q := B.make_queries()) is not None:
            ch.note(b, "3_error_corr", f"Vong {B.rounds}: {len(q[0])} tim kiem nhi phan dang chay, hoi nua trai",
                    vi_du_p_s_mid=[[int(q[0][i]), int(q[1][i]), int(q[2][i])] for i in range(min(4, len(q[0])))],
                    flips=B.flips)
            ch.send("QUERY", b, {"done": False}, {k: zpack(v) for k, v in zip(("p", "s", "e"), q)})
            _, bl = ch.recv("PARITY")
            B.apply_answers(unpack(bl["par"], len(q[0])))
        ch.note(b, "3_error_corr", f"Luot {p} xong", flips=B.flips, leak=B.leak)
        ch.send("QUERY", b, {"done": True})
    rep.update(leak_EC=B.leak, cascade_rounds=B.rounds, bits_corrected=B.flips,
               qber_Z_actual=B.flips / max(1, len(y)))

    # ---- 4. Xac minh ----
    T.start("4_verify")
    meta, _ = ch.recv("VERIFY")
    tag = polyhash(int(meta["key"]), pack(B.y) + len(B.y).to_bytes(8, "little"))
    ok = tag == int(meta["tag"])
    ch.note(b, "4_verify", "Hash khoa da sua cua minh, so voi tag Alice", tag_Bob=hex(tag),
            tag_Alice=hex(int(meta["tag"])), khop=ok, khoa_da_sua=bits_str(B.y, 48))
    ch.send("VERIFY_RES", b, {"ok": ok})
    if not ok:
        rep["result"] = "abort: xac minh that bai"
        return rep, None

    # ---- 5. Khuech dai bao mat ----
    T.start("5_privacy_amp")
    leak = B.leak + VERIFY_TAG_BITS
    ell_bob = key_length(est, leak, P["eps_sec"], P["eps_cor"])
    meta, bl = ch.recv("PA")
    rep.update(leak_total=leak, ell=ell_bob)
    if meta["abort"]:
        rep["result"] = "abort: ell <= 0"
        return rep, None
    same = meta["ell"] == ell_bob
    if same:
        key = toeplitz_hash(unpack(bl["seed"], len(B.y) + ell_bob - 1), B.y, ell_bob)
    ch.note(b, "5_privacy_amp", "Tu tinh ell, so voi Alice; nhan Toeplitz", ell_Bob=ell_bob,
            ell_Alice=meta["ell"], khop=same, khoa_cuoi=bits_str(key, 64) if same else None)
    ch.send("CONFIRM", b, {"ok": same, "ell": ell_bob})
    if not same:
        rep["result"] = "abort: ell hai ben khong khop"
        return rep, None

    T.stop()
    refilled, out = refill_auth(ch.auth, used_before, key)
    rep.update(auth_used={d: ch.auth.used_total[d] - used_before[d] for d in refilled},
               auth_refilled=refilled, key_out_bytes=len(out), result="ok")
    ch.note(b, "6_refill", "Nap lai kho khoa xac thuc, phan con lai giao ung dung",
            da_nap=refilled, giao_ung_dung_byte=len(out), khoa_hex_dau=out[:16].hex())
    return rep, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=50555)
    ap.add_argument("--data", default="data")
    ap.add_argument("--out", default="out")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--blocks", type=int, default=None)
    ap.add_argument("--trace", action="store_true", help="ghi <out>/bob_trace.jsonl de xem tung buoc")
    a = ap.parse_args()
    P = load_protocol(a.config)
    os.makedirs(a.out, exist_ok=True)
    auth = AuthState(open(os.path.join(a.data, "auth_seed.bin"), "rb").read())
    n_blocks = a.blocks or json.load(open(a.config))["simulation"]["n_blocks"]

    for _ in range(100):
        try:
            sock = socket.create_connection((a.host, a.port))
            break
        except ConnectionRefusedError:
            time.sleep(0.1)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    ch = Channel(sock, "B", auth)
    if a.trace:
        ch.trace = open(os.path.join(a.out, "bob_trace.jsonl"), "w", encoding="utf8")
    ch.send("HELLO", -1, {"n_blocks": n_blocks})

    reports, T = [], Timer()
    with open(os.path.join(a.out, "bob_key.bin"), "wb") as fkey:
        for b in range(n_blocks):
            raw = dict(np.load(os.path.join(a.data, f"bob_raw_{b}.npz")))
            rep, out = run_block(ch, b, raw, P, T)
            T.stop()
            if out:
                fkey.write(out)
            reports.append(rep)
            print(f"[Bob]   khoi {b}: {rep['result']}, ell = {rep.get('ell')}", flush=True)
    summary = {"blocks": reports, "time_s": T.t, "wait_net_s": ch.wait_s,
               "messages": dict(ch.stats), "auth_remaining": {d: ch.auth.remaining(d) for d in ("A2B", "B2A")}}
    json.dump(summary, open(os.path.join(a.out, "bob_report.json"), "w"), indent=1, default=float)
    sock.close()


if __name__ == "__main__":
    main()

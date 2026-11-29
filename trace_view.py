"""
Xem tung buoc Alice <-> Bob trao doi va xu ly, tu trace do alice.py / bob.py ghi ra (--trace).

  python run_demo.py --trace --blocks 1        # chay va ghi out/alice_trace.jsonl, out/bob_trace.jsonl
  python trace_view.py                         # in toan bo dong thoi gian (Cascade thu gon)
  python trace_view.py --step                  # dung lai sau moi buoc lon, Enter de di tiep
  python trace_view.py --step-each             # dung lai sau MOI su kien
  python trace_view.py --full                  # hien tat ca cac vong Cascade
  python trace_view.py --recv --hex            # hien ca su kien nhan (kiem tag) va byte dau cua blob
  python trace_view.py --block 1 --phase 3     # chi khoi 1, chi buoc 3 (sua loi)
"""
import argparse
import json
import os
import sys

PHASES = {"1_sifting": "1. SANG LOC (sifting)", "2_param_est": "2. UOC LUONG THAM SO (decoy, finite-key)",
          "3_error_corr": "3. SUA LOI (Cascade)", "4_verify": "4. XAC MINH (polyhash)",
          "5_privacy_amp": "5. KHUECH DAI BAO MAT (Toeplitz)", "6_refill": "6. NAP LAI KHOA XAC THUC + XUAT KHOA"}
MSG_PHASE = {"HELLO": "0_hello", "CLICKS": "1_sifting", "SIFT": "1_sifting", "XBITS": "2_param_est",
             "PE": "2_param_est", "TOPPAR": "3_error_corr", "QUERY": "3_error_corr", "PARITY": "3_error_corr",
             "VERIFY": "4_verify", "VERIFY_RES": "4_verify", "PA": "5_privacy_amp", "CONFIRM": "5_privacy_amp"}
W = 100


def load(path):
    if not os.path.exists(path):
        sys.exit(f"Khong thay {path}. Chay truoc: python run_demo.py --trace --blocks 1")
    with open(path, encoding="utf8") as f:
        return [json.loads(line) for line in f if line.strip()]


def fmt_bytes(n):
    return f"{n:,} B" if n < 10_000 else f"{n / 1024:,.1f} KB" if n < 2_000_000 else f"{n / 1048576:,.2f} MB"


def fmt_val(v):
    if isinstance(v, float):
        return f"{v:,.4f}" if abs(v) < 1000 else f"{v:,.0f}"
    if isinstance(v, int) and not isinstance(v, bool):
        return f"{v:,}"
    return json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else str(v)


def show_kv(d, indent):
    for k, v in d.items():
        print(f"{indent}  {k:<16} = {fmt_val(v)}")


def show_msg(ev, a):
    src, dst = ev["side"], "B" if ev["side"] == "A" else "A"
    label = f" {ev['type']} #{ev['seq']}  ({fmt_bytes(ev['frame_bytes'])}) "
    if src == "A":
        line = "  A " + label.center(W - 12, "─") + "▶ B"
    else:
        line = "  A ◀" + label.center(W - 12, "─") + " B"
    print(line)
    ind = " " * 8
    if ev["meta"]:
        print(f"{ind}meta : {json.dumps(ev['meta'], ensure_ascii=False)}")
    for name, b in ev["blobs"].items():
        extra = f"  dau: {b['head_hex']}" if a.hex else ""
        print(f"{ind}blob : {name} = {fmt_bytes(b['bytes'])}{extra}")
    print(f"{ind}auth : khoa OTP chieu {src}2{dst} tai byte {ev['auth_key_offset']:,}, tag = {ev['tag'][:16]}…")


def show_recv(ev):
    pad = "    " if ev["side"] == "A" else " " * (W - 40)
    print(f"{pad}[{ev['side']}] nhan {ev['type']} #{ev['seq']}: tag dung, seq dung → chap nhan")


def show_note(ev):
    who = "ALICE" if ev["side"] == "A" else "BOB"
    pad = "    " if ev["side"] == "A" else " " * 36
    print(f"{pad}[{who}] {ev['text']}")
    show_kv(ev["data"], pad)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="out")
    ap.add_argument("--block", type=int)
    ap.add_argument("--phase", type=int, help="chi hien buoc so N (1..6)")
    ap.add_argument("--full", action="store_true", help="khong thu gon cac vong Cascade")
    ap.add_argument("--rounds", type=int, default=2, help="so vong Cascade dau moi luot duoc hien khi thu gon")
    ap.add_argument("--recv", action="store_true", help="hien ca su kien nhan tin")
    ap.add_argument("--hex", action="store_true", help="hien byte dau cua moi blob")
    ap.add_argument("--step", action="store_true", help="dung sau moi buoc lon")
    ap.add_argument("--step-each", action="store_true", help="dung sau moi su kien")
    a = ap.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    evs = load(os.path.join(a.out, "alice_trace.jsonl")) + load(os.path.join(a.out, "bob_trace.jsonl"))
    order = {"send": 0, "recv": 1, "note": 2}
    evs.sort(key=lambda e: (e["t"], order[e["kind"]]))
    t0 = evs[0]["t"]

    cur_block, cur_phase = None, None
    round_in_pass, hidden = 0, 0

    def pause():
        if a.step or a.step_each:
            try:
                if input("   [Enter: tiep, q: thoat] ").strip().lower() == "q":
                    sys.exit(0)
            except EOFError:
                pass

    def flush_hidden():
        nonlocal hidden
        if hidden:
            print(f"        … an {hidden} su kien Cascade (cac vong hoi-dap QUERY/PARITY tiep theo; --full de xem) …")
            hidden = 0

    for ev in evs:
        if a.block is not None and ev["block"] not in (a.block, -1):
            continue
        phase = ev.get("step") or MSG_PHASE.get(ev.get("type"), "?")
        if a.phase is not None and not phase.startswith(str(a.phase)):
            continue
        if ev["kind"] == "recv" and not a.recv:
            continue

        # ---- tieu de khoi / buoc ----
        if ev["block"] != cur_block and ev["block"] >= 0:
            flush_hidden()
            cur_block, cur_phase = ev["block"], None
            print("\n" + "█" * W + f"\n  KHOI {cur_block}\n" + "█" * W)
        # hai ben chay song song: ghi chu cham cua mot ben van hien duoi buoc hien tai, tieu de chi tien len
        if cur_phase is not None and phase < cur_phase:
            phase = cur_phase
        if phase != cur_phase:
            flush_hidden()
            if cur_phase is not None and a.step and not a.step_each:
                pause()
            cur_phase = phase
            title = PHASES.get(phase, "0. BAT TAY (HELLO)")
            print(f"\n{'═' * W}\n  {title}      t = +{ev['t'] - t0:.3f} s\n{'═' * W}")

        # ---- thu gon Cascade ----
        if phase == "3_error_corr" and not a.full:
            if ev["kind"] == "send" and ev["type"] == "TOPPAR":
                flush_hidden()
                round_in_pass = 0
            is_round = (ev.get("type") in ("QUERY", "PARITY") and not ev["meta"].get("done")) or \
                       (ev["kind"] == "note" and ev["text"].startswith(("Vong", "Tra loi")))
            if ev["kind"] == "send" and ev["type"] == "QUERY" and not ev["meta"].get("done"):
                round_in_pass += 1
            if is_round and round_in_pass > a.rounds:
                hidden += 1
                continue
            if not is_round:
                flush_hidden()

        if ev["kind"] == "send":
            show_msg(ev, a)
        elif ev["kind"] == "recv":
            show_recv(ev)
        else:
            show_note(ev)
        if a.step_each:
            pause()
    flush_hidden()
    print()


if __name__ == "__main__":
    main()

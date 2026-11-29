"""
Chay toan bo luong: mo phong pha luong tu -> Alice va Bob (hai tien trinh rieng, TCP) -> doi chieu ket qua.

  python3 run_demo.py            # dung data/ neu da co, neu chua thi mo phong truoc
  python3 run_demo.py --resim    # mo phong lai
"""
import argparse
import json
import os
import subprocess
import sys
import time

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))


def ground_truth(data, b):
    A = np.load(os.path.join(data, f"alice_raw_{b}.npz"))
    B = np.load(os.path.join(data, f"bob_raw_{b}.npz"))
    nph = np.load(os.path.join(data, f"truth_{b}.npz"))["nph"]
    idx = B["idx"]
    ab, bb = A["basis"][idx], B["basis"]
    z = (ab == bb) & (ab == 0)
    x = (ab == bb) & (ab == 1)
    errs = A["bit"][idx] != B["bit"]
    return {"sZ0": int((z & (nph == 0)).sum()), "sZ1": int((z & (nph == 1)).sum()),
            "sX1": int((x & (nph == 1)).sum()), "vX1": int((x & (nph == 1) & errs).sum()),
            "qber_Z": float(errs[z].mean())}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--resim", action="store_true")
    ap.add_argument("--port", type=int, default=50555)
    ap.add_argument("--eve", type=float, default=0.0, help="ti le xung Eve chan-gui lai (0 = khong co Eve)")
    ap.add_argument("--trace", action="store_true", help="ghi trace tung tin/tung buoc; xem bang trace_view.py")
    ap.add_argument("--blocks", type=int, default=None, help="chi chay N khoi dau")
    ap.add_argument("--alice-impl", choices=("py", "c"), default="py", help="ban cai dat Alice: Python hoac C")
    ap.add_argument("--bob-impl", choices=("py", "c"), default="py", help="ban cai dat Bob: Python hoac C")
    a = ap.parse_args()
    os.chdir(HERE)
    cfg = json.load(open("config.json"))
    nb = cfg["simulation"]["n_blocks"]
    if a.blocks:
        nb = min(nb, a.blocks)
    data, out, cfg_path = "data", "out", "config.json"
    if a.eve > 0:
        data, out = f"data_eve{a.eve}", f"out_eve{a.eve}"
        os.makedirs(out, exist_ok=True)
        cfg["simulation"]["eve_intercept_fraction"] = a.eve
        cfg_path = os.path.join(out, "config_used.json")
        json.dump(cfg, open(cfg_path, "w"), indent=2)
        a.resim = a.resim or not os.path.exists(os.path.join(data, "auth_seed.bin"))

    if a.resim or not os.path.exists(os.path.join(data, "auth_seed.bin")):
        t0 = time.perf_counter()
        subprocess.run([sys.executable, "quantum_sim.py", cfg_path, data], check=True)
        print(f"[sim] xong sau {time.perf_counter() - t0:.1f} s")

    if "c" in (a.alice_impl, a.bob_impl):
        # ban C doc file nhi phan tho; chuyen doi neu chua co hoac cu hon .npz
        npz, binf = os.path.join(data, "alice_raw_0.npz"), os.path.join(data, "alice_raw_0.bin")
        if not os.path.exists(binf) or os.path.getmtime(binf) < os.path.getmtime(npz):
            subprocess.run([sys.executable, os.path.join("tools", "npz2bin.py"), data], check=True)

    def command(side, impl):
        if impl == "py":
            return [sys.executable, f"{side}.py"] + (["--trace"] if a.trace else [])
        exe = os.path.join("c", "build", f"qkd_{side}" + (".exe" if os.name == "nt" else ""))
        if not os.path.exists(exe):
            sys.exit(f"Chua co {exe}: build truoc bang 'make -C c'")
        return [exe]

    t0 = time.perf_counter()
    common = ["--port", str(a.port), "--data", data, "--out", out, "--config", cfg_path]
    pa = subprocess.Popen(command("alice", a.alice_impl) + common)
    pb = subprocess.Popen(command("bob", a.bob_impl) + common + (["--blocks", str(a.blocks)] if a.blocks else []))
    rb, ra = pb.wait(), pa.wait()
    wall = time.perf_counter() - t0
    if ra or rb:
        sys.exit(f"Alice/Bob loi (ma thoat {ra}, {rb})")

    ka, kb = open(f"{out}/alice_key.bin", "rb").read(), open(f"{out}/bob_key.bin", "rb").read()
    RA, RB = json.load(open(f"{out}/alice_report.json")), json.load(open(f"{out}/bob_report.json"))

    lines = ["# Ket qua chay hau xu ly DV-QKD" + (f" (CO EVE chan-gui lai {a.eve:.0%} xung)" if a.eve else ""), "",
             f"Thoi gian tong (Alice + Bob, {nb} khoi): {wall:.1f} s", "",
             f"Khoa cuoi: Alice {len(ka):,} byte, Bob {len(kb):,} byte, "
             f"**{'GIONG HET' if ka == kb else 'KHAC NHAU'}**", ""]
    lines += ["| Khoi | Xung | Click | Z sifted | X sifted | QBER X | QBER Z (do sau sua) | Leak EC | f | Vong Cascade | ell | Khoa ra (bit) |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    from qkdpp.estimation import h2
    checks = []
    for ra_, rb_ in zip(RA["blocks"], RB["blocks"]):
        b = ra_["block"]
        gt = ground_truth(data, b)
        e = ra_["estimation"]
        q = rb_.get("qber_Z_actual", float("nan"))
        f = ra_.get("leak_EC", 0) / (ra_["sifted_Z"] * h2(q)) if q == q and q > 0 else float("nan")
        lines.append(f"| {b} | {ra_['pulses']:,} | {ra_['clicks']:,} | {ra_['sifted_Z']:,} | {ra_['sifted_X']:,} | "
                     f"{ra_['qber_X']:.4f} | {q:.4f} | {ra_.get('leak_EC', 0):,} | {f:.3f} | {rb_.get('cascade_rounds', 0)} | "
                     f"{ra_.get('ell', 0):,} | {ra_.get('key_out_bytes', 0) * 8:,} |")
        checks.append((b, e, gt, q))
        assert ra_.get("ell") == rb_.get("ell"), "ell hai ben khac nhau"
        assert ra_.get("leak_EC") == rb_.get("leak_EC"), "leak hai ben dem khac nhau"

    lines += ["", "## Doi chieu can uoc luong voi gia tri that (mo phong biet so photon tung xung)", "",
              "| Khoi | sZ0 can duoi / that | sZ1 can duoi / that | sX1 can duoi / that | vX1 can tren / that | Ca 4 can deu dung? |",
              "|---|---|---|---|---|---|"]
    all_ok = True
    for b, e, gt, q in checks:
        ok = e["sZ0_L"] <= gt["sZ0"] and e["sZ1_L"] <= gt["sZ1"] and e["sX1_L"] <= gt["sX1"] and e["vX1_U"] >= gt["vX1"]
        all_ok &= ok
        lines.append(f"| {b} | {e['sZ0_L']:,.0f} / {gt['sZ0']:,} | {e['sZ1_L']:,.0f} / {gt['sZ1']:,} | "
                     f"{e['sX1_L']:,.0f} / {gt['sX1']:,} | {e['vX1_U']:,.0f} / {gt['vX1']:,} | {'co' if ok else 'KHONG'} |")

    lines += ["", "## Thoi gian theo khoi xu ly (giay, cong don moi khoi)", "", "| Khoi xu ly | Alice | Bob |", "|---|---|---|"]
    for k in sorted(set(RA["time_s"]) | set(RB["time_s"])):
        lines.append(f"| {k} | {RA['time_s'].get(k, 0):.2f} | {RB['time_s'].get(k, 0):.2f} |")
    lines.append(f"| (trong do cho mang) | {RA['wait_net_s']:.2f} | {RB['wait_net_s']:.2f} |")

    lines += ["", "## Luu luong kenh co dien (tinh ca hai chieu)", "", "| Loai tin | So tin | Byte |", "|---|---|---|"]
    for k, v in sorted(RA["messages"].items(), key=lambda kv: -kv[1]["bytes"]):
        lines.append(f"| {k} | {v['msgs']:,} | {v['bytes']:,} |")
    used = [r.get("auth_used", {}) for r in RA["blocks"]]
    lines += ["", f"Khoa xac thuc tieu thu moi khoi (byte, A2B/B2A): " +
              ", ".join(f"{u.get('A2B', 0)}/{u.get('B2A', 0)}" for u in used) +
              f"; con lai cuoi phien: {RA['auth_remaining']}"]
    report = "\n".join(lines)
    open(f"{out}/summary.md", "w").write(report + "\n")
    print(report)
    if ka != kb or not all_ok:
        sys.exit(1)


if __name__ == "__main__":
    main()

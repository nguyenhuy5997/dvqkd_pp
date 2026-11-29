"""
Mo phong PHA LUONG TU cua decoy-state BB84 (thay cho phan cung that).

Dau ra (moi khoi b):
  data/alice_raw_{b}.npz  : bit, basis, intensity cua MOI xung Alice phat   (giong bo dem PL phia Alice)
  data/bob_raw_{b}.npz    : chi so xung co click, basis Bob, bit Bob          (giong danh sach click PL phia Bob)
  data/truth_{b}.npz      : so photon thuc cua xung tai moi click            (CHI de kiem tra, giao thuc khong duoc doc)
  data/auth_seed.bin      : khoa xac thuc ban dau, nap san cho ca hai ben    (gia lap nap tai nha may)

Mo hinh (don gian hoa, ghi ro de doi chieu voi thiet bi that):
  - So photon moi xung ~ Poisson(mu_k)  (laser lam yeu, pha ngau nhien)
  - Moi photon toi duoc detector voi xac suat eta = 10^(-alpha*L/10) * eta_det
  - Bob chon co so thu dong; neu trung co so: bit dung voi xac suat 1 - e_mis; neu khac: ngau nhien
  - Moi detector co dark count doc lap p_dc moi xung
  - Hai detector cung click (double click) -> Bob gan bit ngau nhien (squashing)
  - Moi photon toi cung di vao mot detector (bo qua viec photon nhieu chia sang hai detector)
  - Tuy chon "eve_intercept_fraction": Eve dung ngay sau Alice, chan mot phan xung co photon, do bang
    co so ngau nhien roi gui lai 1 photon theo ket qua do (tan cong chan-gui lai, Bai 2.6)
"""
import json
import os
import sys

import numpy as np

CHUNK = 5_000_000


def simulate_block(rng, n_pulses, proto, sim):
    mu = np.array(proto["mu"])
    p_mu = np.array(proto["p_mu"])
    eta = 10 ** (-sim["fiber_db_per_km"] * sim["fiber_km"] / 10) * sim["detector_efficiency"]
    pdc, emis = sim["dark_count_prob"], sim["misalignment_error"]

    a_bit = np.empty(n_pulses, np.uint8)
    a_basis = np.empty(n_pulses, np.uint8)   # 0 = Z, 1 = X
    a_int = np.empty(n_pulses, np.uint8)     # 0 = mu1, 1 = mu2, 2 = mu3
    clicks_idx, clicks_basis, clicks_bit, clicks_nph = [], [], [], []

    for off in range(0, n_pulses, CHUNK):
        m = min(CHUNK, n_pulses - off)
        k = rng.choice(3, size=m, p=p_mu).astype(np.uint8)
        bit = rng.integers(0, 2, m, dtype=np.uint8)
        basis = (rng.random(m) < proto["p_X_alice"]).astype(np.uint8)
        nph = rng.poisson(mu[k]).astype(np.int8)
        arrive = rng.binomial(nph, eta) > 0
        b_basis = (rng.random(m) < proto["p_X_bob"]).astype(np.uint8)

        # trang thai thuc su toi Bob (mac dinh: trang thai Alice gui)
        st_basis, st_bit = basis, bit
        fe = sim.get("eve_intercept_fraction", 0.0)
        if fe > 0:
            eve = (rng.random(m) < fe) & (nph > 0)
            e_basis = rng.integers(0, 2, m, dtype=np.uint8)
            e_bit = np.where(e_basis == basis, bit, rng.integers(0, 2, m, dtype=np.uint8))
            st_basis, st_bit = np.where(eve, e_basis, basis), np.where(eve, e_bit, bit)
            arrive = np.where(eve, rng.random(m) < eta, arrive)   # Eve gui lai dung 1 photon

        same = st_basis == b_basis
        correct = rng.random(m) >= emis
        det = np.where(same, np.where(correct, st_bit, 1 - st_bit), rng.integers(0, 2, m, dtype=np.uint8))
        d0 = (arrive & (det == 0)) | (rng.random(m) < pdc)
        d1 = (arrive & (det == 1)) | (rng.random(m) < pdc)
        click = d0 | d1
        b_bit = np.where(d0 & d1, rng.integers(0, 2, m, dtype=np.uint8), d1.astype(np.uint8))

        a_bit[off:off + m], a_basis[off:off + m], a_int[off:off + m] = bit, basis, k
        ci = np.nonzero(click)[0]
        clicks_idx.append(ci + off)
        clicks_basis.append(b_basis[ci])
        clicks_bit.append(b_bit[ci])
        clicks_nph.append(nph[ci])

    bob = dict(idx=np.concatenate(clicks_idx).astype(np.int64),
               basis=np.concatenate(clicks_basis), bit=np.concatenate(clicks_bit))
    alice = dict(bit=a_bit, basis=a_basis, intensity=a_int)
    truth = dict(nph=np.concatenate(clicks_nph))
    return alice, bob, truth, eta


def main(cfg_path="config.json", out_dir="data"):
    cfg = json.load(open(cfg_path))
    proto, sim = cfg["protocol"], cfg["simulation"]
    os.makedirs(out_dir, exist_ok=True)
    rng = np.random.default_rng(sim["seed"])
    for b in range(sim["n_blocks"]):
        alice, bob, truth, eta = simulate_block(rng, sim["pulses_per_block"], proto, sim)
        np.savez(os.path.join(out_dir, f"alice_raw_{b}.npz"), **alice)
        np.savez(os.path.join(out_dir, f"bob_raw_{b}.npz"), **bob)
        np.savez(os.path.join(out_dir, f"truth_{b}.npz"), **truth)
        print(f"[sim] khoi {b}: {sim['pulses_per_block']:,} xung, {len(bob['idx']):,} click, eta = {eta:.4f}")
    with open(os.path.join(out_dir, "auth_seed.bin"), "wb") as f:
        f.write(rng.bytes(sim["auth_seed_bytes"]))


if __name__ == "__main__":
    main(*sys.argv[1:])

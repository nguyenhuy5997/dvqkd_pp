"""
Uoc luong tham so finite-key va do dai khoa (Bai 5 + Bai 8).

Cai dat theo Lim, Curty, Walenta, Xu, Zbinden, PRA 89, 022307 (2014), phuong trinh (1)-(5).
DOI TEN: bai bao lay khoa tu co so X va kiem tra bang Z. O day theo quy uoc giao trinh:
khoa tu Z, kiem tra bang X. Vi vay moi chu X trong bai bao <-> Z o day va nguoc lai.

Dau vao (so dem, chi so k = 0, 1, 2 ung voi mu1 > mu2 > mu3):
  nZ[k] : so click da sift trong co so Z (co so lam khoa) voi cuong do k
  nX[k] : so click da sift trong co so X (co so kiem tra)
  mX[k] : so loi trong nX[k]
Ham nay la ham THUAN TUY va XAC DINH: Alice va Bob goi voi cung so lieu phai ra cung ket qua.
"""
import math


def h2(x: float) -> float:
    if x <= 0 or x >= 1:
        return 0.0
    return -x * math.log2(x) - (1 - x) * math.log2(1 - x)


def _gamma(a, b, c, d):
    if not (0 < b < 1) or c <= 0 or d <= 0:
        return float("inf")
    inner = (c + d) / (c * d * (1 - b) * b) * (21 ** 2) / (a ** 2)
    return math.sqrt((c + d) * (1 - b) * b / (c * d * math.log(2)) * math.log2(inner))


def decoy_bounds(nZ, nX, mX, mu, p_mu, eps_sec):
    mu1, mu2, mu3 = mu
    if not (mu1 > mu2 + mu3 and mu2 > mu3 >= 0):
        raise ValueError("cuong do phai thoa mu1 > mu2 + mu3, mu2 > mu3 >= 0")
    log_term = math.log(21 / eps_sec)

    def pm(counts):
        tot = sum(counts)
        d = math.sqrt(tot / 2 * log_term)
        lo = [math.exp(mu[k]) / p_mu[k] * (counts[k] - d) for k in range(3)]
        hi = [math.exp(mu[k]) / p_mu[k] * (counts[k] + d) for k in range(3)]
        return lo, hi

    tau0 = sum(p_mu[k] * math.exp(-mu[k]) for k in range(3))
    tau1 = sum(p_mu[k] * math.exp(-mu[k]) * mu[k] for k in range(3))

    def s0_s1(counts):
        lo, hi = pm(counts)
        s0 = max(0.0, tau0 * (mu2 * lo[2] - mu3 * hi[1]) / (mu2 - mu3))
        s1 = tau1 * mu1 * (lo[1] - hi[2] - (mu2 ** 2 - mu3 ** 2) / mu1 ** 2 * (hi[0] - s0 / tau0)) \
            / (mu1 * (mu2 - mu3) - mu2 ** 2 + mu3 ** 2)
        return s0, s1

    sZ0, sZ1 = s0_s1(nZ)
    _, sX1 = s0_s1(nX)
    mlo, mhi = pm(mX)
    vX1 = tau1 * (mhi[1] - mlo[2]) / (mu2 - mu3)

    ok = sZ1 > 0 and sX1 > 0 and vX1 >= 0
    phi = float("nan")
    if ok:
        b = vX1 / sX1
        phi = min(0.5, b + _gamma(eps_sec, b, sX1, sZ1))
        ok = phi < 0.5
    return {"sZ0_L": sZ0, "sZ1_L": sZ1, "sX1_L": sX1, "vX1_U": vX1, "phiZ_U": phi,
            "tau0": tau0, "tau1": tau1, "ok": ok}


def key_length(bounds, leak_bits, eps_sec, eps_cor) -> int:
    """ell = floor(sZ0 + sZ1 (1 - h(phi)) - leak - 6 log2(21/eps_sec) - log2(2/eps_cor))"""
    if not bounds["ok"]:
        return 0
    val = (bounds["sZ0_L"] + bounds["sZ1_L"] * (1 - h2(bounds["phiZ_U"])) - leak_bits
           - 6 * math.log2(21 / eps_sec) - math.log2(2 / eps_cor))
    return max(0, math.floor(val))

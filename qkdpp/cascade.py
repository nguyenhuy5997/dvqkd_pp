"""
Sua loi Cascade (Bai 6.2), phien ban "song song theo vong":
moi vong hoi-dap, Bob gom TAT CA cac tim kiem nhi phan dang chay thanh MOT tin QUERY,
Alice tra MOT tin PARITY. So vong ~ so luot x log2(kich thuoc khoi), khong phai so loi.

Quy uoc: luot p dung hoan vi perm_p (sinh tu seed cong khai), khoi kich thuoc k_p = k0 * 2^p
tren chuoi da hoan vi. Vi tri trong mot luot luon tinh theo toa do DA HOAN VI cua luot do.

An toan khi sua: tim kiem ket thuc o mot doan 1 bit voi parity cua Alice da biet,
tuc la bit cua Alice. Bob GAN bit cua minh bang gia tri do (khong lat mu), nen khong bao gio
tao them loi, ke ca khi mot lan sua khac trong cung vong lam lech gia dinh cua tim kiem nay.
"""
import numpy as np


def make_perm(seed: int, p: int, n: int) -> np.ndarray:
    return np.random.default_rng([seed, p]).permutation(n)


def block_size(k0: int, p: int) -> int:
    return k0 * (1 << p)


def choose_k0(qber_est: float) -> int:
    return max(8, int(round(0.73 / max(qber_est, 1e-3))))


class CascadeAlice:
    """Alice chi tra loi parity tren chuoi cua minh (khong bao gio doi)."""

    def __init__(self, x: np.ndarray, seed: int, k0: int):
        self.x, self.seed, self.k0, self.n = x, seed, k0, len(x)
        self.prefix = {}
        self.leak = 0

    def _prefix(self, p):
        if p not in self.prefix:
            xp = self.x[make_perm(self.seed, p, self.n)].astype(np.int64)
            self.prefix[p] = np.concatenate([[0], np.cumsum(xp)]) & 1
        return self.prefix[p]

    def top_parities(self, p):
        pre = self._prefix(p)
        k = block_size(self.k0, p)
        starts = np.arange(0, self.n, k)
        ends = np.minimum(starts + k, self.n)
        par = (pre[ends] ^ pre[starts]).astype(np.uint8)
        self.leak += len(par)
        return par

    def answer(self, passes, starts, ends):
        out = np.empty(len(passes), np.uint8)
        for p in np.unique(passes):
            sel = passes == p
            pre = self._prefix(int(p))
            out[sel] = pre[ends[sel]] ^ pre[starts[sel]]
        self.leak += len(out)
        return out


class CascadeBob:
    def __init__(self, y: np.ndarray, seed: int, k0: int):
        self.y, self.seed, self.k0, self.n = y.copy(), seed, k0, len(y)
        self.perms, self.alice_top = [], []
        self.tasks = []          # moi task: [p, start, end, parity_Alice_cua_doan]
        self.leak = 0
        self.flips = 0
        self.rounds = 0
        self._pending = None

    def _par(self, p, s, e):
        return int(self.y[self.perms[p][s:e]].sum() & 1)

    def _bob_top(self, q):
        k = block_size(self.k0, q)
        return (np.add.reduceat(self.y[self.perms[q]], np.arange(0, self.n, k), dtype=np.int64) & 1).astype(np.uint8)

    def _set_bit(self, p, pos, abit):
        idx = self.perms[p][pos]
        if self.y[idx] != abit:
            self.y[idx] = abit
            self.flips += 1

    def start_pass(self, p, alice_top):
        assert p == len(self.perms)
        self.perms.append(make_perm(self.seed, p, self.n))
        self.alice_top.append(alice_top)
        self.leak += len(alice_top)

    def _refresh(self):
        while True:
            self.tasks = [t for t in self.tasks if self._par(t[0], t[1], t[2]) != t[3]]
            active = {(t[0], t[1] // block_size(self.k0, t[0])) for t in self.tasks}
            for q in range(len(self.perms)):
                k = block_size(self.k0, q)
                for b in np.nonzero(self._bob_top(q) != self.alice_top[q])[0].tolist():
                    if (q, b) not in active:
                        self.tasks.append([q, b * k, min(self.n, (b + 1) * k), int(self.alice_top[q][b])])
            single = [t for t in self.tasks if t[2] - t[1] == 1]
            if not single:
                return
            for t in single:
                self._set_bit(t[0], t[1], t[3])
            self.tasks = [t for t in self.tasks if t[2] - t[1] > 1]

    def make_queries(self):
        """Tra ve (passes, starts, ends) can hoi Alice, hoac None neu luot hien tai xong."""
        self._refresh()
        if not self.tasks:
            return None
        t = np.array(self.tasks, dtype=np.int64)
        mids = (t[:, 1] + t[:, 2]) // 2
        self._pending = mids
        return t[:, 0], t[:, 1], mids

    def apply_answers(self, a_left: np.ndarray):
        self.leak += len(a_left)
        self.rounds += 1
        # 1) quyet dinh tren cung mot anh chup cua y
        new_tasks, sets = [], []
        for (p, s, e, apar), mid, al in zip(self.tasks, self._pending.tolist(), a_left.tolist()):
            if self._par(p, s, mid) != al:
                s2, e2, ap2 = s, mid, al
            else:
                s2, e2, ap2 = mid, e, apar ^ al
            if e2 - s2 == 1:
                sets.append((p, s2, ap2))
            else:
                new_tasks.append([p, s2, e2, ap2])
        # 2) ap dung cac lan sua
        for p, pos, ab in sets:
            self._set_bit(p, pos, ab)
        self.tasks = new_tasks

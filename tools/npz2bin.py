"""
Convert simulator output (data/*_raw_{b}.npz) to the flat binary files the C programs read.

  python tools/npz2bin.py data            # converts every block found in data/

Format (little-endian), see c/src/protocol.h:
  alice_raw_{b}.bin : "QKDALC01" | u64 n | bit[n] u8 | basis[n] u8 | intensity[n] u8
  bob_raw_{b}.bin   : "QKDBOB01" | u64 n | idx[n] i64 | basis[n] u8 | bit[n] u8
"""
import glob
import os
import re
import struct
import sys

import numpy as np


def write(path, magic, columns):
    """columns: list of (array, dtype); all arrays have the same length n."""
    n = len(columns[0][0])
    with open(path, "wb") as f:
        f.write(magic + struct.pack("<Q", n))
        for a, dt in columns:
            assert len(a) == n
            f.write(np.ascontiguousarray(a, dtype=dt).tobytes())


def convert(data_dir):
    done = 0
    for p in sorted(glob.glob(os.path.join(data_dir, "alice_raw_*.npz"))):
        b = int(re.search(r"_(\d+)\.npz$", p).group(1))
        A = np.load(p)
        write(os.path.join(data_dir, f"alice_raw_{b}.bin"), b"QKDALC01",
              [(A["bit"], "u1"), (A["basis"], "u1"), (A["intensity"], "u1")])
        B = np.load(os.path.join(data_dir, f"bob_raw_{b}.npz"))
        write(os.path.join(data_dir, f"bob_raw_{b}.bin"), b"QKDBOB01",
              [(B["idx"], "<i8"), (B["basis"], "u1"), (B["bit"], "u1")])
        print(f"[npz2bin] block {b}: {len(A['bit']):,} pulses, {len(B['idx']):,} clicks")
        done += 1
    if not done:
        sys.exit(f"no alice_raw_*.npz in {data_dir}")


if __name__ == "__main__":
    convert(sys.argv[1] if len(sys.argv) > 1 else "data")

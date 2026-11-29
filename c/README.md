# C port of the DV-QKD post-processing

Port of `alice.py`, `bob.py` and `qkdpp/` to C11. **Wire-compatible with the Python version**: any mix
(C Alice ↔ Python Bob, Python Alice ↔ C Bob, C ↔ C) works and must give identical keys.

## Build

Needs gcc or clang (for `unsigned __int128`) and zlib.

| Platform | Install | Build |
|---|---|---|
| Windows (Cygwin) | Cygwin setup: packages `gcc-core`, `make`, `zlib-devel`. Put `<cygwin>\bin` on `PATH` (the .exe files need `cygwin1.dll`) | `make -C c` |
| Windows (MSYS2 UCRT64) | `pacman -S mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-zlib make` | `make -C c` |
| Ubuntu / Kria KV260 | `sudo apt install build-essential zlib1g-dev` | `make -C c` |
| Cross-compile for KV260 | aarch64 toolchain + aarch64 zlib in the sysroot | `make -C c CC=aarch64-linux-gnu-gcc` |

Outputs `c/build/qkd_alice`, `c/build/qkd_bob`, `c/build/qkd_test`.

## Run

```bash
make -C c test                                         # unit tests (reference values from the Python model)
python run_demo.py --alice-impl c --bob-impl c         # C <-> C
python run_demo.py --alice-impl c                      # C Alice <-> Python Bob
python run_demo.py --bob-impl c                        # Python Alice <-> C Bob
```

`run_demo.py` converts `data/*.npz` to the flat binary files the C programs read (`tools/npz2bin.py`),
then checks that both keys match and that the estimated bounds are on the safe side of the simulator's truth.

Two machines: `qkd_alice --bind 0.0.0.0 --port 50555 --data data --out out --config config.json` and
`qkd_bob --host <alice-ip> --port 50555 --data data --out out --config config.json --blocks N`.

## Layout

| File | Python counterpart | Notes |
|---|---|---|
| `src/channel.c` | `qkdpp/channel.py` | Framing, Wegman–Carter tags, sequence check, POSIX/Winsock sockets |
| `src/crypto.c` | `qkdpp/crypto.py` | `polyhash` mod 2^127−1 with `__int128`; Toeplitz via complex FFT + rounding check |
| `src/perm.c` | `np.random.default_rng([seed, p]).permutation` | SeedSequence + PCG64 + numpy shuffle, bit-exact |
| `src/cascade.c` | `qkdpp/cascade.py` | Same task order as Python; Bob's block parities kept incrementally |
| `src/estimation.c` | `qkdpp/estimation.py` | Same floating-point operation order so both sides get the same ℓ |
| `src/protocol.c` | `qkdpp/protocol.py` | Config, raw data files, timers, auth refill, JSON reports |
| `src/alice.c`, `src/bob.c` | `alice.py`, `bob.py` | Protocol state machines |
| `src/json.c` | `json` | Minimal parser/builder for headers, config and reports |

## Known limits (same as the Python model unless noted)

- Assumes a little-endian host (x86-64, Cortex-A53) for the int64/uint32 arrays inside zlib blobs.
- `os_random()` stands in for the hardware QRNG (Cascade seed, verification key, Toeplitz seed).
- `log`/`exp`/`pow` from different libm builds could make ℓ differ by one at a rounding boundary;
  Alice and Bob detect it in `CONFIRM` and abort the block. Both sides on the same libm (e.g. two KV260s) avoids it.
- No `--trace` in C yet; auth key pointer is not persisted; no socket timeouts.
- If Bob's own estimate fails while Alice's passes, Bob stops without telling Alice (inherited from `bob.py`).

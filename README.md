# `aion-verified-ledger-go`

[![CI & Contract Diff Gate](https://github.com/ltzmaxwell/aion-verified-ledger-go/actions/workflows/audit-gate.yml/badge.svg)](https://github.com/ltzmaxwell/aion-verified-ledger-go/actions/workflows/audit-gate.yml)

A standalone reference embedding of a **formally verified, zero-capability Aion batch-transfer ledger core** inside an existing Go service, paired with a **base-branch Contract & Capability Audit Diff PR gate** (`tools/auditdiff`).

- **Pinned compiler commit:** see [`AIONC_COMMIT`](AIONC_COMMIT) (`a5d1d29f7c1aedda19972e7d00d68ccddeca2366`).
- **Zero rewrite of the Go host:** Go keeps HTTP, DB, RPC, and orchestration; only the high-stakes money-conservation kernel is written in Aion (`~185 LOC`) and called in batches across a hardened C11 FFI boundary.

---

## 1. What Is Proved & Enforced

1. **Global Supply Conservation (`aion/ledger.ao`):**
   - Verified end-to-end by **Tier-1 (`aion-lia-smt-v2`) + Tier-2 Viper Silicon** (`overflow=true`, `vacuity=true`, `strict_ai=true`, `unknown=0`):
     `ensures seq_sum(balances, len(balances)) == seq_sum(old(balances), len(old(balances)))` across every transfer and every full batch.
   - `28` Viper-confirmed runtime checks elided (`--viper-opt`) with zero `unsafe`.
2. **Zero Ambient Capabilities & Zero Externs:**
   - `aion/aion.mod` enforces `caps strict`; `aionc audit` verifies `declared=[] reachable=[] complete=true externs=0`.
3. **Hardened Foreign Boundary (`ffi/ledger_ffi.c`):**
   - **Zero `requires` on exported entrypoint (`apply_batch_entry`):** an unverified C/Go caller can never violate an elided precondition.
   - **Compile-time `--atomic-rc` enforcement:** `#ifdef AION_SINGLE_THREADED -> #error` guarantees safe concurrent multi-goroutine Go calls.
   - **Copy-in / copy-out isolation:** no Aion Perceus RC pointers ever escape to Go; `aion_ledger_live_allocs()` returns `0` after every call.
   - **C-local trap fence (`setjmp`/`longjmp` strictly inside C, never crossing Go frames):** an unexpected runtime trap returns `ErrCoreTrapped` (`-99`) instead of killing the Go process.
4. **Anti-Gaming PR Gate (`tools/auditdiff` + `.github/workflows/audit-gate.yml`):**
   - Live GitHub Actions workflow in [`.github/workflows/audit-gate.yml`](.github/workflows/audit-gate.yml) (publishes the Contract & Capability Diff table directly to `$GITHUB_STEP_SUMMARY`).
   - Reads policy and baseline contracts **strictly from the trusted base branch** (never from the PR head; `pull_request` with zero secrets, never `pull_request_target`).
   - Blocks PRs that **weaken or delete `ensures` / `invariant` / `proof_assert`**, **add `requires` to the FFI entrypoint**, **introduce any new capability (`Net`, `Dir`, `OS`, ...)**, or **add `extern "C"`** — even when Viper Silicon still passes on the weakened PR!

---

## 2. Quick Run

```bash
make prove          # Tier-1 + Viper Silicon proof & certificate emission
make codegen        # Regenerate ffi/ledger_gen.c with --atomic-rc --viper-opt
make test           # Aion tests (0 leaks) + Go -race + C ASan/UBSan + auditdiff unit tests
make demo-tampered  # Watch auditdiff block a PR that deletes conservation & leaks 1 cent/tx
make bench          # Batch size benchmark: Pure Go vs Aion cgo (flat & wire)
```

---

## 3. Measured Batch Performance (Apple M5, `darwin/arm64`, Go 1.26.5, Clang 21)

256 accounts, random valid transfers, 0 Go heap allocations (`0 B/op`, `0 allocs/op`):

| Batch Size (`nTx`) | Pure Go (`ApplyBatchGo`) | Aion Stateless (`ApplyBatchAion`, cgo) | **Aion Stateful (`Handle.ApplyBatch`, cgo)** | Aion Wire (`ApplyBatchWireAion`, cgo) | Handle Throughput |
| ---: | ---: | ---: | ---: | ---: | ---: |
| `1` | `173.8 ns` | `918.7 ns` | **`557.0 ns`** | `1,074 ns` | `1.8M tx/s` |
| `10` | `174.4 ns` | `990.1 ns` | **`594.1 ns`** | `1,156 ns` | `16.8M tx/s` |
| `100` | `338.7 ns` | `1,500 ns` | **`1,104 ns`** | `2,091 ns` | `90.6M tx/s` |
| `1,000` | `2,027 ns` | `6,579 ns` | **`6,207 ns`** | `10,607 ns` | `161.1M tx/s` |
| `10,000` | `21,359 ns` | `70,880 ns` | **`48,816 ns`** | `86,394 ns` | **`204.9M tx/s`** |

- **Stateful `Handle` (`ledger/ledger_handle.go`):** keeps balances resident inside Aion memory, reuses pre-allocated scratch buffers (zero per-batch `malloc`/`free`), serializes per-handle access safely across goroutines, and permanently **poisons the handle** (`ErrHandlePoisoned`) if an internal trap ever fires. At `tx=10,000`, `Handle.ApplyBatch` is **1.45× faster** than stateless cgo and within **2.28×** of plain Go (`4.88 ns/tx` = **205M verified transfers/sec**).
- **Why `--viper-opt` matters:** without `--viper-opt`, `old(balances)` postcondition checks keep RC=2 and trigger `O(N)` CoW clones (`1.35 ms` at `tx=10,000`); `--viper-opt` eliminates proven postcondition snapshots for a **28× speedup**.

---

## 4. Zero-POSIX Freestanding C11 & WebAssembly (`wasm32`) Support

Using `aionc emit-c --freestanding --no-main --viper-opt` (introduced in [`ltzmaxwell/aion#87`](https://github.com/ltzmaxwell/aion/pull/87)):
- [`ffi/ledger_wasm_gen.c`](ffi/ledger_wasm_gen.c) (**34 KB**, down from 155 KB) depends **only** on `<stdint.h>`, `<stddef.h>`, `<stdbool.h>`, and `<limits.h>` — zero POSIX, zero libc, zero WASI.
- [`ffi/ledger_wasm.c`](ffi/ledger_wasm.c) exports `alloc_buf`, `free_buf`, `live_allocs`, and `apply_batch_wire` over linear memory (`__builtin_wasm_memory_grow`) and compiles with `clang --target=wasm32 -O2 -std=c11 -ffreestanding -c` into a **5.3 KB** `wasm32` object file ready for `wasm-ld` + pure-Go `wazero` execution.

---

## 5. Honest TCB & Architectural Findings for Future `aionc build --lib`

**Trusted Computing Base (what must be trusted for the proof to hold):**
- Pinned `aionc` frontend, prover, Viper emitter, and C11 code generator (`AIONC_COMMIT`);
- Viper Silicon + Z3 SMT solver;
- Host C11 compiler (`clang`) and the FFI wrapper [`ffi/ledger_ffi.c`](ffi/ledger_ffi.c);
- Base-branch CI policy ([`aion/audit_policy.json`](aion/audit_policy.json)) and `tools/auditdiff`.

**Concrete compiler improvements landed in [`ltzmaxwell/aion#87`](https://github.com/ltzmaxwell/aion/pull/87) directly from building this embedding:**
1. **Fixed `aionc audit --viper` ghost/`seq_sum` discharge parity** with `aionc check --viper` (plus `--no-viper-daemon`).
2. **Added first-class `aionc emit-c [--freestanding] [--no-main]`**, removing the `CC=capture_c.sh` workaround and unlocking 5.3 KB zero-POSIX `wasm32` builds for pure zero-capability cores.
3. **Remaining `aionc build --lib` design criteria validated here:** default `--atomic-rc` (or per-handle single-threaded isolation), mandatory zero-`requires` / runtime-rechecked exported entrypoints, no dead-code elimination of exported symbols, and built-in trap fences returning error codes instead of `exit(1)`.

---

## 6. License

The Go/C embedding wrapper, tests, and `tools/auditdiff` in this repository are licensed under the [MIT License](LICENSE). The pinned Aion compiler (`aionc`) fetched from [`ltzmaxwell/aion`](https://github.com/ltzmaxwell/aion) is governed by its own repository license.

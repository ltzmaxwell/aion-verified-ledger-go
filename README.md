# `aion-verified-ledger-go`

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
4. **Anti-Gaming PR Gate (`tools/auditdiff` + `ci/audit-gate.yml`):**
   - Copy [`ci/audit-gate.yml`](ci/audit-gate.yml) to `.github/workflows/audit-gate.yml` to enable the hardened GitHub Actions gate.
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

| Batch Size (`nTx`) | Pure Go (`ApplyBatchGo`) | Aion Verified Core (`ApplyBatchAion`, cgo) | Aion Wire (`ApplyBatchWireAion`, cgo) | Throughput (Aion cgo) |
| ---: | ---: | ---: | ---: | ---: |
| `1` | `101.5 ns` | `552.8 ns` | `655.9 ns` | `1.8M tx/s` |
| `10` | `113.5 ns` | `583.7 ns` | `804.1 ns` | `17.1M tx/s` |
| `100` | `232.3 ns` | `1,072 ns` | `1,313 ns` | `93.3M tx/s` |
| `1,000` | `1,278 ns` | `4,555 ns` | `6,344 ns` | `219.5M tx/s` |
| `10,000` | `12,026 ns` | `48,203 ns` | `55,111 ns` | `207.5M tx/s` |

- Without `--viper-opt`, `old(balances)` postcondition checks caused RC=2 copy-on-write slice cloning (`1.35 ms` at `tx=10,000`); enabling `--viper-opt` eliminated the proven postcondition clones and sped up `tx=10,000` by **28×** (`48.2 µs`).
- Remaining ~4× gap vs plain Go at `tx=10,000` (`4.8 ns/tx` vs `1.2 ns/tx`) is the copy-in/copy-out boundary + `--atomic-rc` uniqueness check. At **~200M verified tx/s** (`48 µs` per 10k batch), the boundary cost is negligible next to any DB or RPC call.

---

## 4. Honest TCB & Architectural Findings for Future `aionc build --lib`

**Trusted Computing Base (what must be trusted for the proof to hold):**
- Pinned `aionc` frontend, prover, Viper emitter, and C11 code generator (`AIONC_COMMIT`);
- Viper Silicon + Z3 SMT solver;
- Host C11 compiler (`clang`) and the ~140-line FFI wrapper [`ffi/ledger_ffi.c`](ffi/ledger_ffi.c);
- Base-branch CI policy ([`aion/audit_policy.json`](aion/audit_policy.json)) and `tools/auditdiff`.

**Concrete engineering lessons uncovered by building this handwritten embedding first (before touching `aionc/src/`):**
1. **`aionc audit --viper` vs `check --viper` parity gap:** `aionc check --viper` discharges Tier-1 `unknown` ghost/`seq_sum` obligations via Viper Silicon (`status=proven, unknown=0`), whereas `aionc audit --viper` currently clears only `tier2_pending` and leaves those 6 ghost obligations as `unknown` (`status=partial`). Until fixed in `src/audit.go`, `tools/auditdiff` runs both `aionc audit` (capability/extern/termination) and `aionc check --viper` (full Silicon proof).
2. **WASM (`wazero`) blocked by monolithic POSIX C runtime prelude:** `aionc`'s generated C11 prelude (~155 KB) unconditionally includes POSIX `<sys/socket.h>`, `<pthread.h>`, `<sys/un.h>`, `<unistd.h>` even for zero-capability pure packages. Splitting a freestanding pure-compute C runtime prelude (no POSIX headers when capabilities are empty) is the prerequisite for compiling Aion verified cores cleanly to `wasm32` / `wazero` (avoiding `cgo` entirely).
3. **`--viper-opt` is mandatory for `old(slice)` contracts in hot loops:** otherwise runtime postcondition snapshots bump Perceus RC to 2 and trigger `O(N)` CoW clones on every write.
4. **First-class `aionc build --lib` requirements proven here:** must default to `--atomic-rc`, reject/recheck `requires` on exported symbols, emit non-`main` symbols without tree-shaking exported functions, and wire a C-local trap fence instead of calling `exit(1)`.

---

## 5. License

The Go/C embedding wrapper, tests, and `tools/auditdiff` in this repository are licensed under the [MIT License](LICENSE). The pinned Aion compiler (`aionc`) fetched from [`ltzmaxwell/aion`](https://github.com/ltzmaxwell/aion) is governed by its own repository license.

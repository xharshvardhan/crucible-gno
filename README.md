# Crucible

**Deterministic Property-Based Fuzzer, Stateful Invariant Prover, Gno v1.8 Threat-Class Auditor & On-Chain Invariant Bounty Arena for Gno.land.**

> Built for the **Gno.land Gnome Tavern Hackathon** — 100% Go standard library (zero external Go dependencies) + native Gno `v1.8.1`.

---

## Live on Gno.land Onyx Testnet (`onyx-1`)

Both the pure-Gno fuzzing library (`p/.../crucible`) and the Proof-of-Fuzzing & Invariant Bounty Arena realm (`r/.../crucible`) are **deployed and seeded live on Onyx Testnet (`onyx-1`)**:

| Surface | Live `gnoweb` URL |
|---|---|
| **Crucible Arena Dashboard** | https://onyx.testnets.gno.land/r/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible |
| **Pure Gno Fuzzing Library** | https://onyx.testnets.gno.land/p/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible |
| **Realm Verification Passport** | https://onyx.testnets.gno.land/r/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible:realm/gno.land/r/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible |
| **Active 1 GNOT Invariant Bounty (#1)** | https://onyx.testnets.gno.land/r/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible:challenge/1 |
| **Hunter Leaderboard** | https://onyx.testnets.gno.land/r/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible:leaderboard |
| **Inline SVG Verification Badge** | https://onyx.testnets.gno.land/r/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible:badge/gno.land/r/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible |

### Verified Onyx (`onyx-1`) On-Chain Transactions

| Action | Block Height | Transaction Hash |
|---|---:|---|
| Deploy `gno.land/p/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible` | `1614991` | `FOf8RDnACsy197RBC5jP7oMUYldBj0F5X2+JPmm4q7k=` |
| Deploy `gno.land/r/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible` | `1615046` | `6W09GZilSggsGRPhiRbQ1KVZiRkQ8Y+jyQiMrXyYhgI=` |
| `RegisterRealm` (live Source SHA-256 `99c0d91a...`) | `1615057` | `t8gQ74gREeNwfrwJsYnzNhjO+w0oSHhEzin2P/5ktmI=` |
| `SubmitReport` (Proof-of-Fuzzing attestation — `VERIFIED`, `100/100`) | `1615058` | `N9xJ08M28ZYeQrFgjSRIw8fygob5U7J7l0C5FHmBDWk=` |
| `CreateChallenge` (`1000000ugnot` escrowed invariant bounty #1) | `1615059` | `vbTCCWA4M6hTLzoxrZGmfr0Dqlepk/BXeKa9/DZ/res=` |

Audit our live deployed Onyx realm directly from chain via ABCI:
```bash
./bin/crucible analyze gno.land/r/g1syk24nl866twj9kyu7f0wvt72jg4js692f2mj5/crucible --rpc onyx
# -> Security Score: 100/100 (Grade A+) | Critical: 0 | High: 0 | Medium: 0 | Low: 0
```

---

## Why Crucible?

Run `gno test --help` on Gno `v1.8.1`:

> *"Benchmark and fuzz functions aren't supported yet."*

Mature smart contract ecosystems rely on property-based fuzzing, counterexample shrinking, and stateful invariant testing (Foundry Fuzz / Echidna / Medusa on EVM; Trident / Proptest on Solana). Meanwhile, Gno v1.8's capability-oriented interrealm security model (`cur realm`, `cross(cur)`, `cur.Previous().IsUserCall()`, `rlm.IsCurrent()`, Borrow Rules D1–D3, persisted `banker.Banker` capabilities, and Gno's official 5-class threat taxonomy) introduces bug classes that standard Go linters cannot see.

**Crucible** closes both gaps end-to-end across three composable layers:

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ LAYER 3: Pure-Go CLI, AST Auditor, Web Studio & MCP Server (cmd/crucible)    │
│                                                                              │
│  ┌────────────────┐  ┌─────────────────────┐  ┌───────────────────────────┐  │
│  │ ABCI RPC Client│  │ Gno v1.8 AST Auditor│  │ Auto-Harness Synthesizer  │  │
│  │ vm/qfile       │─▶│ 11 Threat-Class     │─▶│ Parses (cur realm, ...)   │  │
│  │ vm/qfuncs      │  │ Rules (CRU-001..011)│  │ Emits revive()-aware      │  │
│  │ vm/qrender     │  │ Classes 1a, 2, 3, 4 │  │ *_fuzz_test.gno harnesses │  │
│  │ Onyx + Mainnet │  │ Banker, MsgRun, Det │  └─────────────┬─────────────┘  │
│  └────────────────┘  └─────────────────────┘                │                │
│                                                             ▼                │
│  ┌────────────────┐  ┌─────────────────────┐  ┌───────────────────────────┐  │
│  │ Web Studio UI  │  │ MCP Server (stdio)  │  │ Real GnoVM Fuzz Runner    │  │
│  │ embed.FS SPA   │  │ JSON-RPC 2.0 (5)    │  │ Invokes `gno test -v .`   │  │
│  │ One-click scan │  │ Claude/Cursor/Gemini│  │ Gas + SHA-256 attestation │  │
│  └────────────────┘  └─────────────────────┘  └─────────────┬─────────────┘  │
└─────────────────────────────────────────────────────────────┼────────────────┘
                                                              │ runs / attests
┌─────────────────────────────────────────────────────────────▼────────────────┐
│ LAYER 1: Pure Gno Fuzzing Library — gno/p/crucible                           │
│  • SplitMix64 deterministic PRNG (NewRNG) + boundary-biased generators       │
│  • Property runner (ForAllInt64, ForAllPairInt64, ForAllString) + recover()  │
│  • Automatic shrinking (binary search for ints, ddmin for strings/traces)    │
│  • Multi-actor stateful invariant runner (RunCampaign + sequence shrinking)  │
│  • Canonical SHA-256 Proof-of-Fuzzing digest (ComputeReportDigest)           │
└──────────────────────────────────────────────────────────────────────────────┘
                                                              │ attests & stakes
┌─────────────────────────────────────────────────────────────▼────────────────┐
│ LAYER 2: On-Chain Registry & Invariant Bounty Arena — gno/r/crucible         │
│  • Proof-of-Fuzzing Registry + Trust Scores (0..100) + composable query APIs │
│    (IsVerified, GetTrustScore, GetRealmSummary, GetChallenge, EscrowTotal)   │
│  • Escrowed ugnot Invariant Bounty Arena:                                    │
│    CreateChallenge (EOA-gated via IsUserCall) -> SubmitBreak -> AcceptBreak  │
│    (CEI-ordered atomic payout with ephemeral banker) / RejectBreak / Cancel  │
│  • Native gnoweb UI: Dashboard, Realm Passport, Challenge Log, Leaderboard,  │
│    and inline SVG verification badges                                        │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## Gno v1.8 Threat-Class Rules (`internal/analyzer`)

Grounded in Gno.land's official interrealm threat model (`docs/resources/gno-security.md` & `chain/banker`):

| Rule | Gno Threat Class | Severity | What It Detects |
|---|---|---|---|
| `CRU-001` | Class 1a (`cur-disclosure`) | CRITICAL | `cur` forwarded as a non-first argument or interface/func parameter declaring `realm` after position 0 |
| `CRU-002` | Class 2 (`designation-forgery`) | CRITICAL | Exported crossing function trusting a caller-supplied `address` / `pkgPath` identity parameter instead of `cur.Previous()` |
| `CRU-003` | Class 2 (`unchecked-secondary-realm`) | CRITICAL | Non-crossing helper using a secondary `realm` parameter without validating `rlm.IsCurrent()` |
| `CRU-004` | Payment Guard (`MsgRun` Bypass) | CRITICAL | `unsafe.OriginSend()` guarded with `IsUser()` instead of `IsUserCall()`, or missing `IsUserCall()` guard |
| `CRU-005` | Persisted Banker Capability | HIGH | `banker.Banker` stored in package state or struct field instead of minted ephemerally per call |
| `CRU-006` | Ephemeral `realm` Persistence | CRITICAL | `realm`-typed package variable or struct field (panics on finalize: `refusePersistRealmHIV`) |
| `CRU-007` | Class 3 (`impl-substitution`) | HIGH | Exported crossing function accepting an open interface parameter without canonical concrete type assertion |
| `CRU-008` | Class 4 (`closed-over-authority`) | HIGH | Exported entrypoint accepting `func(...)` callbacks or storing function values in realm state |
| `CRU-009` | Aliased Mutable Pointer Leak | MEDIUM | Exported getter returning a pointer/slice to internal mutable realm state (D2 borrow-back surface) |
| `CRU-010` | Determinism / Platform Hazards | MEDIUM | `math.MaxInt`/`math.MinInt`, floats in state-mutating paths, or `cap()` branching |
| `CRU-011` | Locked Funds / Missing Amount Guard | HIGH | `unsafe.OriginSend()` without withdrawal path, or unchecked negative/zero transfer amount |

Our own on-chain realm (`gno/r/crucible`) dogfoods every rule (**0 findings, Score 100/100, Grade A+**) and ships with a 60-step randomized multi-actor GnoVM invariant test (`TestEscrowConservationInvariant`) proving `EscrowTotal() == sum(openChallengeRewards)` across every state transition.

---

## Quickstart

### Prerequisites
- **Go 1.26+** (zero external Go module dependencies — builds offline with stdlib only)
- **Gno `v1.8.1`** (`gno` + `gnokey` + `GNOROOT`) to execute native GnoVM fuzz tests and deploy to Onyx Testnet

### 1. Build & Run All Tests (Go + Native GnoVM)

```bash
# Run all Go unit & integration tests (7 packages)
go test -v ./...

# Build the CLI binary
go build -o bin/crucible ./cmd/crucible

# Run all 4 native GnoVM test suites (12 test functions total)
cd gno && gno test -v ./p/crucible ./r/crucible ./demo/safe_vault ./demo/vuln_vault
```

### 2. Audit Local Realms & Live Onyx Testnet Realms

```bash
# Intentionally vulnerable demo vault -> 7 findings (Score 0/100, Grade F)
./bin/crucible analyze ./gno/demo/vuln_vault

# Hardened safe vault -> 0 findings (Score 100/100, Grade A+)
./bin/crucible analyze ./gno/demo/safe_vault

# Dogfood our own on-chain Arena realm -> 0 findings (Score 100/100, Grade A+)
./bin/crucible analyze ./gno/r/crucible

# Fetch & audit ANY live realm straight from Onyx Testnet (onyx-1) via Tendermint2 ABCI!
./bin/crucible analyze gno.land/r/sys/users --rpc onyx
```

<details>
<summary>Sample Output: <code>crucible analyze ./gno/demo/vuln_vault</code></summary>

```text
Crucible Gno v1.8 Security Audit — ./gno/demo/vuln_vault
Package: vulnvault | Files: 1 | Source SHA-256: 90ddac7c9726ea41
Security Score: 0/100 (Grade F) | Critical: 2 | High: 4 | Medium: 1 | Low: 0
Exported Entrypoints: 5

[CRITICAL] CRU-004 (Payment Guard — MsgRun Bypass) — vault.gno:32
  Title: Deposit guards OriginSend() with IsUser() instead of IsUserCall()
  Fix:   Replace `cur.Previous().IsUser()` with `if !cur.Previous().IsUserCall() { panic("only EOA MsgCall") }`.

[CRITICAL] CRU-002 (Class 2 — designation-forgery) — vault.gno:45
  Title: Crossing function WithdrawFor trusts caller-supplied identity parameter `user address`
  Fix:   Remove `user address` from WithdrawFor and derive the authenticated caller via `caller := cur.Previous().Address()`.

[HIGH] CRU-008 (Class 4 — closed-over-authority) — vault.gno:14
[HIGH] CRU-005 (Banker Capability Persistence) — vault.gno:15
[HIGH] CRU-011 (Missing Amount Bound Guard) — vault.gno:45
[HIGH] CRU-008 (Class 4 — closed-over-authority) — vault.gno:61
[MEDIUM] CRU-009 (Aliased Mutable Pointer Leak (D2 Borrow-Back)) — vault.gno:23
```

</details>

### 3. Synthesize & Execute Real GnoVM Fuzzing

```bash
# Auto-synthesize a revive()-aware multi-actor fuzz harness (*_fuzz_test.gno)
./bin/crucible synth ./gno/demo/safe_vault --seed 42 --runs 128

# Execute on real GnoVM -> reports gas used, canonical SHA-256 digest & gnokey attestation cmd
./bin/crucible fuzz ./gno/demo/safe_vault --seed 42 --runs 128
```

```text
Crucible GnoVM Fuzz Run — gno.land/r/demo/safe_vault [PASS]
GnoVM: gno version: v1.8.1 | Elapsed: 525ms | Total Gas: 21470593
  [PASS] TestSafeVaultStatefulInvariants (0.00s, gas=21470593)

Canonical Proof-of-Fuzzing SHA-256: 4ab60ba56422bac3cce09abf9b0e5052b6d5fc1b3c4e39a8010e298338b95db3
On-Chain Attest Command:
  gnokey maketx call -pkgpath "gno.land/r/crucible/arena" -func SubmitReport ...
```

### 4. Launch the Interactive Web Studio

```bash
./bin/crucible serve
# Open http://127.0.0.1:8787
```

Includes one-click presets for local demo vaults, `r/crucible`, `p/crucible`, and live Onyx Testnet (`onyx-1`) realms, displaying live Threat-Class findings, synthesized Gno fuzz harnesses, and real GnoVM test runs + attestation commands.

### 5. Connect the MCP Server to AI Coding Agents

`crucible mcp` serves **5 JSON-RPC 2.0 MCP tools** over stdio (`crucible_fetch_realm`, `crucible_analyze_realm`, `crucible_synth_harness`, `crucible_run_fuzz`, `crucible_attest_command`):

```json
{
  "mcpServers": {
    "crucible": {
      "command": "/path/to/crucible",
      "args": ["mcp"]
    }
  }
}
```

### 6. Deploy to Gno.land Onyx Testnet (`onyx-1`)

Fund a local `gnokey` address at `https://faucet.gno.land` (select **Onyx Faucet / `onyx-1`**), then run:

```bash
chmod +x scripts/deploy_onyx.sh
KEY_NAME=crucible-onyx NAMESPACE=<your-g1-address-or-username> ./scripts/deploy_onyx.sh
```

By default (`SEED=1`), `scripts/deploy_onyx.sh` deploys both `gno.land/p/<namespace>/crucible` and `gno.land/r/<namespace>/crucible`, then broadcasts 3 live seed transactions (`RegisterRealm`, `SubmitReport`, and an escrowed `1 GNOT` `CreateChallenge`). Set `SEED=0` to deploy packages only.

---

## Using `p/crucible` Inside Any Gno Project

Import Crucible's pure Gno library directly inside any `*_test.gno` file to run deterministic property tests and stateful multi-actor invariant campaigns with automatic counterexample shrinking:

```go
res := crucible.ForAllInt64("no_overflow", 42, 500, -100000, 100000, func(v int64) (bool, string) {
    // assert your realm property; panics are caught and inputs automatically binary-shrunk
    return true, ""
})

camp := crucible.RunCampaign(crucible.CampaignConfig{
    SuiteName:  "gno.land/r/myuser/vault",
    Seed:       20261218,
    Sequences:  100,
    MaxSteps:   25,
    Reset:      resetState,
    Actions:    actions,    // randomized multi-actor operations
    Invariants: invariants, // checked after every single step; failing traces ddmin-shrunk!
})
```

---

## Repository Structure

| Path | Description |
|---|---|
| `cmd/crucible/` | Unified pure-Go CLI (`fetch`, `analyze`, `synth`, `fuzz`, `attest`, `serve`, `mcp`) |
| `internal/rpc/` | Tendermint2 ABCI JSON-RPC client (`vm/qfile`, `vm/qfuncs`, `vm/qrender`) for Onyx, Mainnet & Local |
| `internal/analyzer/` | 11-rule Gno v1.8 Threat-Class AST security analyzer (`CRU-001`–`CRU-011`) |
| `internal/synth/` | AST-driven `revive()`-aware multi-actor Gno fuzz harness synthesizer |
| `internal/runner/` | Real GnoVM (`gno test`) execution engine, gas parser & canonical SHA-256 attestor |
| `internal/server/` | Zero-build embedded single-page Web Studio (`embed.FS`) + HTTP JSON API |
| `internal/mcp/` | JSON-RPC 2.0 Model Context Protocol server over stdio (5 tools) |
| `gno/p/crucible/` | Pure Gno fuzzing & stateful invariant library (`SplitMix64`, shrinking, `RunCampaign`, SHA-256 digest) |
| `gno/r/crucible/` | On-chain Proof-of-Fuzzing Registry, escrowed `ugnot` Invariant Bounty Arena & `gnoweb` UI |
| `gno/demo/vuln_vault/` | Intentionally vulnerable vault demonstrating 6 threat-class findings + negative-withdraw exploit |
| `gno/demo/safe_vault/` | Hardened vault scoring 100/100 and passing 80-step GnoVM stateful invariant fuzzing |
| `scripts/deploy_onyx.sh` | One-command Onyx Testnet (`onyx-1`) deployment + arena seeding script |

---

## License

[MIT](LICENSE)

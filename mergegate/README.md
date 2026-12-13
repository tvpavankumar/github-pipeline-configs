# MergeGate — 4-Stage Automated Verification Harness

**MergeGate** converts manual AI code-review checklists into an automated **4-stage verification loop** with a **1-screen Verification Receipt** (`port 8090`, strictly `127.0.0.1`) and a **3-retry / duplicate-diff circuit breaker**.

Built with **zero external Python dependencies** (Python 3 stdlib + compiled Rust `sec-verify.exe`).

---

## Why MergeGate Exists

When AI coding agents write code in minutes, engineers become the review bottleneck. Reviewing raw 500-line diffs manually leads either to slow PRs or rubber-stamped regressions. MergeGate enforces four automated gates before a human ever looks at the PR:

| Stage | Gate Name | What It Checks | Anti-Cheat / Reliability Control |
| :---: | :--- | :--- | :--- |
| **1** | **Static, Security & Anti-Tampering** | Runs compiled Rust `sec-verify.exe all --skip-tests` (secrets, privacy/GMS/STUN bans, security hygiene, CI integrity) + Git diff test guards | **Test-Tampering Guard** blocks deleted/weakened assertions in existing tests; **Hollow-Test Guard** blocks new test functions without assertions |
| **2** | **Public Tests & Hard Coverage Bar** | Auto-detects Node `.mjs` (`node --test --experimental-test-coverage`), Python (`trace.Trace`), Gradle `:core:test`, or Rust `cargo test` | Blocks merge if any public test fails or measured line coverage drops below `--min-coverage` (default `80%`) |
| **3** | **External Held-Out Test Vault** | Copies hidden tests from `~/.mergegate-vault/<repo-name>/` into an isolated temp sandbox and executes `vault_check.py` or `vault_check.mjs` | Tests live **outside the repo** so coding agents cannot read or overfit to them; only sanitized `VAULT_PASS:` / `VAULT_FAIL:` hints are returned |
| **4** | **Verification Receipt & Circuit Breaker** | Logs every run to SQLite (`mergegate/data/mergegate.db`), emits a dark-theme 1-screen HTML Receipt, and tracks retries | **Circuit Breaker** escalates to `STUCK_ESCALATION` on **3 consecutive failures** or **identical diff hash repeated** (prevents infinite agent thrashing) |

---

## Quick Start (Local CLI)

### 1. Run all 4 stages on a repository
```powershell
python "C:\Projects\github\tvpavankumar\github-pipeline-configs\mergegate\mergegate.py" run `
  --repo "C:\Projects\github\tvpavankumar\playgrounds\policygate-ai" `
  --min-coverage 80
```

#### CLI Options for `run`
| Flag | Default | Description |
| :--- | :--- | :--- |
| `--repo <path>` | *(required)* | Target repository directory |
| `--min-coverage <float>` | `80.0` | Minimum line coverage percentage required by Stage 2 |
| `--vault <dir>` | `~/.mergegate-vault` (or `MERGEGATE_VAULT_DIR`) | Custom Held-Out Vault root directory |
| `--allow-test-edits` | `false` | Explicitly allow modifying existing test assertions (human override) |
| `--reset-breaker` | `false` | Reset consecutive-failure / duplicate-diff circuit breaker history for the repo |

### 2. Open the 1-Screen Verification Receipt Dashboard
```powershell
python "C:\Projects\github\tvpavankumar\github-pipeline-configs\mergegate\mergegate.py" dashboard --port 8090
```
Open `http://127.0.0.1:8090` in your browser to inspect recent runs, coverage, circuit-breaker status, and open individual 1-screen HTML receipts (also written directly to `mergegate/data/receipts/<repo>-latest-receipt.html`).

---

## External Held-Out Test Vault Convention

Hidden regression tests live **outside** your project repo so AI coding agents working inside the repo cannot inspect or weaken them:

```text
~/.mergegate-vault/
├── playstation_mirror_receiver/
│   └── vault_check.mjs
├── policygate-ai/
│   └── vault_check.py
└── android_firestick_mirror_receiver/
    └── vault_check.py
```

### Vault Script Contract
- MergeGate copies `~/.mergegate-vault/<repo-name>/` to a temporary sandbox directory and passes the target repo path via both `argv[1]` and `MERGEGATE_TARGET_REPO`.
- Print one line per check:
  - `VAULT_PASS: <short check name>`
  - `VAULT_FAIL: <short check name> — <sanitized hint without revealing test source>`
- Exit `0` when all checks pass, non-zero otherwise.
- Stage 3 strips absolute paths and any non-`VAULT_FAIL:` stack trace lines so hidden test assertions are never leaked to an agent.

---

## Reusable GitHub Actions Workflow

Call `.github/workflows/reusable-mergegate.yml` from any repository:

```yaml
name: MergeGate Verification
on:
  pull_request:
  push:
    branches: [main]

jobs:
  mergegate:
    uses: tvpavankumar/github-pipeline-configs/.github/workflows/reusable-mergegate.yml@main
    with:
      min-coverage: "80"
      # Optional: private vault repo containing <repo-name>/vault_check.py|mjs
      vault-repo: "tvpavankumar/mergegate-private-vault"
    secrets:
      VAULT_READ_TOKEN: ${{ secrets.VAULT_READ_TOKEN }}
```

Each CI run uploads `mergegate-verification-receipt` as a workflow artifact for 30-second PR review.

---

## Running MergeGate's Own Unit Tests

```powershell
python "C:\Projects\github\tvpavankumar\github-pipeline-configs\mergegate\tests\test_mergegate.py"
```

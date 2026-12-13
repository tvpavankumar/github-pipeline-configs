# github-pipeline-configs

Centralized cross-OS Rust pre-push security verifier (`sec-verify`), PowerShell fallback scripts, Git hooks, and reusable **GitHub Actions** + **GitLab CI** security/compliance pipelines shared across all `tvpavankumar` repositories.

---

## Architecture

### 1. Cross-OS Rust CLI (`rust-verifier/` -> `sec-verify`) — Primary

[`rust-verifier/`](rust-verifier/) implements **`sec-verify`**, a fast, single-binary, **100% pure Rust standard library (`std`)** CLI with **zero external crates** in `Cargo.toml`:

- **Instant offline builds** on Windows, macOS, and Linux (`cargo test` / `cargo build --release`)
- **Zero third-party supply-chain CVEs** inside our own security verifier
- **Fearless parallel execution**: Checks 1–4 run concurrently via `std::thread::scope`, followed by Check 5 (`test`) sequentially
- **Educational source code**: Annotated with concise `// Rust concept:` notes covering ownership, borrowing, enums, `Result`, `Command`, and scoped threads

| Check | Subcommand | Purpose | Preferred Tool (Auto-Detected) | Built-In Pure-Rust Fallback |
| :---: | :--- | :--- | :--- | :--- |
| **1** | `secrets` | Secret, token, private key & sensitive file detection | `gitleaks` (`--no-git` if no `.git`) | Always-on scanner for `.env`, `.env.local`, `keystore.properties`, `*.jks`, `*.keystore`, `*.p12`, `*.pem`, Google/GitHub/OpenAI/Stripe/AWS keys, private keys, and hardcoded secrets (auto-redacted) |
| **2** | `deps` | Dependency CVE & supply-chain audit | `trivy` or `osv-scanner` | Emits install hint (`WARN`), runs `npm audit --omit=dev --audit-level=high` & `pip-audit`, and **always** flags unpinned Gradle dynamic `+` versions (`*.gradle`, `*.gradle.kts`, `libs.versions.toml`) |
| **3** | `sast` | SAST & optional TwinCast store/privacy compliance gate | `semgrep` (`--config auto --error`) | Always-on scanner for DOM XSS (`.innerHTML`), Python RCE (`sympify`, `eval`, `shell=True`), unbound Swift `NWListener`, Node `child_process.exec`, and TwinCast compliance (`com.google.android.gms`, payment links, `stun:`/`turn:`) |
| **4** | `config` | Platform manifest, CI & repo config hardening | Built-in Rust auditor | Audits `AndroidManifest.xml`, iOS `Info.plist` ATS, Web CSP `<meta>`, `.gitignore` hygiene, GitHub Actions top-level `contents: write`, and Android release debug-signing fallback |
| **5** | `test` | Auto-detected unit test execution | Native project runner | Runs `npm test`, Gradle `:core:test` (auto-selecting JDK 20 on Windows when needed), `cargo test`, `pytest`, or logs macOS CI note for SwiftPM on Windows |

### Building & Testing `sec-verify`

```powershell
# Ensure Rust cargo bin is on PATH (Windows)
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

cd rust-verifier

# Run all unit tests
cargo test

# Build optimized stripped release binary (~300-500 KB)
cargo build --release
```

### `sec-verify` CLI Subcommands

```powershell
# Run all 5 checks (Checks 1-4 in parallel + Check 5 unit tests)
.\rust-verifier\target\release\sec-verify.exe all --repo C:\Projects\github\tvpavankumar\my-app

# Default subcommand is 'all' (optional to omit)
.\rust-verifier\target\release\sec-verify.exe --repo . --skip-tests --fail-on-warn

# Force TwinCast compliance checks (GMS-free, no STUN/TURN, no external payment links)
.\rust-verifier\target\release\sec-verify.exe all --repo C:\Projects\github\tvpavankumar\android_mirror_sender --twincast

# Run a single check
.\rust-verifier\target\release\sec-verify.exe secrets --repo .
.\rust-verifier\target\release\sec-verify.exe deps --repo .
.\rust-verifier\target\release\sec-verify.exe sast --repo . --twincast
.\rust-verifier\target\release\sec-verify.exe config --repo . --fail-on-warn
.\rust-verifier\target\release\sec-verify.exe test --repo .

# Install LF-normalized pre-push Git hooks (native cross-OS installer)
.\rust-verifier\target\release\sec-verify.exe install-hooks --repo C:\Projects\github\tvpavankumar\my-app
.\rust-verifier\target\release\sec-verify.exe install-hooks --all-sibling-repos
.\rust-verifier\target\release\sec-verify.exe install-hooks --global
```

### Recommended Optional CLI Tools

`sec-verify` works out of the box with zero external tools, and automatically integrates these scanners when present on `PATH`:

```powershell
# Windows
winget install Gitleaks.Gitleaks
winget install AquaSecurity.Trivy
pip install semgrep

# macOS (Homebrew)
brew install gitleaks trivy semgrep
```

---

### 2. PowerShell Fallback Pipeline (`scripts/security/`)

The original modular PowerShell scripts (`verify-all.ps1`, `1-secret-scan.ps1` .. `5-unit-tests-check.ps1`, `install-git-hooks.ps1`) remain intact as a fallback if the Rust binary has not been compiled yet:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Projects\github\tvpavankumar\github-pipeline-configs\scripts\security\verify-all.ps1 -RepoPath C:\Projects\github\tvpavankumar\my-app
```

---

### 3. MergeGate — 4-Stage Automated ADLC Verification Harness (`mergegate/`)

[`mergegate/`](mergegate/README.md) pairs `sec-verify` with test-tampering guards, line-coverage enforcement, an external held-out test vault (`~/.mergegate-vault/`), and a 3-retry circuit breaker + 1-screen HTML Verification Receipt, callable locally or via [`.github/workflows/reusable-mergegate.yml`](.github/workflows/reusable-mergegate.yml).

---

## Installing the `pre-push` Git Hook

The POSIX shell hook [`hooks/pre-push`](hooks/pre-push) automatically prefers the compiled Rust binary (`rust-verifier/target/release/sec-verify[.exe]` or `sec-verify` on `PATH`) and falls back cleanly to `scripts/security/verify-all.ps1` if the Rust binary hasn't been built yet.

```powershell
# Using the Rust CLI (cross-OS: Windows, macOS, Linux)
.\rust-verifier\target\release\sec-verify.exe install-hooks --repo C:\Projects\github\tvpavankumar\my-app
.\rust-verifier\target\release\sec-verify.exe install-hooks --all-sibling-repos
.\rust-verifier\target\release\sec-verify.exe install-hooks --global

# Or using the PowerShell fallback installer
.\scripts\install-git-hooks.ps1 -AllSiblingRepos
```

**Custom location override:**

```powershell
$env:GITHUB_PIPELINE_CONFIGS_DIR = "D:\path\to\github-pipeline-configs"
```

**Emergency bypass (use sparingly):**

```bash
git push --no-verify
```

---

## Reusable GitHub Actions Security Orchestrator

Any repository can invoke [`.github/workflows/reusable-security-orchestrator.yml`](.github/workflows/reusable-security-orchestrator.yml) in **8 lines of YAML** with least-privilege `contents: read` permissions.

```yaml
name: Security Checks
on: [push, pull_request]
permissions:
  contents: read
jobs:
  security:
    uses: tvpavankumar/github-pipeline-configs/.github/workflows/reusable-security-orchestrator.yml@main
```

### Example with Store & Privacy Compliance Gates Enabled

```yaml
name: Security & Compliance
on: [push, pull_request]

permissions:
  contents: read

jobs:
  security:
    uses: tvpavankumar/github-pipeline-configs/.github/workflows/reusable-security-orchestrator.yml@main
    with:
      check_no_gms: true
      check_no_cloud_webrtc: true
      check_no_payment_links: true
      run_semgrep: true
      trivy_severity: "HIGH,CRITICAL"
```

### Cross-OS `sec-verify` Release Workflow

[`.github/workflows/build-sec-verify.yml`](.github/workflows/build-sec-verify.yml) runs `cargo test` with `-D warnings` across `ubuntu-latest`, `macos-latest`, and `windows-latest` on every push/PR, and publishes prebuilt cross-OS binaries (`sec-verify-windows-x86_64.exe`, `sec-verify-linux-x86_64`, `sec-verify-macos-arm64`) + `SHA256SUMS.txt` on `v*` Git tags.

---

## Reusable GitLab CI Security Pipeline (`gitlab/reusable-security.yml`)

Any GitLab repository can include [`gitlab/reusable-security.yml`](gitlab/reusable-security.yml) to run `sec-verify`, `gitleaks`, `trivy`, and `semgrep` in parallel during the `security` stage:

```yaml
include:
  - remote: "https://raw.githubusercontent.com/tvpavankumar/github-pipeline-configs/main/gitlab/reusable-security.yml"

variables:
  CHECK_NO_GMS: "true"
  CHECK_NO_CLOUD_WEBRTC: "true"
  CHECK_NO_PAYMENT_LINKS: "true"
  TRIVY_SEVERITY: "HIGH,CRITICAL"
  RUN_SEMGREP: "true"
```

*(If mirrored inside a GitLab group, replace `remote:` with `project:` + `file: "gitlab/reusable-security.yml"`.)*

---

## VS Code `rust-analyzer` Setup

To get full inline type hints, jump-to-definition, and real-time compiler diagnostics while working on `rust-verifier/`:

1. Install the official **`rust-analyzer`** extension (`rust-lang.rust-analyzer`) in VS Code.
2. Add the following to your workspace `.vscode/settings.json` (since `Cargo.toml` lives inside `rust-verifier/`):
   ```json
   {
     "rust-analyzer.linkedProjects": ["rust-verifier/Cargo.toml"],
     "rust-analyzer.check.command": "clippy"
   }
   ```
3. Run `cargo test` directly from the integrated terminal or click the inline **Run Test** CodeLens above any `#[test]` function.

---

## GitHub Visibility & `$0` Cost Note

> **Keep `tvpavankumar/github-pipeline-configs` set to `Public` on GitHub.**
>
> On **GitHub Free**, both **public and private repositories** can call reusable workflows hosted in a **public** repository at **$0 cost** (calling reusable workflows hosted in a private repository requires GitHub Pro/Team/Enterprise). Because this repository contains only generic security tools and workflow definitions — never secrets or proprietary business logic — keeping it **Public** enables centralized zero-cost CI security gates across your entire portfolio.

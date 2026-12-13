"""Stage 3: External Held-Out Test Vault Runner (Anti-Cheating / Anti-Overfitting).

Hidden regression tests live OUTSIDE the repository workspace (default:
`~/.mergegate-vault/<repo-name>/`) so coding agents cannot read, weaken, or
hardcode around them. Outputs are sanitized before returning so hidden test
source code and local vault file paths are never leaked to the agent!
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def sanitize_vault_output(raw_output: str, vault_dir: Path, sandbox_dir: Path) -> list[str]:
    """Extracts ONLY high-level PASS/FAIL test names & sanitized hints—never source code."""
    sanitized: list[str] = []
    for line in raw_output.splitlines():
        s = line.strip()
        if not s:
            continue
        # Only pass through explicit structured vault hints (`VAULT_FAIL:` / `VAULT_PASS:`)
        if s.startswith("VAULT_FAIL:"):
            clean = s.replace(str(vault_dir), "<vault>").replace(str(sandbox_dir), "<sandbox>")
            clean = re.sub(r"[A-Za-z]:\\[^\s'\"]+", "<redacted-path>", clean)
            sanitized.append(clean)
    if not sanitized:
        sanitized.append("VAULT_FAIL: One or more hidden held-out regression checks failed (source redacted).")
    return sanitized


def run_stage3(repo_path: Path, vault_root: Path | None = None) -> dict:
    t0 = time.perf_counter()
    base_vault = vault_root or Path(os.getenv("MERGEGATE_VAULT_DIR", str(Path.home() / ".mergegate-vault")))
    repo_vault = base_vault / repo_path.name

    if not repo_vault.is_dir():
        return {
            "stage": "Stage 3 — Held-Out Test Vault (Anti-Cheating)",
            "status": "SKIPPED",
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            "passed_count": 0,
            "failed_count": 0,
            "issues": [],
            "notes": [f"No held-out vault found at {repo_vault} (seed hidden tests to enable Stage 3)."],
        }

    py_check = repo_vault / "vault_check.py"
    mjs_check = repo_vault / "vault_check.mjs"
    if not py_check.is_file() and not mjs_check.is_file():
        return {
            "stage": "Stage 3 — Held-Out Test Vault (Anti-Cheating)",
            "status": "SKIPPED",
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            "passed_count": 0,
            "failed_count": 0,
            "issues": [],
            "notes": [f"Vault folder exists ({repo_vault}) but has no vault_check.py or vault_check.mjs."],
        }

    sandbox = Path(tempfile.mkdtemp(prefix="mergegate-vault-run-"))
    issues: list[str] = []
    notes: list[str] = []
    passed_count = 0
    failed_count = 0

    try:
        shutil.copytree(repo_vault, sandbox / "vault", dirs_exist_ok=True)
        env = os.environ.copy()
        env["MERGEGATE_TARGET_REPO"] = str(repo_path.resolve())

        if (sandbox / "vault" / "vault_check.py").is_file():
            cmd = [sys.executable, str(sandbox / "vault" / "vault_check.py"), str(repo_path.resolve())]
        else:
            cmd = ["node", str(sandbox / "vault" / "vault_check.mjs"), str(repo_path.resolve())]

        proc = subprocess.run(
            cmd,
            cwd=str(sandbox),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=60,
            check=False,
        )
        combined = proc.stdout + "\n" + proc.stderr
        for line in combined.splitlines():
            s = line.strip()
            if s.startswith("VAULT_PASS:"):
                passed_count += 1
            elif s.startswith("VAULT_FAIL:"):
                failed_count += 1

        if proc.returncode != 0 or failed_count > 0:
            issues = sanitize_vault_output(combined, repo_vault, sandbox)
            if failed_count == 0:
                failed_count = len(issues)
        else:
            notes.append(f"All {passed_count} hidden held-out vault test(s) PASSED in isolated sandbox.")
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)

    return {
        "stage": "Stage 3 — Held-Out Test Vault (Anti-Cheating)",
        "status": "PASS" if not issues else "FAIL",
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        "passed_count": passed_count,
        "failed_count": failed_count,
        "issues": issues,
        "notes": notes,
    }

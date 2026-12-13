"""Stage 1: Static/Security Gate (wraps Rust sec-verify) + Anti-Test-Tampering & Hollow-Test Guards."""

from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path

TEST_FILE_PATTERN = re.compile(r"(^|/)(tests?|evals)/|(_test\.py|test_[^/]+\.py|\.test\.m?js|Test\.kt|Tests\.swift)$")
ASSERT_PATTERN = re.compile(
    r"\b(assert|assertEqual|assertNotEqual|assertTrue|assertFalse|assertIn|assertNotIn|assertAlmostEqual|"
    r"assertRaises|assertEquals|assertNotEquals|assertNotNull|assertNull|assertThrows|expect|"
    r"XCTAssert\w*|assert_eq!|assert_ne!|assert!)\b"
)
NEW_TEST_FN_PATTERN = re.compile(
    r"^\+\s*(def\s+test_\w+\s*\(|test\s*\(|@Test\b|func\s+test\w+\s*\(|#\[test\])"
)


def find_sec_verify(pipeline_root: Path) -> Path | None:
    exe = pipeline_root / "rust-verifier" / "target" / "release" / "sec-verify.exe"
    if exe.is_file():
        return exe
    unix_bin = pipeline_root / "rust-verifier" / "target" / "release" / "sec-verify"
    if unix_bin.is_file():
        return unix_bin
    return None


def analyze_test_diff(diff_text: str) -> tuple[list[str], list[str]]:
    """Checks a unified git diff for:
    1. Test Tampering: removing/weakening existing assertions in test files.
    2. Hollow Coverage Padding: adding new test functions that contain zero assertions.
    """
    tamper_violations: list[str] = []
    hollow_violations: list[str] = []

    current_file = ""
    in_test_file = False
    pending_test_fn: str | None = None
    pending_has_assert = False

    def flush_pending() -> None:
        nonlocal pending_test_fn, pending_has_assert
        if pending_test_fn and not pending_has_assert:
            hollow_violations.append(
                f"{current_file}: new test `{pending_test_fn}` contains zero assertions (hollow coverage padding)"
            )
        pending_test_fn = None
        pending_has_assert = False

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            flush_pending()
            current_file = line[6:].strip()
            in_test_file = bool(TEST_FILE_PATTERN.search(current_file))
            continue

        if not in_test_file:
            continue

        # Detect deleted assertion lines in existing tests (ignore +++ / --- headers)
        if line.startswith("-") and not line.startswith("---"):
            if ASSERT_PATTERN.search(line[1:]):
                tamper_violations.append(
                    f"{current_file}: removed/weakened existing assertion -> {line[1:].strip()[:90]}"
                )

        # Detect newly added test functions lacking any assertion
        if NEW_TEST_FN_PATTERN.search(line):
            flush_pending()
            pending_test_fn = line[1:].strip()[:70]
            pending_has_assert = False
        elif pending_test_fn and (line.startswith("+") or line.startswith(" ")) and ASSERT_PATTERN.search(line[1:]):
            pending_has_assert = True

    flush_pending()
    return tamper_violations, hollow_violations


def get_git_diff(repo_path: Path) -> str:
    if not (repo_path / ".git").exists():
        return ""
    res = subprocess.run(
        ["git", "-C", str(repo_path), "diff", "HEAD"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        check=False,
    )
    return res.stdout if res.returncode == 0 else ""


def run_stage1(repo_path: Path, pipeline_root: Path, allow_test_edits: bool = False) -> dict:
    t0 = time.perf_counter()
    issues: list[str] = []
    notes: list[str] = []

    # 1A. Run Rust sec-verify (Secrets, Deps, SAST, Config, Compliance)
    sec_bin = find_sec_verify(pipeline_root)
    if sec_bin:
        res = subprocess.run(
            [str(sec_bin), "all", "--repo", str(repo_path), "--skip-tests"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            check=False,
        )
        notes.append(f"Ran Rust sec-verify ({sec_bin.name}) -> exit {res.returncode}")
        if res.returncode != 0:
            for ln in (res.stdout + "\n" + res.stderr).splitlines():
                if "[FAIL]" in ln:
                    issues.append(ln.strip())
            if not issues:
                issues.append(f"sec-verify exited with code {res.returncode}")
    else:
        notes.append("sec-verify binary not found; skipped Rust scanner (build rust-verifier first).")

    # 1B. Anti-Test-Tampering & Hollow-Test Guard on git diff
    diff_text = get_git_diff(repo_path)
    if diff_text:
        tamper, hollow = analyze_test_diff(diff_text)
        if tamper and not allow_test_edits:
            issues.extend([f"TEST_TAMPERING: {t}" for t in tamper])
        elif tamper:
            notes.append(f"Test edits allowed via flag ({len(tamper)} assertion edit(s))")
        if hollow:
            issues.extend([f"HOLLOW_TEST: {h}" for h in hollow])
    else:
        notes.append("No uncommitted git diff (or non-git folder); diff guards clean.")

    return {
        "stage": "Stage 1 — Static, Secret & Anti-Tampering Gate",
        "status": "PASS" if not issues else "FAIL",
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        "issues": issues,
        "notes": notes,
    }

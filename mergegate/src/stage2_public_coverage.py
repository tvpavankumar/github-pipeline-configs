"""Stage 2: Public Tests & Hard Coverage Gate (>= 80% default, zero external pip deps)."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from pathlib import Path


def _parse_node_coverage(output: str) -> float | None:
    # Node --experimental-test-coverage table line: "ℹ all files  |  89.42 | ..."
    for line in output.splitlines():
        if "all files" in line.lower() and "|" in line:
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 2:
                m = re.search(r"(\d+(?:\.\d+)?)", parts[1])
                if m:
                    return float(m.group(1))
    return None


def _run_python_tests_with_stdlib_coverage(repo_path: Path) -> tuple[bool, float | None, str]:
    """Runs Python unittest/evals inside a helper subprocess using stdlib `trace`
    to compute real executed-line coverage over `src/` with zero third-party deps.
    """
    eval_script = repo_path / "evals" / "run_evals.py"
    tests_dir = repo_path / "tests"

    if eval_script.is_file():
        runner_code = f"""
import ast, pathlib, sys, trace, unittest
root = pathlib.Path({str(repo_path)!r}).resolve()
sys.path.insert(0, str(root))
tracer = trace.Trace(count=True, trace=False)

def run_suite():
    loader = unittest.TestLoader()
    suite = loader.discover(str(root / "evals"), pattern="run_evals.py")
    res = unittest.TextTestRunner(verbosity=1).run(suite)
    return res

res = tracer.runfunc(run_suite)
results = tracer.results()
src_dir = root / "src"
total_stmts = 0
covered_stmts = 0
if src_dir.is_dir():
    for py_file in sorted(src_dir.rglob("*.py")):
        if py_file.name == "__init__.py":
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        exec_lines = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.stmt) and not isinstance(node, (ast.Import, ast.ImportFrom)):
                if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    continue  # skip docstrings
                exec_lines.add(node.lineno)
        hit_lines = {{ln for (fname, ln), cnt in results.counts.items() if cnt > 0 and pathlib.Path(fname).resolve() == py_file.resolve()}}
        total_stmts += len(exec_lines)
        covered_stmts += len(exec_lines & hit_lines)
pct = (covered_stmts / total_stmts * 100.0) if total_stmts > 0 else 100.0
print(f"MERGEGATE_PY_TESTS={{res.testsRun}}")
print(f"MERGEGATE_PY_COVERAGE={{pct:.2f}}")
sys.exit(0 if res.wasSuccessful() else 1)
"""
    elif tests_dir.is_dir():
        runner_code = f"""
import ast, pathlib, sys, trace, unittest
root = pathlib.Path({str(repo_path)!r}).resolve()
sys.path.insert(0, str(root))
tracer = trace.Trace(count=True, trace=False)
def run_suite():
    suite = unittest.TestLoader().discover(str(root / "tests"))
    return unittest.TextTestRunner(verbosity=1).run(suite)
res = tracer.runfunc(run_suite)
results = tracer.results()
src_dir = root / "src"
total_stmts = 0
covered_stmts = 0
if src_dir.is_dir():
    for py_file in sorted(src_dir.rglob("*.py")):
        if py_file.name == "__init__.py":
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        exec_lines = {{n.lineno for n in ast.walk(tree) if isinstance(n, ast.stmt) and not isinstance(n, (ast.Import, ast.ImportFrom))}}
        hit_lines = {{ln for (fname, ln), cnt in results.counts.items() if cnt > 0 and pathlib.Path(fname).resolve() == py_file.resolve()}}
        total_stmts += len(exec_lines)
        covered_stmts += len(exec_lines & hit_lines)
pct = (covered_stmts / total_stmts * 100.0) if total_stmts > 0 else 100.0
print(f"MERGEGATE_PY_TESTS={{res.testsRun}}")
print(f"MERGEGATE_PY_COVERAGE={{pct:.2f}}")
sys.exit(0 if res.wasSuccessful() else 1)
"""
    else:
        return True, None, "No Python test suite found"

    proc = subprocess.run(
        [sys.executable, "-c", runner_code],
        cwd=str(repo_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        check=False,
    )
    combined = proc.stdout + "\n" + proc.stderr
    cov_match = re.search(r"MERGEGATE_PY_COVERAGE=(\d+(?:\.\d+)?)", combined)
    tests_match = re.search(r"MERGEGATE_PY_TESTS=(\d+)", combined)
    cov = float(cov_match.group(1)) if cov_match else None
    t_count = tests_match.group(1) if tests_match else "?"
    summary = f"Python tests ran: {t_count} | coverage: {cov:.1f}%" if cov is not None else f"Python tests ran: {t_count}"
    return proc.returncode == 0, cov, summary


def run_stage2(repo_path: Path, min_coverage: float = 80.0) -> dict:
    t0 = time.perf_counter()
    issues: list[str] = []
    notes: list[str] = []
    coverage_pct: float | None = None

    # 1. Node.js (.mjs) with native experimental coverage
    if (repo_path / "package.json").is_file() and (repo_path / "tests").is_dir():
        test_files = sorted((repo_path / "tests").glob("*.test.mjs"))
        if test_files:
            cmd = ["node", "--test", "--experimental-test-coverage", *[str(p) for p in test_files]]
            proc = subprocess.run(
                cmd,
                cwd=str(repo_path),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                check=False,
            )
            combined = proc.stdout + "\n" + proc.stderr
            coverage_pct = _parse_node_coverage(combined)
            if proc.returncode != 0:
                issues.append("Node public unit tests failed.")
            else:
                notes.append(f"Node public tests PASSED ({len(test_files)} test file(s)).")
            if coverage_pct is not None:
                notes.append(f"Measured line coverage: {coverage_pct:.2f}% (threshold: {min_coverage:.1f}%)")
                if coverage_pct < min_coverage:
                    issues.append(
                        f"Coverage {coverage_pct:.2f}% is below hard MergeGate threshold {min_coverage:.1f}%."
                    )

    # 2. Python project (`evals/run_evals.py` or `tests/test_*.py`)
    elif (repo_path / "evals" / "run_evals.py").is_file() or (
        (repo_path / "tests").is_dir() and bool(list((repo_path / "tests").glob("test_*.py")))
    ):
        ok, coverage_pct, summary = _run_python_tests_with_stdlib_coverage(repo_path)
        notes.append(summary)
        if not ok:
            issues.append("Python public unit/eval tests failed.")
        if coverage_pct is not None and coverage_pct < min_coverage:
            issues.append(
                f"Python coverage {coverage_pct:.2f}% is below hard MergeGate threshold {min_coverage:.1f}%."
            )

    # 3. Android / Kotlin Gradle `:core:test`
    elif (repo_path / "gradlew.bat").is_file() and (repo_path / "core").is_dir():
        env = os.environ.copy()
        jdk20 = Path(r"C:\Program Files\Java\jdk-20")
        if jdk20.is_dir():
            env["JAVA_HOME"] = str(jdk20)
            env["PATH"] = f"{jdk20 / 'bin'};{env.get('PATH', '')}"
        gradlew = str(repo_path / ("gradlew.bat" if os.name == "nt" else "gradlew"))
        proc = subprocess.run(
            [gradlew, ":core:test", "--no-daemon"],
            cwd=str(repo_path),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            check=False,
        )
        if proc.returncode != 0:
            issues.append("Gradle :core:test failed.")
        else:
            notes.append("Gradle :core:test PASSED (add jacoco plugin for hard coverage % gate).")

    # 4. Rust project (`Cargo.toml`)
    elif (repo_path / "Cargo.toml").is_file():
        cargo_bin = Path.home() / ".cargo" / "bin" / ("cargo.exe" if os.name == "nt" else "cargo")
        cargo = str(cargo_bin) if cargo_bin.is_file() else "cargo"
        proc = subprocess.run(
            [cargo, "+stable-x86_64-pc-windows-gnu", "test", "--all-targets"] if os.name == "nt" else [cargo, "test"],
            cwd=str(repo_path),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            check=False,
        )
        if proc.returncode != 0:
            issues.append("Rust cargo test failed.")
        else:
            notes.append("Rust cargo test PASSED.")
    else:
        notes.append("No recognized local test runner detected (SwiftPM runs on macOS CI).")

    return {
        "stage": f"Stage 2 — Public Tests & Coverage Gate (>= {min_coverage:.0f}%)",
        "status": "PASS" if not issues else "FAIL",
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        "coverage_pct": coverage_pct,
        "issues": issues,
        "notes": notes,
    }

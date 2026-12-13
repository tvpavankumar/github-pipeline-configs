#!/usr/bin/env python3
"""MergeGate CLI & 1-Screen Verification Receipt Dashboard (Zero External Pip Deps).

Usage:
  python mergegate.py run --repo <path> [--min-coverage 80] [--vault <dir>] [--reset-breaker]
  python mergegate.py dashboard --port 8090
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MERGEGATE_ROOT = Path(__file__).resolve().parent
PIPELINE_ROOT = MERGEGATE_ROOT.parent
DEFAULT_DB = MERGEGATE_ROOT / "data" / "mergegate.db"
DEFAULT_RECEIPTS_DIR = MERGEGATE_ROOT / "data" / "receipts"

sys.path.insert(0, str(MERGEGATE_ROOT))

from src.stage1_static_tamper import run_stage1
from src.stage2_public_coverage import run_stage2
from src.stage3_heldout_vault import run_stage3
from src.stage4_receipt_breaker import (
    MergeGateStore,
    compute_git_context,
    now_utc_iso,
    render_receipt_html,
)


def execute_gate(
    repo_path: Path,
    min_coverage: float = 80.0,
    vault_dir: Path | None = None,
    allow_test_edits: bool = False,
    reset_breaker: bool = False,
    db_path: Path = DEFAULT_DB,
    receipts_dir: Path = DEFAULT_RECEIPTS_DIR,
) -> dict:
    repo = repo_path.resolve()
    store = MergeGateStore(db_path)
    if reset_breaker:
        store.reset_repo(repo.name)

    branch, diff_hash, behavioral_summary = compute_git_context(repo)

    s1 = run_stage1(repo, PIPELINE_ROOT, allow_test_edits=allow_test_edits)
    s2 = run_stage2(repo, min_coverage=min_coverage)
    s3 = run_stage3(repo, vault_root=vault_dir)

    stages = [s1, s2, s3]
    passed = all(st["status"] in {"PASS", "SKIPPED"} for st in stages)
    breaker_state, breaker_note = store.evaluate_circuit_breaker(repo.name, diff_hash, passed)

    record = {
        "repo_name": repo.name,
        "repo_path": str(repo),
        "branch": branch,
        "timestamp": now_utc_iso(),
        "diff_hash": diff_hash,
        "overall_status": "PASS" if passed else "FAIL",
        "circuit_breaker": breaker_state,
        "breaker_note": breaker_note,
        "coverage_pct": s2.get("coverage_pct"),
        "stages": stages,
        "behavioral_summary": behavioral_summary,
    }
    run_id = store.record_run(record)
    record["id"] = run_id

    receipts_dir.mkdir(parents=True, exist_ok=True)
    receipt_file = receipts_dir / f"{repo.name}-latest-receipt.html"
    receipt_file.write_text(render_receipt_html(record), encoding="utf-8")
    record["receipt_path"] = str(receipt_file)
    return record


def print_summary(record: dict) -> None:
    print("=" * 72)
    print(f"  MERGEGATE VERIFICATION RECEIPT #{record['id']} — {record['repo_name']}")
    print("=" * 72)
    print(f"  Branch   : {record['branch']}  |  Diff Hash: {record['diff_hash']}")
    cov = f"{record['coverage_pct']:.1f}%" if record["coverage_pct"] is not None else "N/A"
    print(f"  Coverage : {cov}  |  Breaker: {record['circuit_breaker']}")
    print("-" * 72)
    for st in record["stages"]:
        print(f"  [{st['status']:7}] {st['stage']} ({st['duration_ms']} ms)")
        for iss in st.get("issues", []):
            print(f"            ERROR: {iss}")
        for note in st.get("notes", []):
            print(f"            info : {note}")
    print("-" * 72)
    print(f"  OVERALL  : {record['overall_status']} ({record['breaker_note']})")
    print(f"  RECEIPT  : {record['receipt_path']}")
    print("=" * 72)


def run_dashboard(port: int, db_path: Path = DEFAULT_DB) -> None:
    store = MergeGateStore(db_path)

    class DashboardHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/health":
                body = json.dumps({"status": "ok"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            runs = store.recent_runs(30)
            if self.path.startswith("/receipt/"):
                run_id = self.path.split("/")[-1]
                match = next((r for r in runs if str(r["id"]) == run_id), None)
                if not match:
                    self.send_error(404)
                    return
                match["breaker_note"] = "Historical run receipt"
                body = render_receipt_html(match).encode("utf-8")
            else:
                rows_html = []
                for r in runs:
                    color = "#4ade80" if r["overall_status"] == "PASS" else "#ef4444"
                    cov = f"{r['coverage_pct']:.1f}%" if r["coverage_pct"] is not None else "N/A"
                    rows_html.append(
                        f"<tr><td>#{r['id']}</td><td><strong>{html.escape(r['repo_name'])}</strong></td>"
                        f"<td><code>{html.escape(r['branch'])}</code></td>"
                        f"<td style='color:{color};font-weight:700;'>{html.escape(r['overall_status'])}</td>"
                        f"<td>{html.escape(r['circuit_breaker'])}</td><td>{cov}</td>"
                        f"<td>{html.escape(r['timestamp'])}</td>"
                        f"<td><a style='color:#38bdf8;' href='/receipt/{r['id']}'>Open Receipt</a></td></tr>"
                    )
                page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"/><title>MergeGate Receipt Dashboard</title>
<style>body{{margin:0;padding:28px;background:#0f172a;color:#f8fafc;font-family:system-ui,sans-serif;}}
table{{width:100%;border-collapse:collapse;background:#1e293b;border-radius:10px;overflow:hidden;}}
th,td{{padding:10px 12px;border-bottom:1px solid #334155;text-align:left;font-size:13px;}}th{{background:#0b1120;color:#38bdf8;}}</style>
</head><body>
<h1>MergeGate — 1-Screen Verification Receipt Dashboard</h1>
<p style="color:#94a3b8;margin-bottom:16px;">Exception-only human review: approve green receipts in 30 seconds or unblock STUCK escalations.</p>
<table><thead><tr><th>Run</th><th>Repository</th><th>Branch</th><th>Status</th><th>Circuit Breaker</th><th>Coverage</th><th>Timestamp (UTC)</th><th>Receipt</th></tr></thead>
<tbody>{"".join(rows_html) or "<tr><td colspan='8'>No runs recorded yet. Run: python mergegate.py run --repo &lt;path&gt;</td></tr>"}</tbody></table>
</body></html>"""
                body = page.encode("utf-8")

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", port), DashboardHandler)
    print(f"MergeGate Receipt Dashboard running at http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


def main() -> None:
    parser = argparse.ArgumentParser(description="MergeGate 4-Stage Automated Verification Harness")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run all 4 MergeGate stages on a repository")
    p_run.add_argument("--repo", required=True, help="Target repository path")
    p_run.add_argument("--min-coverage", type=float, default=80.0, help="Hard coverage threshold %% (default 80)")
    p_run.add_argument("--vault", default=None, help="Override Held-Out Vault root directory")
    p_run.add_argument("--allow-test-edits", action="store_true", help="Allow intentional edits to existing test assertions")
    p_run.add_argument("--reset-breaker", action="store_true", help="Clear circuit breaker history for this repo")

    p_dash = sub.add_parser("dashboard", help="Open local 1-screen Verification Receipt web dashboard")
    p_dash.add_argument("--port", type=int, default=8090)

    args = parser.parse_args()
    if args.command == "run":
        record = execute_gate(
            repo_path=Path(args.repo),
            min_coverage=args.min_coverage,
            vault_dir=Path(args.vault) if args.vault else None,
            allow_test_edits=args.allow_test_edits,
            reset_breaker=args.reset_breaker,
        )
        print_summary(record)
        sys.exit(0 if record["overall_status"] == "PASS" else 1)
    elif args.command == "dashboard":
        run_dashboard(args.port)


if __name__ == "__main__":
    main()

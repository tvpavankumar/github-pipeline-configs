"""Stage 4: SQLite Run Tracker, Duplicate-Diff / 3-Retry Circuit Breaker & 1-Screen HTML Verification Receipt."""

from __future__ import annotations

import hashlib
import html
import json
import sqlite3
import subprocess
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

MAX_CONSECUTIVE_FAILURES = 3


class MergeGateStore:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path)
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    repo_name TEXT NOT NULL,
                    repo_path TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    diff_hash TEXT NOT NULL,
                    overall_status TEXT NOT NULL,
                    circuit_breaker TEXT NOT NULL,
                    coverage_pct REAL,
                    stages_json TEXT NOT NULL,
                    behavioral_summary TEXT NOT NULL
                )
                """
            )

    def reset_repo(self, repo_name: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM runs WHERE repo_name = ?", (repo_name,))

    def evaluate_circuit_breaker(self, repo_name: str, current_diff_hash: str, current_passed: bool) -> tuple[str, str]:
        """Returns (breaker_state, explanation). Trips STUCK_ESCALATION on duplicate failed diff or 3 consecutive fails."""
        if current_passed:
            return "OPEN_GREEN", "All gates passed; consecutive failure counter cleared."

        with self._connect() as conn:
            rows = conn.execute(
                "SELECT diff_hash, overall_status FROM runs WHERE repo_name = ? ORDER BY id DESC LIMIT 5",
                (repo_name,),
            ).fetchall()

        consecutive_fails = 1  # including current failure
        duplicate_diff = False
        for prev_hash, prev_status in rows:
            if prev_status == "PASS":
                break
            consecutive_fails += 1
            if prev_hash == current_diff_hash and current_diff_hash != "clean-tree":
                duplicate_diff = True

        if duplicate_diff:
            return (
                "STUCK_ESCALATION",
                "Circuit breaker tripped: agent produced a duplicate failing diff hash (thrashing detected).",
            )
        if consecutive_fails >= MAX_CONSECUTIVE_FAILURES:
            return (
                "STUCK_ESCALATION",
                f"Circuit breaker tripped: {consecutive_fails} consecutive failed verification cycles (max {MAX_CONSECUTIVE_FAILURES}). Human unblock required.",
            )
        return (
            "RETRY_ALLOWED",
            f"Attempt {consecutive_fails}/{MAX_CONSECUTIVE_FAILURES} failed; agent may attempt self-heal.",
        )

    def record_run(self, record: dict) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO runs (
                    repo_name, repo_path, branch, timestamp, diff_hash,
                    overall_status, circuit_breaker, coverage_pct, stages_json, behavioral_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["repo_name"],
                    record["repo_path"],
                    record["branch"],
                    record["timestamp"],
                    record["diff_hash"],
                    record["overall_status"],
                    record["circuit_breaker"],
                    record["coverage_pct"],
                    json.dumps(record["stages"]),
                    json.dumps(record["behavioral_summary"]),
                ),
            )
            return int(cur.lastrowid)

    def recent_runs(self, limit: int = 30) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, repo_name, repo_path, branch, timestamp, diff_hash,
                       overall_status, circuit_breaker, coverage_pct, stages_json, behavioral_summary
                FROM runs ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            out.append({
                "id": r[0],
                "repo_name": r[1],
                "repo_path": r[2],
                "branch": r[3],
                "timestamp": r[4],
                "diff_hash": r[5],
                "overall_status": r[6],
                "circuit_breaker": r[7],
                "coverage_pct": r[8],
                "stages": json.loads(r[9]),
                "behavioral_summary": json.loads(r[10]),
            })
        return out


def compute_git_context(repo_path: Path) -> tuple[str, str, list[str]]:
    """Returns (branch, diff_hash, behavioral_bullets)."""
    if not (repo_path / ".git").exists():
        return "local-dir", "clean-tree", ["Non-git folder verified directly."]

    br = subprocess.run(
        ["git", "-C", str(repo_path), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True, text=True, check=False,
    )
    branch = br.stdout.strip() if br.returncode == 0 else "unknown"

    diff = subprocess.run(
        ["git", "-C", str(repo_path), "diff", "HEAD"],
        capture_output=True, text=True, encoding="utf-8", errors="ignore", check=False,
    ).stdout
    stat = subprocess.run(
        ["git", "-C", str(repo_path), "status", "--short"],
        capture_output=True, text=True, encoding="utf-8", errors="ignore", check=False,
    ).stdout.strip()

    diff_hash = hashlib.sha256(diff.encode("utf-8")).hexdigest()[:12] if diff.strip() else "clean-tree"
    bullets = [ln.strip() for ln in stat.splitlines()[:6] if ln.strip()] or ["Working tree clean (verifying committed HEAD)."]
    return branch, diff_hash, bullets


def render_receipt_html(record: dict) -> str:
    """Renders a self-contained dark-theme 1-Screen Verification Receipt (XSS-safe via html.escape)."""
    esc = html.escape
    is_pass = record["overall_status"] == "PASS"
    is_stuck = record["circuit_breaker"] == "STUCK_ESCALATION"

    banner_bg = "#064e3b" if is_pass else "#450a0a"
    banner_border = "#4ade80" if is_pass else "#ef4444"
    banner_title = (
        "ALL GATES GREEN — READY FOR 30-SECOND HUMAN APPROVAL"
        if is_pass
        else ("STUCK ESCALATION — CIRCUIT BREAKER TRIPPED (HUMAN UNBLOCK NEEDED)" if is_stuck else "VERIFICATION FAILED — AGENT SELF-HEAL REQUIRED")
    )

    cov = record["coverage_pct"]
    cov_text = f"{cov:.1f}%" if cov is not None else "N/A"

    stage_cards = []
    for st in record["stages"]:
        s_val = st["status"]
        color = "#4ade80" if s_val == "PASS" else ("#facc15" if s_val == "SKIPPED" else "#ef4444")
        items_html = ""
        for iss in st.get("issues", []):
            items_html += f'<li style="color:#fecaca;">{esc(iss)}</li>'
        for note in st.get("notes", []):
            items_html += f'<li style="color:#cbd5e1;">{esc(note)}</li>'
        stage_cards.append(
            f"""
            <div style="background:#1e293b;border:1px solid #334155;border-left:5px solid {color};border-radius:10px;padding:14px 16px;margin-bottom:12px;">
              <div style="display:flex;justify-content:space-between;font-weight:700;font-size:15px;">
                <span>{esc(st['stage'])}</span>
                <span style="color:{color};">{esc(s_val)} ({st['duration_ms']} ms)</span>
              </div>
              <ul style="margin:8px 0 0 18px;font-size:13px;line-height:1.5;">{items_html}</ul>
            </div>
            """
        )

    diff_bullets = "".join(f"<li><code>{esc(b)}</code></li>" for b in record["behavioral_summary"])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>MergeGate Verification Receipt — {esc(record['repo_name'])}</title>
</head>
<body style="margin:0;padding:28px;background:#0f172a;color:#f8fafc;font-family:system-ui,-apple-system,Segoe UI,sans-serif;">
  <div style="max-width:880px;margin:0 auto;">
    <div style="background:{banner_bg};border:2px solid {banner_border};border-radius:12px;padding:18px 22px;margin-bottom:20px;">
      <div style="font-size:12px;letter-spacing:0.6px;color:#cbd5e1;">MERGEGATE VERIFICATION RECEIPT #{record.get('id', '-')}</div>
      <h1 style="margin:6px 0 4px 0;font-size:21px;color:#fff;">{esc(banner_title)}</h1>
      <div style="font-size:13px;color:#e2e8f0;">
        Repo: <strong>{esc(record['repo_name'])}</strong> | Branch: <code>{esc(record['branch'])}</code> |
        Coverage: <strong>{esc(cov_text)}</strong> | Diff Hash: <code>{esc(record['diff_hash'])}</code> |
        Time: {esc(record['timestamp'])}
      </div>
    </div>

    <h2 style="font-size:14px;color:#38bdf8;text-transform:uppercase;margin-bottom:10px;">4-Stage Gate Results</h2>
    {"".join(stage_cards)}

    <div style="background:#1e293b;border:1px solid #334155;border-radius:10px;padding:14px 18px;margin-top:16px;">
      <h3 style="margin:0 0 8px 0;font-size:14px;color:#facc15;">Behavioral Diff &amp; Circuit Breaker Status</h3>
      <p style="font-size:13px;color:#cbd5e1;margin:0 0 8px 0;"><strong>Breaker:</strong> {esc(record['circuit_breaker'])} — {esc(record['breaker_note'])}</p>
      <ul style="margin:0 0 0 18px;font-size:13px;color:#cbd5e1;line-height:1.6;">{diff_bullets}</ul>
    </div>
  </div>
</body>
</html>
"""


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

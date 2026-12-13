"""Unit tests for MergeGate anti-tampering, hollow-test detection, vault sanitization, and circuit breaker."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.stage1_static_tamper import analyze_test_diff
from src.stage3_heldout_vault import sanitize_vault_output
from src.stage4_receipt_breaker import MergeGateStore, render_receipt_html


class MergeGateTests(unittest.TestCase):
    def test_detects_test_tampering_when_existing_assert_deleted(self) -> None:
        diff = """
+++ b/tests/test_checkout.py
@@ -10,3 +10,2 @@
 def test_floor():
-    assert total >= 0
     pass
"""
        tamper, hollow = analyze_test_diff(diff)
        self.assertEqual(len(tamper), 1)
        self.assertIn("assert total >= 0", tamper[0])
        self.assertEqual(len(hollow), 0)

    def test_detects_hollow_coverage_padding_test_without_assertions(self) -> None:
        diff = """
+++ b/tests/test_checkout.py
@@ -20,0 +20,3 @@
+def test_just_calls_function():
+    calculate_discount(100, "SAVE10")
+    return True
"""
        tamper, hollow = analyze_test_diff(diff)
        self.assertEqual(len(tamper), 0)
        self.assertEqual(len(hollow), 1)
        self.assertIn("zero assertions", hollow[0])

    def test_allows_new_test_with_real_assertion(self) -> None:
        diff = """
+++ b/tests/test_checkout.py
@@ -20,0 +20,3 @@
+def test_discount_floor():
+    res = calculate_discount(10, "SAVE50")
+    assert res == 0
"""
        tamper, hollow = analyze_test_diff(diff)
        self.assertEqual(tamper, [])
        self.assertEqual(hollow, [])

    def test_vault_sanitizer_redacts_paths_and_source(self) -> None:
        raw = (
            "Traceback (most recent call last):\n"
            "  File 'C:\\Users\\secret\\.mergegate-vault\\app\\vault_check.py', line 9\n"
            "    assert secret_edge_case == 42\n"
            "VAULT_FAIL: test_discount_floor — order total dropped below $0 at C:\\Users\\secret\\vault.py\n"
        )
        out = sanitize_vault_output(raw, Path(r"C:\Users\secret\.mergegate-vault\app"), Path(r"C:\tmp\sb"))
        self.assertEqual(len(out), 1)
        self.assertNotIn("secret_edge_case", out[0])
        self.assertNotIn("C:\\Users", out[0])
        self.assertIn("test_discount_floor", out[0])

    def test_circuit_breaker_trips_on_duplicate_diff_and_three_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = MergeGateStore(Path(tmp) / "mg.db")
            rec = {
                "repo_name": "demo", "repo_path": "/demo", "branch": "main",
                "timestamp": "2026-12-05T00:00:00Z", "diff_hash": "abc123",
                "overall_status": "FAIL", "circuit_breaker": "RETRY_ALLOWED",
                "coverage_pct": 65.0, "stages": [], "behavioral_summary": [],
            }
            # 1st fail -> RETRY_ALLOWED
            st1, _ = store.evaluate_circuit_breaker("demo", "abc123", False)
            self.assertEqual(st1, "RETRY_ALLOWED")
            store.record_run(rec)

            # Duplicate diff hash -> immediate STUCK_ESCALATION
            st_dup, msg_dup = store.evaluate_circuit_breaker("demo", "abc123", False)
            self.assertEqual(st_dup, "STUCK_ESCALATION")
            self.assertIn("duplicate failing diff", msg_dup)

            # Distinct hashes: 2nd fail allowed, 3rd fail trips STUCK_ESCALATION
            rec["diff_hash"] = "def456"
            st2, _ = store.evaluate_circuit_breaker("demo", "def456", False)
            self.assertEqual(st2, "RETRY_ALLOWED")
            store.record_run(rec)

            st3, msg3 = store.evaluate_circuit_breaker("demo", "ghi789", False)
            self.assertEqual(st3, "STUCK_ESCALATION")
            self.assertIn("3 consecutive", msg3)

            # Passing run clears breaker
            st_ok, _ = store.evaluate_circuit_breaker("demo", "ok0000", True)
            self.assertEqual(st_ok, "OPEN_GREEN")

    def test_receipt_html_escapes_untrusted_text(self) -> None:
        html_out = render_receipt_html({
            "id": 1, "repo_name": "<script>alert(1)</script>", "branch": "main",
            "timestamp": "2026-12-05T00:00:00Z", "diff_hash": "a1b2",
            "overall_status": "PASS", "circuit_breaker": "OPEN_GREEN",
            "breaker_note": "ok", "coverage_pct": 92.5, "stages": [],
            "behavioral_summary": ["M src/app.py"],
        })
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)


if __name__ == "__main__":
    unittest.main(verbosity=2)

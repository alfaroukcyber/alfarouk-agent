from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from alfarouk_agent.db import Database
from alfarouk_agent.models import EvaluationResult, RepoCandidate


def _make_repo(stars: int = 100) -> RepoCandidate:
    return RepoCandidate(
        full_name="Ray-lea/Argus",
        name="Argus",
        owner="Ray-lea",
        html_url="https://github.com/Ray-lea/Argus",
        description="Fast Windows Task Manager in Rust",
        language="Rust",
        stars=stars,
        forks=20,
        open_issues=5,
        size_kb=2000,
        topics=["windows", "rust"],
        license_name="MIT",
        created_at="2026-11-01T00:00:00Z",
        pushed_at="2026-12-26T00:00:00Z",
        default_branch="main",
        is_fork=False,
        is_archived=False,
        track_id="windows_replacements",
        track_label="بدائل ويندوز السريعة",
    )


class TestDatabase(unittest.TestCase):
    def test_snapshot_delta_and_cooldown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "test.db")
            try:
                t0 = datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc)
                t1 = t0 + timedelta(hours=24)

                d0, h0, r0 = db.record_snapshot(_make_repo(stars=400), now=t0)
                self.assertIsNone(d0)
                self.assertIsNone(h0)
                self.assertIsNone(r0)

                d1, h1, r1 = db.record_snapshot(_make_repo(stars=650), now=t1)
                self.assertEqual(d1, 250)
                self.assertAlmostEqual(h1 or 0.0, 24.0, places=1)
                self.assertAlmostEqual(r1 or 0.0, 250.0, places=1)

                db.mark_sent("Ray-lea/Argus", 650, 9.0, "yellow")
                skip, _ = db.should_skip_cooldown("Ray-lea/Argus", 700, 30, 50, 200, now=t1 + timedelta(days=2))
                self.assertTrue(skip)

                skip_jump, reason = db.should_skip_cooldown("Ray-lea/Argus", 1100, 30, 50, 200, now=t1 + timedelta(days=2))
                self.assertFalse(skip_jump)
                self.assertIn("قفز", reason)

                db.add_feedback("Ray-lea/Argus", "like", "سريع جداً")
                self.assertIn("Ray-lea/Argus", db.get_feedback_summary())
                self.assertEqual(db.get_stats()["feedback"], 1)

                ev = EvaluationResult(
                    full_name="Ray-lea/Argus",
                    name_display="Argus",
                    track_label="بدائل ويندوز السريعة",
                    what_it_does="بديل مدير مهام سريع",
                    how_it_works="Rust + GPUI",
                    why_worthy="خفيف جداً",
                    security_summary="أصفر",
                    third_party_deps="بدون API مدفوع",
                    bugs_and_maturity="مستقر نسبياً",
                    watch_out="غير موقّع",
                    risk_level="yellow",
                    risk_reason="IFEO",
                    score=9.1,
                    recommend=True,
                    wrapper_or_hype=False,
                    evaluator_mode="gemini",
                    run_hint="حمّل Setup.exe",
                )
                db.save_evaluation(ev, audit_details_text="<b>تفاصيل الفحص</b>")
                self.assertEqual(db.get_latest_audit_details("Ray-lea/Argus"), "<b>تفاصيل الفحص</b>")
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from alfarouk_agent.catalog import (
    classify_gem_tier,
    digest_item_to_catalog_entry,
    export_catalog,
    infer_tracks,
    normalize_track_id,
)
from alfarouk_agent.config import load_config
from alfarouk_agent.db import Database
from alfarouk_agent.evaluator import build_static_fallback_evaluation
from alfarouk_agent.models import DigestItem, IssueSummary, ReleaseInfo, StaticAuditReport
from alfarouk_agent.pipeline import raw_to_candidate
from alfarouk_agent.telegram_notifier import format_daily_summary_html


class TestCatalogAndSummary(unittest.TestCase):
    def test_infer_multi_tracks(self) -> None:
        self.assertEqual(normalize_track_id("windows_replacements"), "windows_arsenal")
        self.assertEqual(normalize_track_id("windows_devtools"), "windows_arsenal")
        tracks = infer_tracks("ai_agents", [], "Autonomous AI pentesting platform for security pros")
        self.assertIn("ai_agents", tracks)
        self.assertIn("cybersecurity", tracks)
        self.assertEqual(classify_gem_tier(180, 22, 8.0, 8.2), "hidden_gem")
        self.assertEqual(classify_gem_tier(12000, 900, 400.0, 8.8), "legendary")

    def test_catalog_export_and_daily_summary(self) -> None:
        now = datetime(2026, 12, 27, tzinfo=timezone.utc)
        repo = raw_to_candidate(
            {
                "full_name": "BaaRai/ARTEX",
                "name": "ARTEX",
                "owner": {"login": "BaaRai"},
                "html_url": "https://github.com/BaaRai/ARTEX",
                "description": "AI autonomous pentesting platform",
                "language": "Go",
                "stargazers_count": 54000,
                "forks_count": 19000,
                "size": 5000,
                "topics": ["ai", "pentest", "security"],
                "created_at": "2026-10-08T00:00:00Z",
                "pushed_at": "2026-12-26T00:00:00Z",
            },
            "ai_agents",
            "ذكاء اصطناعي ووكلاء عمليون",
            now=now,
        )
        audit = StaticAuditReport(
            full_name="BaaRai/ARTEX",
            total_tree_entries=100,
            tree_truncated=False,
            source_file_count=50,
            test_file_count=20,
            has_ci=True,
            has_dockerfile=True,
            has_readme=True,
            has_license=True,
            release=ReleaseInfo(tag_name="v1.2.0", published_at="2026-12-20", has_windows_asset=False),
            issues=IssueSummary(total_sampled=5, crash_or_quality_count=0),
        )
        ev = build_static_fallback_evaluation(repo, audit)
        item = DigestItem(repo=repo, audit=audit, evaluation=ev)

        entry = digest_item_to_catalog_entry(item)
        self.assertIn("cybersecurity", entry["tracks"])
        self.assertIn("ai_agents", entry["tracks"])
        self.assertEqual(entry["full_name"], "BaaRai/ARTEX")

        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config()
            cfg.db_path = Path(tmp) / "test.db"
            cfg.catalog_path = Path(tmp) / "catalog.json"
            with Database(cfg.db_path) as db:
                db.record_snapshot(repo, now=now)
                db.save_evaluation(ev)
                db.save_catalog_entry(repo.full_name, entry)

            out_path, count = export_catalog(cfg)
            self.assertEqual(count, 1)
            payload = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["total_items"], 1)
            self.assertEqual(payload["items"][0]["name"], "ARTEX")

            # Verify merging preserves prior catalog entries even on an empty DB (cold cloud runner)
            cfg.db_path = Path(tmp) / "fresh_empty.db"
            out_path2, count2 = export_catalog(cfg)
            self.assertEqual(count2, 1)
            payload2 = json.loads(out_path2.read_text(encoding="utf-8"))
            self.assertEqual(payload2["items"][0]["full_name"], "BaaRai/ARTEX")

        summary_html = format_daily_summary_html("وكيل الفاروق", [item], 88, 12, total_vault_count=42)
        self.assertIn("ARTEX", summary_html)
        self.assertIn("42", summary_html)
        self.assertNotIn(" | ", summary_html)


if __name__ == "__main__":
    unittest.main()

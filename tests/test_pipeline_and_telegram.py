from __future__ import annotations

import unittest
from datetime import datetime, timezone

from alfarouk_agent.evaluator import _pick_best_gemini_model, build_static_fallback_evaluation
from alfarouk_agent.models import DigestItem, IssueSummary, ReleaseInfo, StaticAuditReport
from alfarouk_agent.pipeline import (
    apply_hard_filters,
    compute_discovery_score,
    raw_to_candidate,
    select_diverse_top,
)
from alfarouk_agent.telegram_notifier import (
    build_item_keyboard,
    format_item_card_html,
    render_markdown_report,
    split_telegram_message,
)


class TestPipelineAndTelegram(unittest.TestCase):
    def _filters(self) -> dict:
        return {
            "min_repo_size_kb": 50,
            "hype_star_threshold": 200,
            "min_fork_ratio_for_hype": 0.02,
            "excluded_name_keywords": ["awesome", "roadmap"],
            "excluded_desc_keywords": ["curated list"],
            "excluded_topics": ["awesome-list"],
        }

    def test_hard_filters_and_hype_detection(self) -> None:
        now = datetime(2026, 12, 27, tzinfo=timezone.utc)
        junk = raw_to_candidate(
            {
                "full_name": "someone/awesome-windows",
                "name": "awesome-windows",
                "owner": {"login": "someone"},
                "html_url": "https://github.com/someone/awesome-windows",
                "description": "A curated list",
                "language": "Markdown",
                "stargazers_count": 5000,
                "forks_count": 300,
                "size": 100,
                "created_at": "2026-12-10T00:00:00Z",
                "pushed_at": "2026-12-26T00:00:00Z",
            },
            "windows_replacements",
            "بدائل ويندوز السريعة",
            now=now,
        )
        keep, _ = apply_hard_filters(junk, self._filters())
        self.assertFalse(keep)

        hype = raw_to_candidate(
            {
                "full_name": "user/viral-demo",
                "name": "viral-demo",
                "owner": {"login": "user"},
                "html_url": "https://github.com/user/viral-demo",
                "description": "Magic AI tool <script>",
                "language": "Rust",
                "stargazers_count": 800,
                "forks_count": 4,
                "size": 400,
                "created_at": "2026-12-20T00:00:00Z",
                "pushed_at": "2026-12-26T00:00:00Z",
            },
            "ai_agents",
            "ذكاء اصطناعي",
            now=now,
        )
        keep_hype, notes = apply_hard_filters(hype, self._filters())
        self.assertTrue(keep_hype)
        self.assertTrue(any("ضجة" in n for n in notes))

    def test_diversity_selection(self) -> None:
        now = datetime(2026, 12, 27, tzinfo=timezone.utc)
        cands = []
        for i in range(4):
            c = raw_to_candidate(
                {
                    "full_name": f"ai/repo{i}",
                    "name": f"repo{i}",
                    "owner": {"login": "ai"},
                    "html_url": f"https://github.com/ai/repo{i}",
                    "description": "agent",
                    "language": "Python",
                    "stargazers_count": 900 - i * 10,
                    "forks_count": 100,
                    "size": 500,
                    "created_at": "2026-12-20T00:00:00Z",
                    "pushed_at": "2026-12-26T00:00:00Z",
                },
                "ai_agents",
                "AI",
                now=now,
            )
            c.discovery_score = compute_discovery_score(c)
            cands.append(c)

        win = raw_to_candidate(
            {
                "full_name": "win/fasttool",
                "name": "fasttool",
                "owner": {"login": "win"},
                "html_url": "https://github.com/win/fasttool",
                "description": "Fast Rust file explorer",
                "language": "Rust",
                "stargazers_count": 300,
                "forks_count": 40,
                "size": 1200,
                "created_at": "2026-12-18T00:00:00Z",
                "pushed_at": "2026-12-26T00:00:00Z",
            },
            "windows_replacements",
            "بدائل ويندوز",
            now=now,
        )
        win.discovery_score = compute_discovery_score(win)
        cands.append(win)

        picked = select_diverse_top(cands, max_total=3, max_per_track=2)
        self.assertEqual(len(picked), 3)
        self.assertIn("win/fasttool", [p.full_name for p in picked])

        # Verify hidden gem slot reservation keeps buried Rust/security gems ahead of titans
        gem = raw_to_candidate(
            {
                "full_name": "sec/buried-gem",
                "name": "buried-gem",
                "owner": {"login": "sec"},
                "html_url": "https://github.com/sec/buried-gem",
                "description": "Fast Rust packet forensics tool",
                "language": "Rust",
                "stargazers_count": 140,
                "forks_count": 24,
                "size": 800,
                "created_at": "2026-10-01T00:00:00Z",
                "pushed_at": "2026-12-26T00:00:00Z",
            },
            "cybersecurity",
            "الأمن السيبراني",
            now=now,
        )
        gem.discovery_score = compute_discovery_score(gem)
        self.assertEqual(gem.discovery_bucket, "hidden_gem")
        picked_with_gem = select_diverse_top([*cands, gem], max_total=5, max_per_track=2)
        self.assertIn("sec/buried-gem", [p.full_name for p in picked_with_gem])

    def test_telegram_escaping_and_splitting(self) -> None:
        now = datetime(2026, 12, 27, tzinfo=timezone.utc)
        repo = raw_to_candidate(
            {
                "full_name": "org/tool",
                "name": "tool",
                "owner": {"login": "org"},
                "html_url": "https://github.com/org/tool",
                "description": "Fast tool <alpha> & beta",
                "language": "Rust",
                "stargazers_count": 500,
                "forks_count": 50,
                "size": 900,
                "created_at": "2026-12-10T00:00:00Z",
                "pushed_at": "2026-12-26T00:00:00Z",
            },
            "windows_replacements",
            "بدائل ويندوز السريعة",
            now=now,
        )
        audit = StaticAuditReport(
            full_name="org/tool",
            total_tree_entries=30,
            tree_truncated=False,
            source_file_count=15,
            test_file_count=3,
            has_ci=True,
            has_dockerfile=False,
            has_readme=True,
            has_license=True,
            files_scanned=["Cargo.toml", "src/main.rs"],
            release=ReleaseInfo(tag_name="v0.4.0", published_at="2026-12-20", has_windows_asset=True),
            issues=IssueSummary(total_sampled=5, crash_or_quality_count=1, bug_issues=["#12: freeze on startup"]),
        )
        ev = build_static_fallback_evaluation(repo, audit)
        item = DigestItem(repo=repo, audit=audit, evaluation=ev)

        card = format_item_card_html(item, index=1)
        self.assertIn("&lt;alpha&gt; &amp; beta", card)
        self.assertIn("الفكرة", card)
        self.assertIn("التجربة والتشغيل", card)
        self.assertIn("<blockquote expandable>", card)
        # Ensure clean vertical layout without BiDi-breaking pipes on the card
        self.assertNotIn(" | ", card)

        kb = build_item_keyboard(item, interactive=False)
        rows = kb["inline_keyboard"]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][0]["url"], "https://github.com/org/tool")
        self.assertEqual(rows[0][1]["copy_text"]["text"], "https://github.com/org/tool")
        self.assertEqual(rows[1][0]["url"], "https://github.com/org/tool/releases/latest")

        kb_live = build_item_keyboard(item, interactive=True)
        self.assertEqual(len(kb_live["inline_keyboard"]), 3)
        self.assertEqual(kb_live["inline_keyboard"][2][0]["callback_data"], "a:org/tool")

        md = render_markdown_report("وكيل الفاروق", [item], 10, 4)
        self.assertIn("org/tool", md)
        self.assertIn("الأخطاء (Bugs) والنضج", md)

        long_msg = ("سطر تجريبي طويل\n\n" * 400).strip()
        chunks = split_telegram_message(long_msg, max_len=3900)
        self.assertGreater(len(chunks), 1)
        self.assertTrue(all(len(c) <= 3900 for c in chunks))

    def test_pick_best_gemini_model(self) -> None:
        payload = {
            "models": [
                {"name": "models/gemini-3.5-flash-tts", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-3.5-flash-lite", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-3.8-flash-preview", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/text-embedding-004", "supportedGenerationMethods": ["embedContent"]},
            ]
        }
        self.assertEqual(_pick_best_gemini_model(payload), "gemini-3.5-flash-lite")


if __name__ == "__main__":
    unittest.main()

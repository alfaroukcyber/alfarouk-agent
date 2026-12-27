"""SQLite persistence for Alfarouk Agent (star history, cooldowns, evaluations, feedback)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .models import EvaluationResult, RepoCandidate


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None = None) -> str:
    return (dt or _utc_now()).isoformat(timespec="seconds")


class Database:
    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._init_schema()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Database:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS repos (
                full_name TEXT PRIMARY KEY,
                track_id TEXT,
                html_url TEXT,
                language TEXT,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                last_stars INTEGER NOT NULL DEFAULT 0,
                last_sent_at TEXT,
                last_sent_stars INTEGER,
                last_score REAL,
                last_risk_level TEXT,
                catalog_item_json TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS star_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                stars INTEGER NOT NULL,
                forks INTEGER NOT NULL,
                open_issues INTEGER NOT NULL,
                recorded_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_snapshots_repo_time
                ON star_snapshots(full_name, recorded_at);

            CREATE TABLE IF NOT EXISTS evaluations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                evaluated_at TEXT NOT NULL,
                score REAL NOT NULL,
                risk_level TEXT NOT NULL,
                recommend INTEGER NOT NULL,
                evaluator_mode TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                audit_details_text TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                verdict TEXT NOT NULL CHECK(verdict IN ('like', 'dislike')),
                reason TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                mode TEXT NOT NULL,
                discovered_count INTEGER DEFAULT 0,
                audited_count INTEGER DEFAULT 0,
                sent_count INTEGER DEFAULT 0,
                notes TEXT DEFAULT ''
            );
            """
        )
        # Safe migrations for existing local databases
        eval_cols = {row["name"] for row in self._conn.execute("PRAGMA table_info(evaluations)").fetchall()}
        if "audit_details_text" not in eval_cols:
            self._conn.execute("ALTER TABLE evaluations ADD COLUMN audit_details_text TEXT DEFAULT ''")
        repo_cols = {row["name"] for row in self._conn.execute("PRAGMA table_info(repos)").fetchall()}
        if "catalog_item_json" not in repo_cols:
            self._conn.execute("ALTER TABLE repos ADD COLUMN catalog_item_json TEXT DEFAULT ''")
        self._conn.commit()

    def record_snapshot(self, repo: RepoCandidate, now: datetime | None = None) -> tuple[int | None, float | None, float | None]:
        """Store snapshot and compute real star delta relative to previous snapshot."""
        ts = now or _utc_now()
        ts_iso = _iso(ts)

        prev_rows = self._conn.execute(
            """
            SELECT stars, recorded_at FROM star_snapshots
            WHERE full_name = ?
            ORDER BY recorded_at DESC
            LIMIT 30
            """,
            (repo.full_name,),
        ).fetchall()

        delta_stars: int | None = None
        delta_hours: float | None = None
        real_spd: float | None = None

        chosen = None
        for row in prev_rows:
            prev_dt = datetime.fromisoformat(row["recorded_at"])
            hours = (ts - prev_dt).total_seconds() / 3600.0
            if hours >= 6.0:
                chosen = (int(row["stars"]), hours)
                break
        if chosen is None and prev_rows:
            prev_dt = datetime.fromisoformat(prev_rows[0]["recorded_at"])
            hours = (ts - prev_dt).total_seconds() / 3600.0
            if hours > 0.05:
                chosen = (int(prev_rows[0]["stars"]), hours)

        if chosen is not None:
            prev_stars, hours = chosen
            delta_stars = repo.stars - prev_stars
            delta_hours = round(hours, 2)
            real_spd = round(delta_stars / max(hours / 24.0, 0.25), 1)

        existing = self._conn.execute(
            "SELECT full_name FROM repos WHERE full_name = ?",
            (repo.full_name,),
        ).fetchone()
        if existing:
            self._conn.execute(
                """
                UPDATE repos
                SET track_id = ?, html_url = ?, language = ?, last_seen_at = ?, last_stars = ?
                WHERE full_name = ?
                """,
                (repo.track_id, repo.html_url, repo.language, ts_iso, repo.stars, repo.full_name),
            )
        else:
            self._conn.execute(
                """
                INSERT INTO repos (full_name, track_id, html_url, language, first_seen_at, last_seen_at, last_stars)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (repo.full_name, repo.track_id, repo.html_url, repo.language, ts_iso, ts_iso, repo.stars),
            )

        self._conn.execute(
            """
            INSERT INTO star_snapshots (full_name, stars, forks, open_issues, recorded_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (repo.full_name, repo.stars, repo.forks, repo.open_issues, ts_iso),
        )
        self._conn.commit()
        return delta_stars, delta_hours, real_spd

    def should_skip_cooldown(
        self,
        full_name: str,
        current_stars: int,
        cooldown_days: int,
        jump_pct: float,
        min_jump: int,
        now: datetime | None = None,
    ) -> tuple[bool, str]:
        row = self._conn.execute(
            "SELECT last_sent_at, last_sent_stars FROM repos WHERE full_name = ?",
            (full_name,),
        ).fetchone()
        if not row or not row["last_sent_at"]:
            return False, ""

        ts = now or _utc_now()
        last_sent = datetime.fromisoformat(row["last_sent_at"])
        if ts - last_sent >= timedelta(days=cooldown_days):
            return False, ""

        last_stars = int(row["last_sent_stars"] or 0)
        jump = current_stars - last_stars
        pct = (jump / max(last_stars, 1)) * 100.0
        if jump >= min_jump and pct >= jump_pct:
            return False, f"قفز +{jump} نجمة ({pct:.0f}%) منذ آخر تقرير"

        days_ago = (ts - last_sent).days
        return True, f"أُرسل قبل {days_ago} يوم (الفرق +{jump} نجمة فقط)"

    def save_evaluation(self, result: EvaluationResult, audit_details_text: str = "") -> None:
        now_iso = _iso()
        payload = json.dumps(
            {
                "name_display": result.name_display,
                "track_label": result.track_label,
                "what_it_does": result.what_it_does,
                "how_it_works": result.how_it_works,
                "run_hint": result.run_hint,
                "why_worthy": result.why_worthy,
                "security_summary": result.security_summary,
                "third_party_deps": result.third_party_deps,
                "bugs_and_maturity": result.bugs_and_maturity,
                "watch_out": result.watch_out,
                "risk_level": result.risk_level,
                "risk_reason": result.risk_reason,
                "score": result.score,
                "recommend": result.recommend,
                "wrapper_or_hype": result.wrapper_or_hype,
            },
            ensure_ascii=False,
        )
        self._conn.execute(
            """
            INSERT INTO evaluations (full_name, evaluated_at, score, risk_level, recommend, evaluator_mode, summary_json, audit_details_text)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result.full_name,
                now_iso,
                float(result.score),
                result.risk_level,
                1 if result.recommend else 0,
                result.evaluator_mode,
                payload,
                audit_details_text,
            ),
        )
        self._conn.execute(
            """
            UPDATE repos
            SET last_score = ?, last_risk_level = ?
            WHERE full_name = ?
            """,
            (float(result.score), result.risk_level, result.full_name),
        )
        self._conn.commit()

    def save_catalog_entry(self, full_name: str, entry: dict[str, Any]) -> None:
        self._conn.execute(
            "UPDATE repos SET catalog_item_json = ? WHERE full_name = ?",
            (json.dumps(entry, ensure_ascii=False), full_name),
        )
        self._conn.commit()

    def get_catalog_rows(self) -> list[dict[str, Any]]:
        """Return every evaluated repository along with its latest evaluation and feedback."""
        rows = self._conn.execute(
            """
            SELECT
                r.full_name,
                r.track_id,
                r.html_url,
                r.language,
                r.first_seen_at,
                r.last_seen_at,
                r.last_stars,
                r.last_sent_at,
                r.last_score,
                r.last_risk_level,
                r.catalog_item_json,
                (
                    SELECT e.summary_json FROM evaluations e
                    WHERE e.full_name = r.full_name
                    ORDER BY e.id DESC LIMIT 1
                ) AS latest_summary_json,
                (
                    SELECT e.evaluator_mode FROM evaluations e
                    WHERE e.full_name = r.full_name
                    ORDER BY e.id DESC LIMIT 1
                ) AS latest_evaluator_mode,
                (
                    SELECT e.evaluated_at FROM evaluations e
                    WHERE e.full_name = r.full_name
                    ORDER BY e.id DESC LIMIT 1
                ) AS latest_evaluated_at,
                (
                    SELECT f.verdict FROM feedback f
                    WHERE f.full_name = r.full_name
                    ORDER BY f.id DESC LIMIT 1
                ) AS latest_feedback
            FROM repos r
            WHERE r.last_score IS NOT NULL OR r.catalog_item_json != ''
            ORDER BY COALESCE(r.last_score, 0) DESC, r.last_stars DESC
            """
        ).fetchall()
        return [dict(row) for row in rows]

    def get_latest_audit_details(self, full_name: str) -> str:
        row = self._conn.execute(
            "SELECT audit_details_text FROM evaluations WHERE full_name = ? ORDER BY id DESC LIMIT 1",
            (full_name,),
        ).fetchone()
        return str(row["audit_details_text"] or "") if row else ""

    def mark_sent(self, full_name: str, stars: int, score: float, risk_level: str) -> None:
        self._conn.execute(
            """
            UPDATE repos
            SET last_sent_at = ?, last_sent_stars = ?, last_score = ?, last_risk_level = ?
            WHERE full_name = ?
            """,
            (_iso(), stars, float(score), risk_level, full_name),
        )
        self._conn.commit()

    def add_feedback(self, full_name: str, verdict: str, reason: str = "") -> None:
        norm = verdict.strip().lower()
        if norm not in ("like", "dislike"):
            raise ValueError("verdict must be 'like' or 'dislike'")
        self._conn.execute(
            """
            INSERT INTO feedback (full_name, verdict, reason, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (full_name.strip(), norm, reason.strip(), _iso()),
        )
        self._conn.commit()

    def get_feedback_summary(self, limit: int = 16) -> str:
        rows = self._conn.execute(
            """
            SELECT full_name, verdict, reason FROM feedback
            ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
        if not rows:
            return "لا يوجد سجل تفضيلات بعد."
        likes = [f"{r['full_name']}" + (f" ({r['reason']})" if r["reason"] else "") for r in rows if r["verdict"] == "like"]
        dislikes = [f"{r['full_name']}" + (f" ({r['reason']})" if r["reason"] else "") for r in rows if r["verdict"] == "dislike"]
        parts = []
        if likes:
            parts.append("أعجبت المستخدم: " + "، ".join(likes))
        if dislikes:
            parts.append("لم تعجب المستخدم: " + "، ".join(dislikes))
        return "\n".join(parts)

    def start_run(self, mode: str) -> int:
        cur = self._conn.execute(
            "INSERT INTO runs (started_at, mode) VALUES (?, ?)",
            (_iso(), mode),
        )
        self._conn.commit()
        return int(cur.lastrowid)

    def finish_run(
        self,
        run_id: int,
        discovered: int,
        audited: int,
        sent: int,
        notes: str = "",
    ) -> None:
        self._conn.execute(
            """
            UPDATE runs
            SET finished_at = ?, discovered_count = ?, audited_count = ?, sent_count = ?, notes = ?
            WHERE id = ?
            """,
            (_iso(), discovered, audited, sent, notes, run_id),
        )
        self._conn.commit()

    def get_stats(self) -> dict[str, Any]:
        repos_count = self._conn.execute("SELECT COUNT(*) FROM repos").fetchone()[0]
        sent_count = self._conn.execute("SELECT COUNT(*) FROM repos WHERE last_sent_at IS NOT NULL").fetchone()[0]
        snaps_count = self._conn.execute("SELECT COUNT(*) FROM star_snapshots").fetchone()[0]
        evals_count = self._conn.execute("SELECT COUNT(*) FROM evaluations").fetchone()[0]
        feedback_count = self._conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]
        last_runs = self._conn.execute(
            "SELECT started_at, mode, discovered_count, audited_count, sent_count FROM runs ORDER BY id DESC LIMIT 5"
        ).fetchall()
        top_repos = self._conn.execute(
            """
            SELECT full_name, track_id, last_stars, last_score, last_risk_level, last_sent_at
            FROM repos
            WHERE last_score IS NOT NULL
            ORDER BY last_score DESC, last_stars DESC
            LIMIT 8
            """
        ).fetchall()
        return {
            "repos_tracked": repos_count,
            "repos_sent": sent_count,
            "snapshots": snaps_count,
            "evaluations": evals_count,
            "feedback": feedback_count,
            "last_runs": [dict(r) for r in last_runs],
            "top_repos": [dict(r) for r in top_repos],
        }

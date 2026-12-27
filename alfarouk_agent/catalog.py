"""Catalog builder & static JSON exporter for the Alfarouk Cyber Lab Mini App."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import AppConfig
from .db import Database
from .models import DigestItem

VALID_TRACK_IDS = ("windows_arsenal", "ai_agents", "cybersecurity")

# Map legacy track IDs seamlessly into the merged legendary track
LEGACY_TRACK_MAP = {
    "windows_replacements": "windows_arsenal",
    "windows_devtools": "windows_arsenal",
}

TRACK_META_DEFAULT = [
    {"id": "windows_arsenal", "label": "ترسانة ويندوز والمطورين", "short": "ترسانة ويندوز", "icon": "⚡"},
    {"id": "ai_agents", "label": "ذكاء اصطناعي ووكلاء عمليون", "short": "الذكاء الاصطناعي", "icon": "◈"},
    {"id": "cybersecurity", "label": "الأمن السيبراني", "short": "الأمن السيبراني", "icon": "☠"},
]

TRACK_KEYWORDS: dict[str, re.Pattern[str]] = {
    "windows_arsenal": re.compile(
        r"(task manager|file explorer|file manager|taskbar|start menu|window switcher|launcher|win32|gpui|tauri|disk usage|system monitor|بديل\s+(?:مدير|مستكشف|شريط|ويندوز|مهام|ملفات)|مدير مهام|مستكشف الملفات|شريط المهام|ويندوز 11|ويندوز 10)",
        re.IGNORECASE,
    ),
    "ai_agents": re.compile(
        r"(\bai\b|\bllm\b|\bagent\b|\bmcp\b|ollama|whisper|openai|gemini|anthropic|ذكاء اصطناعي|وكلاء|وكيل)",
        re.IGNORECASE,
    ),
    "cybersecurity": re.compile(
        r"(pentest|cyber|security|osint|scanner|recon|exploit|malware|forensics|reverse engineering|اختراق|أمن سيبراني|الأمن الهجومي|ثغرات)",
        re.IGNORECASE,
    ),
}


def normalize_track_id(tid: str) -> str:
    clean = str(tid or "").strip()
    return LEGACY_TRACK_MAP.get(clean, clean)


def infer_tracks(primary_track: str, ai_secondary: list[str], text_blob: str) -> list[str]:
    """Return ordered unique track IDs across the 3 legendary tracks."""
    tracks: list[str] = []
    prim = normalize_track_id(primary_track)
    if prim in VALID_TRACK_IDS:
        tracks.append(prim)
    for t in ai_secondary:
        nt = normalize_track_id(t)
        if nt in VALID_TRACK_IDS and nt not in tracks:
            tracks.append(nt)
    for tid, pattern in TRACK_KEYWORDS.items():
        if tid not in tracks and pattern.search(text_blob):
            tracks.append(tid)
    if not tracks:
        tracks.append("windows_arsenal")
    return tracks[:3]


def classify_gem_tier(stars: int, forks: int, stars_per_day: float, score: float) -> str:
    """Classify each tool as legendary titan, truly buried hidden gem, or rising."""
    fork_ratio = forks / max(stars, 1)
    if (stars >= 5000 or stars_per_day >= 250) and score >= 8.0:
        return "legendary"
    if 20 <= stars <= 1500 and stars_per_day < 60 and (fork_ratio >= 0.05 or forks >= 8):
        return "hidden_gem"
    if stars <= 1000 and stars_per_day < 60 and score >= 7.5:
        return "hidden_gem"
    return "rising"


def _track_label_for(track_id: str) -> str:
    for meta in TRACK_META_DEFAULT:
        if meta["id"] == track_id:
            return meta["label"]
    return track_id


def digest_item_to_catalog_entry(item: DigestItem, discovered_at: str | None = None) -> dict[str, Any]:
    r = item.repo
    e = item.evaluation
    a = item.audit
    counts = a.severity_counts()
    now_iso = discovered_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    blob = " ".join([r.full_name, r.description, e.what_it_does, e.how_it_works, " ".join(r.topics)])
    tracks = infer_tracks(r.track_id, e.secondary_tracks, blob)
    release_tag = a.release.tag_name if (a.release and a.release.tag_name) else ""
    release_url = f"{r.html_url}/releases/latest" if a.release else f"{r.html_url}/releases"
    gem_tier = classify_gem_tier(r.stars, r.forks, r.stars_per_day, float(e.score))

    return {
        "full_name": r.full_name,
        "name": e.name_display or r.name,
        "url": r.html_url,
        "release_url": release_url,
        "release_tag": release_tag,
        "has_windows_asset": bool(a.release and a.release.has_windows_asset),
        "unsigned_warning": bool(a.release and a.release.mentions_unsigned_or_smartscreen),
        "track_id": tracks[0],
        "tracks": tracks,
        "track_label": _track_label_for(tracks[0]),
        "gem_tier": gem_tier,
        "language": r.language or "غير محددة",
        "license": r.license_name or "غير واضحة",
        "stars": r.stars,
        "forks": r.forks,
        "fork_ratio": r.fork_ratio,
        "stars_per_day": r.stars_per_day,
        "delta_stars": r.delta_stars,
        "delta_hours": r.delta_hours,
        "age_days": round(r.age_days, 1),
        "open_issues": r.open_issues,
        "topics": r.topics[:8],
        "score": round(float(e.score), 1),
        "risk_level": e.risk_level,
        "risk_reason": e.risk_reason,
        "what_it_does": e.what_it_does,
        "how_it_works": e.how_it_works,
        "run_hint": e.run_hint,
        "why_worthy": e.why_worthy,
        "security_summary": e.security_summary,
        "third_party_deps": e.third_party_deps,
        "bugs_and_maturity": e.bugs_and_maturity,
        "watch_out": e.watch_out,
        "evaluator_mode": e.evaluator_mode,
        "severity_counts": counts,
        "unsafe_blocks": a.unsafe_block_count,
        "source_files": a.source_file_count,
        "test_files": a.test_file_count,
        "has_ci": a.has_ci,
        "has_dockerfile": a.has_dockerfile,
        "files_scanned": a.files_scanned[:16],
        "files_scanned_note": a.files_skipped_note,
        "external_hosts": a.external_hosts[:12],
        "env_keys": a.env_keys_referenced[:10],
        "committed_binaries": a.committed_binaries[:6],
        "driver_files": a.driver_files[:6],
        "findings": [
            {
                "severity": f.severity,
                "category": f.category,
                "title": f.title,
                "file": f"{f.file_path}:{f.line_no}",
                "snippet": f.snippet[:120],
            }
            for f in a.findings[:10]
        ],
        "bug_issues": (a.issues.bug_issues[:5] if a.issues else []),
        "security_issues": (a.issues.security_issues[:4] if a.issues else []),
        "updated_at": now_iso,
        "first_seen_at": now_iso,
    }


def _row_to_backfill_entry(row: dict[str, Any]) -> dict[str, Any] | None:
    """Reconstruct or normalize a catalog entry (migrating legacy tracks cleanly)."""
    raw_cat = row.get("catalog_item_json") or ""
    if raw_cat:
        try:
            entry = json.loads(raw_cat)
            blob = " ".join([
                str(entry.get("full_name", "")),
                str(entry.get("what_it_does", "")),
                str(entry.get("how_it_works", "")),
                " ".join(entry.get("topics") or []),
            ])
            tracks = infer_tracks(str(entry.get("track_id") or ""), list(entry.get("tracks") or []), blob)
            entry["track_id"] = tracks[0]
            entry["tracks"] = tracks
            entry["track_label"] = _track_label_for(tracks[0])
            entry["stars"] = int(row.get("last_stars") or entry.get("stars") or 0)
            entry["gem_tier"] = classify_gem_tier(
                entry["stars"],
                int(entry.get("forks") or 0),
                float(entry.get("stars_per_day") or 0.0),
                float(entry.get("score") or 0.0),
            )
            if row.get("latest_feedback"):
                entry["feedback"] = row["latest_feedback"]
            if row.get("first_seen_at") and not entry.get("first_seen_at"):
                entry["first_seen_at"] = row["first_seen_at"]
            return entry
        except json.JSONDecodeError:
            pass

    raw_sum = row.get("latest_summary_json") or ""
    if not raw_sum:
        return None
    try:
        ev = json.loads(raw_sum)
    except json.JSONDecodeError:
        return None

    full_name = str(row.get("full_name") or "")
    url = str(row.get("html_url") or f"https://github.com/{full_name}")
    stars = int(row.get("last_stars") or 0)
    score = round(float(ev.get("score") or row.get("last_score") or 0.0), 1)
    blob = " ".join([full_name, str(ev.get("what_it_does", "")), str(ev.get("how_it_works", ""))])
    tracks = infer_tracks(str(row.get("track_id") or ""), list(ev.get("secondary_tracks") or []), blob)

    return {
        "full_name": full_name,
        "name": str(ev.get("name_display") or full_name.split("/")[-1]),
        "url": url,
        "release_url": f"{url}/releases",
        "release_tag": "",
        "has_windows_asset": "نعم" in str(ev.get("how_it_works", "")) and "ويندوز" in str(ev.get("how_it_works", "")),
        "unsigned_warning": "SmartScreen" in str(ev.get("security_summary", "")) or "غير موقّع" in str(ev.get("security_summary", "")),
        "track_id": tracks[0],
        "tracks": tracks,
        "track_label": _track_label_for(tracks[0]),
        "gem_tier": classify_gem_tier(stars, 0, 0.0, score),
        "language": str(row.get("language") or "غير محددة"),
        "license": "غير واضحة",
        "stars": stars,
        "forks": 0,
        "fork_ratio": 0.0,
        "stars_per_day": 0.0,
        "delta_stars": None,
        "delta_hours": None,
        "age_days": 0,
        "open_issues": 0,
        "topics": [],
        "score": score,
        "risk_level": str(ev.get("risk_level") or row.get("last_risk_level") or "yellow"),
        "risk_reason": str(ev.get("risk_reason") or ""),
        "what_it_does": str(ev.get("what_it_does") or ""),
        "how_it_works": str(ev.get("how_it_works") or ""),
        "run_hint": str(ev.get("run_hint") or ""),
        "why_worthy": str(ev.get("why_worthy") or ""),
        "security_summary": str(ev.get("security_summary") or ""),
        "third_party_deps": str(ev.get("third_party_deps") or ""),
        "bugs_and_maturity": str(ev.get("bugs_and_maturity") or ""),
        "watch_out": str(ev.get("watch_out") or ""),
        "evaluator_mode": str(row.get("latest_evaluator_mode") or "static_only"),
        "severity_counts": {},
        "unsafe_blocks": 0,
        "source_files": 0,
        "test_files": 0,
        "has_ci": False,
        "has_dockerfile": False,
        "files_scanned": [],
        "files_scanned_note": "",
        "external_hosts": [],
        "env_keys": [],
        "committed_binaries": [],
        "driver_files": [],
        "findings": [],
        "bug_issues": [],
        "security_issues": [],
        "updated_at": str(row.get("latest_evaluated_at") or row.get("last_seen_at") or ""),
        "first_seen_at": str(row.get("first_seen_at") or row.get("last_seen_at") or ""),
        "feedback": row.get("latest_feedback") or "",
    }


def export_catalog(cfg: AppConfig, output_path: Path | None = None) -> tuple[Path, int]:
    """Export all tracked evaluated repositories into miniapp/catalog.json atomically.

    Preserves previously exported items from an existing catalog.json so cloud runs
    never lose history even when actions/cache is cold or evicted.
    """
    dest = Path(output_path) if output_path else cfg.catalog_path
    dest.parent.mkdir(parents=True, exist_ok=True)

    merged: dict[str, dict[str, Any]] = {}
    if dest.exists():
        try:
            prev_payload = json.loads(dest.read_text(encoding="utf-8"))
            for old_item in prev_payload.get("items") or []:
                fn = str(old_item.get("full_name") or "").strip()
                if fn:
                    merged[fn] = old_item
        except (OSError, json.JSONDecodeError):
            pass

    with Database(cfg.db_path) as db:
        rows = db.get_catalog_rows()

    for row in rows:
        entry = _row_to_backfill_entry(row)
        if entry and entry.get("full_name"):
            merged[entry["full_name"]] = entry

    items = sorted(
        merged.values(),
        key=lambda x: (float(x.get("score") or 0.0), int(x.get("stars") or 0)),
        reverse=True,
    )

    payload = {
        "schema_version": 2,
        "agent_name": cfg.name,
        "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "total_items": len(items),
        "tracks": TRACK_META_DEFAULT,
        "items": items,
    }
    tmp_path = dest.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp_path.replace(dest)
    return dest, len(items)

"""End-to-end discovery, filtering, deep auditing, evaluation, and digest pipeline."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from .catalog import digest_item_to_catalog_entry, export_catalog
from .code_auditor import audit_repository
from .config import AppConfig
from .db import Database
from .evaluator import evaluate_repository
from .github_client import GitHubClient, GitHubRateLimitError
from .models import DigestItem, RepoCandidate
from .telegram_notifier import (
    format_audit_detail_html,
    render_markdown_report,
    save_markdown_report,
    send_daily_summary_to_telegram,
    send_digest_to_telegram,
    send_item_card_to_telegram,
)


@dataclass
class PipelineResult:
    discovered_count: int = 0
    filtered_count: int = 0
    audited_count: int = 0
    evaluated_count: int = 0
    items: list[DigestItem] = field(default_factory=list)
    report_path: str = ""
    catalog_path: str = ""
    catalog_total: int = 0
    telegram_messages_sent: int = 0
    warnings: list[str] = field(default_factory=list)


def _parse_iso(ts: str) -> datetime:
    if not ts:
        return datetime.now(timezone.utc)
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    return datetime.fromisoformat(ts)


def raw_to_candidate(
    raw: dict[str, Any],
    track_id: str,
    track_label: str,
    now: datetime | None = None,
) -> RepoCandidate:
    ts = now or datetime.now(timezone.utc)
    created_str = str(raw.get("created_at") or "")
    created_dt = _parse_iso(created_str)
    age_days = max((ts - created_dt).total_seconds() / 86400.0, 0.5)
    stars = int(raw.get("stargazers_count") or 0)
    forks = int(raw.get("forks_count") or 0)
    lic = raw.get("license")
    lic_name = str(lic.get("spdx_id") or lic.get("name") or "none") if isinstance(lic, dict) else "none"
    owner_obj = raw.get("owner") or {}

    return RepoCandidate(
        full_name=str(raw.get("full_name") or ""),
        name=str(raw.get("name") or ""),
        owner=str(owner_obj.get("login") or ""),
        html_url=str(raw.get("html_url") or ""),
        description=str(raw.get("description") or ""),
        language=str(raw.get("language") or ""),
        stars=stars,
        forks=forks,
        open_issues=int(raw.get("open_issues_count") or 0),
        size_kb=int(raw.get("size") or 0),
        topics=[str(t).lower() for t in (raw.get("topics") or [])],
        license_name=lic_name,
        created_at=created_str,
        pushed_at=str(raw.get("pushed_at") or ""),
        default_branch=str(raw.get("default_branch") or "main"),
        is_fork=bool(raw.get("fork")),
        is_archived=bool(raw.get("archived")),
        track_id=track_id,
        track_label=track_label,
        age_days=round(age_days, 2),
        stars_per_day=round(stars / max(age_days, 1.0), 2),
        fork_ratio=round(forks / max(stars, 1), 4),
    )


def apply_hard_filters(repo: RepoCandidate, filters: dict[str, Any]) -> tuple[bool, list[str]]:
    """Return (keep, notes)."""
    notes: list[str] = []
    if not repo.full_name or repo.is_fork or repo.is_archived:
        return False, ["مؤرشف أو Fork"]

    min_size = int(filters.get("min_repo_size_kb", 50))
    if repo.size_kb < min_size:
        return False, [f"حجم المستودع صغير جداً ({repo.size_kb}KB)"]

    name_low = repo.full_name.lower()
    desc_low = repo.description.lower()

    for kw in filters.get("excluded_name_keywords", []):
        if str(kw).lower() in name_low:
            return False, [f"اسم مستبعد ({kw})"]
    for kw in filters.get("excluded_desc_keywords", []):
        if str(kw).lower() in desc_low:
            return False, [f"وصف مستبعد ({kw})"]
    excluded_topics = {str(t).lower() for t in filters.get("excluded_topics", [])}
    hit_topic = excluded_topics.intersection(repo.topics)
    if hit_topic:
        return False, [f"تصنيف مستبعد ({', '.join(sorted(hit_topic))})"]

    # Must have a real programming language (skip pure Markdown lists)
    if not repo.language or repo.language.lower() in ("markdown", "text", "html"):
        if repo.size_kb < 500:
            return False, ["لا يحتوي كود برمجي كافٍ"]
        notes.append("لغة رئيسية غير برمجية — يحتاج تحقق")

    hype_thresh = int(filters.get("hype_star_threshold", 200))
    min_fork_ratio = float(filters.get("min_fork_ratio_for_hype", 0.02))
    if repo.stars >= hype_thresh and repo.fork_ratio < min_fork_ratio:
        notes.append(f"مؤشر ضجة محتمل: نسبة forks منخفضة ({repo.fork_ratio:.3f})")

    return True, notes


def compute_discovery_score(repo: RepoCandidate) -> float:
    """Rank both breakout Titans and buried Hidden Gems with strong engineering signals."""
    score = math.log1p(max(repo.stars_per_day, 0.0)) * 20.0
    if repo.real_stars_per_day is not None and repo.real_stars_per_day > 0:
        score += math.log1p(repo.real_stars_per_day) * 18.0
    # Reward healthy forks ratio (real developer engagement, not empty hype)
    score += min(repo.fork_ratio, 0.25) * 70.0
    # Boost systems/security/native Windows languages
    if repo.language.lower() in ("rust", "zig", "c++", "c", "go", "c#"):
        score += 12.0
    # Penalize very low fork ratio with high stars (possible viral hype/farm)
    if repo.stars >= 250 and repo.fork_ratio < 0.02:
        score -= 20.0
    # Freshness bump for repos under 30 days
    if repo.age_days <= 30:
        score += 8.0

    # Classify & reward truly buried Hidden Gems (real code + healthy engagement, NOT already viral!)
    if 25 <= repo.stars <= 1200 and repo.stars_per_day < 60 and (repo.fork_ratio >= 0.06 or repo.forks >= 8) and repo.size_kb >= 120:
        repo.discovery_bucket = "hidden_gem"
        score += 22.0
        repo.filter_notes.append("جوهرة مدفونة محتملة (تفاعل هندسي قوي قبل الشهرة)")
    elif repo.stars >= 5000 or repo.stars_per_day >= 250:
        repo.discovery_bucket = "legendary"
    else:
        repo.discovery_bucket = "rising"

    return round(score, 2)


def select_diverse_top(
    candidates: list[RepoCandidate],
    max_total: int,
    max_per_track: int,
) -> list[RepoCandidate]:
    """Select top candidates with track diversity AND reserved slots for hidden gems."""
    ordered = sorted(candidates, key=lambda r: r.discovery_score, reverse=True)
    selected: list[RepoCandidate] = []
    chosen_names: set[str] = set()
    counts: dict[str, int] = {}

    # Pass 1: Reserve ~40% of slots for top hidden gems across tracks
    gem_quota = max(1, int(max_total * 0.4))
    for cand in ordered:
        if len(selected) >= gem_quota or len(selected) >= max_total:
            break
        if cand.discovery_bucket != "hidden_gem":
            continue
        if counts.get(cand.track_id, 0) >= max(2, max_per_track):
            continue
        selected.append(cand)
        chosen_names.add(cand.full_name)
        counts[cand.track_id] = counts.get(cand.track_id, 0) + 1

    # Pass 2: Fill with highest-scoring Titans & Rising tools respecting track cap
    for cand in ordered:
        if len(selected) >= max_total:
            break
        if cand.full_name in chosen_names:
            continue
        if counts.get(cand.track_id, 0) >= max_per_track:
            continue
        selected.append(cand)
        chosen_names.add(cand.full_name)
        counts[cand.track_id] = counts.get(cand.track_id, 0) + 1

    # Pass 3: Fill any remaining open slots
    if len(selected) < max_total:
        for cand in ordered:
            if len(selected) >= max_total:
                break
            if cand.full_name not in chosen_names:
                selected.append(cand)
                chosen_names.add(cand.full_name)
    return selected


def run_daily_pipeline(
    cfg: AppConfig,
    dry_run: bool = False,
    no_ai: bool = False,
    no_telegram: bool = False,
    interactive: bool = False,
    style_override: str | None = None,
    limit_override: int | None = None,
    progress: Callable[[str], None] | None = None,
) -> PipelineResult:
    def log(msg: str) -> None:
        if progress:
            progress(msg)

    result = PipelineResult()
    now = datetime.now(timezone.utc)
    f = cfg.filters
    new_date = (now - timedelta(days=int(f.get("recent_days_new", 21)))).strftime("%Y-%m-%d")
    active_date = (now - timedelta(days=int(f.get("recent_days_active", 10)))).strftime("%Y-%m-%d")
    active_max_age = (now - timedelta(days=int(f.get("max_age_days_active", 240)))).strftime("%Y-%m-%d")
    min_stars = int(f.get("min_stars", 60))
    min_stars_ai = max(min_stars, 100)
    per_query = int(f.get("max_per_query", 12))
    max_digest = limit_override if limit_override is not None else cfg.max_daily_digest

    seen: dict[str, RepoCandidate] = {}

    with Database(cfg.db_path) as db, GitHubClient(token=cfg.github_token) as gh:
        run_id = db.start_run(mode="dry_run" if dry_run else "live")

        # Stage 1: Discovery
        log("المرحلة 1/4: البحث في مسارات GitHub الأربعة...")
        for track_id, track in cfg.tracks.items():
            for raw_q in track.queries:
                query = raw_q.format(
                    new_date=new_date,
                    active_date=active_date,
                    active_max_age=active_max_age,
                    min_stars=min_stars,
                    min_stars_ai=min_stars_ai,
                )
                try:
                    hits = gh.search_repos(query, per_page=per_query)
                except GitHubRateLimitError as exc:
                    result.warnings.append(str(exc))
                    log(f"⚠️ {exc}")
                    break
                except Exception as exc:
                    result.warnings.append(f"تعثر استعلام {track_id}: {exc}")
                    continue

                for item in hits:
                    cand = raw_to_candidate(item, track_id, track.label, now=now)
                    if cand.full_name and cand.full_name not in seen:
                        seen[cand.full_name] = cand

        result.discovered_count = len(seen)
        log(f"اكتُشف {result.discovered_count} مستودع فريد. جارٍ تطبيق الفلاتر الصارمة...")

        # Stage 2: Hard Filtering + SQLite snapshot delta + Cooldown
        filtered: list[RepoCandidate] = []
        for cand in seen.values():
            keep, notes = apply_hard_filters(cand, f)
            cand.filter_notes = notes
            if not keep:
                continue

            delta_stars, delta_hours, real_spd = db.record_snapshot(cand, now=now)
            cand.delta_stars = delta_stars
            cand.delta_hours = delta_hours
            cand.real_stars_per_day = real_spd

            skip, cd_reason = db.should_skip_cooldown(
                cand.full_name,
                cand.stars,
                cooldown_days=cfg.report_cooldown_days,
                jump_pct=cfg.re_alert_star_jump_pct,
                min_jump=cfg.re_alert_min_star_jump,
                now=now,
            )
            if skip:
                continue
            if cd_reason:
                cand.filter_notes.append(cd_reason)

            cand.discovery_score = compute_discovery_score(cand)
            filtered.append(cand)

        result.filtered_count = len(filtered)
        shortlist = select_diverse_top(
            filtered,
            max_total=min(cfg.max_candidates_to_audit, max(max_digest * 3, 6)),
            max_per_track=max(cfg.max_per_track + 2, 4),
        )
        log(f"بعد الفلترة: {result.filtered_count} مستودع مؤهل. سيفحص الوكيل كود أفضل {len(shortlist)} مرشحين...")

        # Stage 3: Deep static code & security audit + AI Critic
        feedback_summary = db.get_feedback_summary()
        evaluated_items: list[DigestItem] = []
        eval_cap = min(cfg.max_candidates_to_eval, len(shortlist))

        for idx, cand in enumerate(shortlist[:eval_cap], start=1):
            log(f"المرحلة 3/4 ({idx}/{eval_cap}): فحص كود وأمان {cand.full_name}...")
            try:
                audit = audit_repository(gh, cand, cfg.auditor)
                result.audited_count += 1
            except GitHubRateLimitError as exc:
                result.warnings.append(str(exc))
                log(f"⚠️ توقف الفحص مؤقتاً: {exc}")
                break
            except Exception as exc:
                result.warnings.append(f"تعذر فحص {cand.full_name}: {exc}")
                continue

            evaluation = evaluate_repository(
                cfg,
                cand,
                audit,
                feedback_summary=feedback_summary,
                force_static_only=no_ai,
            )
            result.evaluated_count += 1
            item_tmp = DigestItem(repo=cand, audit=audit, evaluation=evaluation)
            db.save_evaluation(evaluation, audit_details_text=format_audit_detail_html(item_tmp))
            db.save_catalog_entry(cand.full_name, digest_item_to_catalog_entry(item_tmp))

            if evaluation.wrapper_or_hype and not no_ai:
                continue
            if evaluation.recommend and evaluation.score >= (cfg.min_score_to_send if not no_ai else 5.5):
                evaluated_items.append(item_tmp)

        # Rank & cap final digest with track diversity
        evaluated_items.sort(key=lambda it: (it.evaluation.score, it.repo.discovery_score), reverse=True)
        final_items: list[DigestItem] = []
        track_counts: dict[str, int] = {}
        for it in evaluated_items:
            if len(final_items) >= max_digest:
                break
            tid = it.repo.track_id
            if track_counts.get(tid, 0) >= cfg.max_per_track:
                continue
            final_items.append(it)
            track_counts[tid] = track_counts.get(tid, 0) + 1
        result.items = final_items

        # Stage 4: Export catalog JSON, save Markdown archive & optionally send Telegram
        log("المرحلة 4/4: تحديث مكتبة الفاروق وحفظ التقرير…")
        cat_file, cat_total = export_catalog(cfg)
        result.catalog_path = str(cat_file)
        result.catalog_total = cat_total

        today_name = datetime.now().strftime("%Y-%m-%d_%H%M") + ("_dryrun.md" if dry_run else "_digest.md")
        md_content = render_markdown_report(cfg.name, final_items, result.discovered_count, result.audited_count)
        report_file = save_markdown_report(cfg.reports_dir, today_name, md_content)
        result.report_path = str(report_file)

        effective_style = (style_override or cfg.digest_style or "auto").lower()
        if effective_style == "auto":
            effective_style = "summary" if cfg.miniapp_url.startswith("https://") else "cards"

        if not dry_run and not no_telegram and final_items:
            if cfg.telegram_bot_token and cfg.telegram_chat_id:
                if effective_style == "summary":
                    result.telegram_messages_sent = send_daily_summary_to_telegram(
                        cfg.telegram_bot_token,
                        cfg.telegram_chat_id,
                        cfg.name,
                        final_items,
                        result.discovered_count,
                        result.audited_count,
                        miniapp_url=cfg.miniapp_url,
                        total_vault_count=cat_total,
                    )
                else:
                    result.telegram_messages_sent = send_digest_to_telegram(
                        cfg.telegram_bot_token,
                        cfg.telegram_chat_id,
                        cfg.name,
                        final_items,
                        result.discovered_count,
                        result.audited_count,
                        interactive=interactive,
                    )
                for it in final_items:
                    db.mark_sent(it.repo.full_name, it.repo.stars, it.evaluation.score, it.evaluation.risk_level)
            else:
                result.warnings.append("لم يُرسل التقرير لتيليجرام لأن مفاتيح TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID غير مضبوطة.")

        db.finish_run(
            run_id,
            discovered=result.discovered_count,
            audited=result.audited_count,
            sent=len(final_items) if result.telegram_messages_sent > 0 else 0,
            notes="; ".join(result.warnings[:3]),
        )

    return result


def audit_single_repo(
    cfg: AppConfig,
    full_name: str,
    no_ai: bool = False,
    send_telegram: bool = False,
    interactive: bool = False,
    progress: Callable[[str], None] | None = None,
) -> tuple[DigestItem, str]:
    def log(msg: str) -> None:
        if progress:
            progress(msg)

    full_name = full_name.strip().strip("/")
    if full_name.startswith("https://github.com/"):
        full_name = full_name.replace("https://github.com/", "").rstrip("/")
        parts = full_name.split("/")
        full_name = "/".join(parts[:2])
    if full_name.count("/") != 1:
        raise ValueError("صيغة المستودع غير صحيحة. استخدم owner/repo مثل: Ray-lea/Argus")

    with Database(cfg.db_path) as db, GitHubClient(token=cfg.github_token) as gh:
        log(f"جلب بيانات المستودع {full_name}...")
        raw = gh.get_repo(full_name)
        repo = raw_to_candidate(raw, track_id="manual_audit", track_label="فحص مباشر")
        _, notes = apply_hard_filters(repo, cfg.filters)
        repo.filter_notes = notes
        d_stars, d_hours, r_spd = db.record_snapshot(repo)
        repo.delta_stars = d_stars
        repo.delta_hours = d_hours
        repo.real_stars_per_day = r_spd
        repo.discovery_score = compute_discovery_score(repo)

        log("فحص شجرة الملفات، الاعتماديات، الكود الحساس، الـ Issues والإصدار الأخير...")
        audit = audit_repository(gh, repo, cfg.auditor)

        log("تحليل النتائج وبناء التقرير...")
        evaluation = evaluate_repository(
            cfg,
            repo,
            audit,
            feedback_summary=db.get_feedback_summary(),
            force_static_only=no_ai,
        )
        item = DigestItem(repo=repo, audit=audit, evaluation=evaluation)
        db.save_evaluation(evaluation, audit_details_text=format_audit_detail_html(item))
        db.save_catalog_entry(repo.full_name, digest_item_to_catalog_entry(item))

    export_catalog(cfg)
    safe_name = full_name.replace("/", "__")
    md_content = render_markdown_report(
        cfg.name,
        [item],
        discovered=1,
        audited=1,
        title_override=f"تقرير فحص مباشر: {full_name}",
    )
    report_path = save_markdown_report(cfg.reports_dir, f"audit_{safe_name}.md", md_content)

    if send_telegram:
        send_item_card_to_telegram(
            cfg.telegram_bot_token,
            cfg.telegram_chat_id,
            item,
            interactive=interactive,
        )

    return item, str(report_path)

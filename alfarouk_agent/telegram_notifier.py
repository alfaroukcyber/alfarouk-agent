"""Futuristic iPhone-safe Telegram HTML cards, inline keyboards, and Markdown archive writer."""

from __future__ import annotations

import html
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

from .models import DigestItem

RISK_DOT = {
    "green": "🟢",
    "yellow": "🟡",
    "red": "🔴",
}
RISK_BADGE = {
    "green": "🟢 أخضر (منخفض المخاطر)",
    "yellow": "🟡 أصفر (يحتاج حذر ومراجعة)",
    "red": "🔴 أحمر (إشارات خطرة — راجعه قبل التشغيل)",
}
TELEGRAM_MAX_CHARS = 3900
DIVIDER = "━━━━━━━━━━━━━━━"


def _esc(text: str) -> str:
    return html.escape(str(text or "").strip(), quote=False)


def _lri(text: str) -> str:
    """Wrap Latin/numeric tokens with Unicode Left-to-Right Isolate to stop iOS RTL scrambling."""
    return f"\u2066{text}\u2069"


def _short_clip(text: str, max_len: int) -> str:
    clean = " ".join(str(text or "").split())
    if len(clean) <= max_len:
        return clean
    return clean[: max_len - 1].rstrip() + "…"


def _format_velocity(item: DigestItem) -> str:
    r = item.repo
    base = f"{r.stars_per_day:.0f} نجمة/يوم"
    if (
        r.delta_stars is not None
        and r.real_stars_per_day is not None
        and r.delta_hours is not None
        and r.delta_hours >= 0.5
    ):
        sign = "+" if r.delta_stars >= 0 else ""
        return f"{base} ({_lri(f'{sign}{r.delta_stars}')} خلال {r.delta_hours:.1f} س)"
    return base


def _release_label(item: DigestItem) -> str:
    a = item.audit
    if a.release and a.release.has_windows_asset:
        return f"نعم ({_lri(a.release.tag_name)})"
    if a.release:
        return f"تحقق يدوياً ({_lri(a.release.tag_name)})"
    return "بناء من السورس"


def format_digest_header_html(agent_name: str, items: list[DigestItem], discovered: int, audited: int) -> str:
    today = datetime.now().strftime("%Y-%m-%d")
    return (
        f"🛡 <b>{_esc(agent_name)}</b>  •  <code>{_esc(today)}</code>\n"
        f"{DIVIDER}\n"
        f"🔎 فُحص <b>{audited}</b> من أصل <b>{discovered}</b> مستودع\n"
        f"✨ المختار اليوم: <b>{len(items)}</b>"
    )


def format_audit_detail_html(item: DigestItem) -> str:
    """Compact technical evidence block used inside <blockquote expandable> and /audit callbacks."""
    r = item.repo
    a = item.audit
    counts = a.severity_counts()
    stats_str = f"C={counts['CRITICAL']} H={counts['HIGH']} M={counts['MEDIUM']} L={counts['LOW']} unsafe={a.unsafe_block_count}"
    lines = [
        f"<b>الأدلة التقنية — {_lri(_esc(r.full_name))}</b>",
        f"فحص ثابت: {_lri(stats_str)}",
        f"نطاق الفحص: {_esc(a.files_skipped_note)}",
    ]
    if a.external_hosts:
        lines.append("نطاقات خارجية: " + ", ".join(f"<code>{_esc(h)}</code>" for h in a.external_hosts[:8]))
    if a.env_keys_referenced:
        lines.append("مفاتيح مطلوبة: " + ", ".join(f"<code>{_esc(k)}</code>" for k in a.env_keys_referenced[:6]))
    if a.committed_binaries:
        lines.append("ملفات تنفيذية داخل السورس: " + ", ".join(f"<code>{_esc(b)}</code>" for b in a.committed_binaries[:4]))
    if a.driver_files:
        lines.append("ملفات درايفر: " + ", ".join(f"<code>{_esc(d)}</code>" for d in a.driver_files[:4]))
    if a.findings:
        lines.append("")
        lines.append("<b>أبرز الإشارات:</b>")
        for f in a.findings[:6]:
            lines.append(f"• [{_lri(f.severity)}] {_esc(f.title)}\n  <code>{_esc(f.file_path)}:{f.line_no}</code>")
    if a.issues and a.issues.bug_issues:
        lines.append("")
        lines.append("<b>أبرز Issues الأخطاء:</b>")
        for iss in a.issues.bug_issues[:3]:
            lines.append(f"• {_esc(_short_clip(iss, 100))}")
    if a.issues and a.issues.security_issues:
        lines.append("")
        lines.append("<b>Issues أمان/حماية:</b>")
        for iss in a.issues.security_issues[:3]:
            lines.append(f"• {_esc(_short_clip(iss, 100))}")
    lines.append("")
    lines.append("<i>الفحص الآلي يكشف الإشارات المشبوهة ولا يغني عن التجربة في بيئة معزولة.</i>")
    return "\n".join(lines)


def format_item_card_html(item: DigestItem, index: int | None = None) -> str:
    """Futuristic mobile-first Arabic card with one datum per line (zero RTL/LTR scrambling)."""
    r = item.repo
    e = item.evaluation
    a = item.audit
    dot = RISK_DOT.get(e.risk_level, "⚪")
    badge_word = {"green": "أخضر", "yellow": "أصفر", "red": "أحمر"}.get(e.risk_level, e.risk_level)
    num_prefix = f"{index}. " if index is not None else ""

    run_line = _short_clip(e.run_hint or e.how_it_works, 120)
    idea_line = _short_clip(e.what_it_does, 150)
    sec_line = _short_clip(e.security_summary, 200)
    tp_line = _short_clip(e.third_party_deps, 140)
    bug_line = _short_clip(e.bugs_and_maturity, 140)

    detail_block = format_audit_detail_html(item)
    # Keep expandable blockquote comfortably compact so the full card stays far below 3900 chars
    if len(detail_block) > 1500:
        detail_block = detail_block[:1490].rsplit("\n", 1)[0] + "\n…"

    lines = [
        f"{dot} <b>{num_prefix}{_esc(e.name_display)}</b>  •  <b>{_lri(f'{e.score:.1f}/10')}</b>",
        f"<code>{_esc(r.full_name)}</code>",
        DIVIDER,
        f"📂 {_esc(e.track_label)}",
        f"💻 اللغة: <code>{_esc(r.language or 'غير محددة')}</code>",
        f"🪟 جاهز لويندوز: {_esc(_release_label(item))}",
        f"📜 الرخصة: <code>{_esc(r.license_name or 'غير واضحة')}</code>",
        f"⭐ النجوم: <code>{_esc(f'{r.stars:,}')}</code>",
        f"🍴 المشاركات: <code>{_esc(f'{r.forks:,}')}</code>",
        f"🚀 السرعة: {_format_velocity(item)}",
        f"📅 العمر: {_esc(f'{r.age_days:.0f}')} يوم",
        DIVIDER,
        f"🎯 <b>الفكرة</b>\n{_esc(idea_line)}",
        "",
        f"⚙️ <b>التجربة والتشغيل</b>\n{_esc(run_line)}",
        "",
        f"🛡 <b>الأمان ({badge_word})</b>\n{_esc(sec_line)}",
        "",
        f"🧩 <b>الطرف الثالث</b>\n{_esc(tp_line)}",
        "",
        f"🐛 <b>النضج والأخطاء</b>\n{_esc(bug_line)}",
        "",
        f"<blockquote expandable>{detail_block}</blockquote>",
    ]
    return "\n".join(lines)


def _safe_cb_data(prefix: str, full_name: str) -> str:
    data = f"{prefix}:{full_name}"
    if len(data.encode("utf-8")) <= 64:
        return data
    return f"{prefix}:{full_name[:56]}"


def build_item_keyboard(item: DigestItem, interactive: bool = False) -> dict[str, Any]:
    """Always-alive inline buttons (never spinning dead buttons when PC is off)."""
    r = item.repo
    a = item.audit
    release_url = f"{r.html_url}/releases/latest" if a.release else f"{r.html_url}/releases"
    release_text = f"📦 تحميل ({a.release.tag_name})" if (a.release and a.release.tag_name) else "📦 الإصدارات"

    rows: list[list[dict[str, Any]]] = [
        [
            {"text": "↗ فتح في GitHub", "url": r.html_url},
            {"text": "📋 نسخ لـ Antigravity", "copy_text": {"text": r.html_url}},
        ],
        [
            {"text": release_text, "url": release_url},
        ],
    ]
    if interactive:
        rows.append(
            [
                {"text": "🔎 التقرير الكامل", "callback_data": _safe_cb_data("a", r.full_name)},
                {"text": "👍", "callback_data": _safe_cb_data("l", r.full_name)},
                {"text": "👎", "callback_data": _safe_cb_data("x", r.full_name)},
            ]
        )
    return {"inline_keyboard": rows}


def split_telegram_message(text: str, max_len: int = TELEGRAM_MAX_CHARS) -> list[str]:
    if len(text) <= max_len:
        return [text]
    chunks: list[str] = []
    remaining = text
    while remaining:
        if len(remaining) <= max_len:
            chunks.append(remaining)
            break
        split_at = remaining.rfind("\n\n", 0, max_len)
        if split_at < max_len // 2:
            split_at = remaining.rfind("\n", 0, max_len)
        if split_at < max_len // 2:
            split_at = max_len
        chunks.append(remaining[:split_at].rstrip())
        remaining = remaining[split_at:].lstrip()
    return chunks


def send_telegram_messages(
    bot_token: str,
    chat_id: str,
    messages: list[str],
    reply_markup: dict[str, Any] | None = None,
) -> int:
    if not bot_token or not chat_id:
        raise ValueError("TELEGRAM_BOT_TOKEN أو TELEGRAM_CHAT_ID غير مضبوط في ملف .env")
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    sent = 0
    with httpx.Client(timeout=20.0) as client:
        for msg_idx, msg in enumerate(messages):
            chunks = split_telegram_message(msg)
            for c_idx, chunk in enumerate(chunks):
                payload: dict[str, Any] = {
                    "chat_id": chat_id,
                    "text": chunk,
                    "parse_mode": "HTML",
                    "disable_web_page_preview": True,
                }
                if reply_markup and msg_idx == len(messages) - 1 and c_idx == len(chunks) - 1:
                    payload["reply_markup"] = reply_markup
                resp = client.post(url, json=payload)
                if resp.status_code != 200:
                    raise RuntimeError(f"فشل إرسال تيليجرام ({resp.status_code}): {resp.text[:250]}")
                sent += 1
    return sent


def format_daily_summary_html(
    agent_name: str,
    items: list[DigestItem],
    discovered: int,
    audited: int,
    total_vault_count: int | None = None,
) -> str:
    """Single crisp daily index message (replaces 9 separate messages with 1 sleek overview)."""
    today = datetime.now().strftime("%Y-%m-%d")
    lines = [
        f"🛡 <b>{_esc(agent_name)}</b>  •  <code>{_esc(today)}</code>",
        DIVIDER,
        f"🔎 فُحص <b>{audited}</b> من أصل <b>{discovered}</b> مستودع",
        f"✨ الجديد اليوم: <b>{len(items)}</b>",
    ]
    if total_vault_count is not None:
        lines.append(f"📚 إجمالي المكتبة: <b>{total_vault_count}</b> أداة")
    lines.append(DIVIDER)

    for it in items:
        dot = RISK_DOT.get(it.evaluation.risk_level, "⚪")
        score = _lri(f"{it.evaluation.score:.1f}")
        win = " 🪟" if (it.audit.release and it.audit.release.has_windows_asset) else ""
        lines.append(f"{dot} <b>{score}</b>  {_esc(_short_clip(it.evaluation.name_display, 26))}{win}")

    lines.append(DIVIDER)
    lines.append("افتح المكتبة لتصفح التصنيفات، البحث الفوري، المفضلة، وفحص الكود الكامل.")
    return "\n".join(lines)


def send_daily_summary_to_telegram(
    bot_token: str,
    chat_id: str,
    agent_name: str,
    items: list[DigestItem],
    discovered: int,
    audited: int,
    miniapp_url: str = "",
    total_vault_count: int | None = None,
) -> int:
    msg = format_daily_summary_html(agent_name, items, discovered, audited, total_vault_count=total_vault_count)
    kb: dict[str, Any] | None = None
    if miniapp_url.startswith("https://"):
        kb = {
            "inline_keyboard": [
                [{"text": "📚 فتح مكتبة الفاروق", "web_app": {"url": miniapp_url}}],
            ]
        }
    return send_telegram_messages(bot_token, chat_id, [msg], reply_markup=kb)


def send_digest_to_telegram(
    bot_token: str,
    chat_id: str,
    agent_name: str,
    items: list[DigestItem],
    discovered: int,
    audited: int,
    interactive: bool = False,
) -> int:
    sent = 0
    header = format_digest_header_html(agent_name, items, discovered, audited)
    sent += send_telegram_messages(bot_token, chat_id, [header])
    for idx, item in enumerate(items, start=1):
        card = format_item_card_html(item, index=idx)
        kb = build_item_keyboard(item, interactive=interactive)
        sent += send_telegram_messages(bot_token, chat_id, [card], reply_markup=kb)
    return sent


def send_item_card_to_telegram(
    bot_token: str,
    chat_id: str,
    item: DigestItem,
    index: int | None = None,
    interactive: bool = False,
) -> int:
    card = format_item_card_html(item, index=index)
    kb = build_item_keyboard(item, interactive=interactive)
    return send_telegram_messages(bot_token, chat_id, [card], reply_markup=kb)


def answer_callback_query(bot_token: str, callback_query_id: str, text: str) -> None:
    url = f"https://api.telegram.org/bot{bot_token}/answerCallbackQuery"
    with httpx.Client(timeout=10.0) as client:
        client.post(url, json={"callback_query_id": callback_query_id, "text": text, "show_alert": False})


def render_markdown_report(
    agent_name: str,
    items: list[DigestItem],
    discovered: int,
    audited: int,
    title_override: str | None = None,
) -> str:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    title = title_override or f"تقرير {agent_name} اليومي"
    lines = [
        f"# {title}",
        "",
        f"- **التاريخ:** {now_str}",
        f"- **اكتُشف:** {discovered} | **خضع لفحص الكود:** {audited} | **المختار:** {len(items)}",
        "- **تنويه:** الفحص الآلي يرصد الإشارات المشبوهة والاعتماديات ولا يغني عن المراجعة اليدوية أو التشغيل في بيئة معزولة (Sandbox).",
        "",
        "---",
        "",
    ]

    if not items:
        lines.append("لم يجتز أي مشروع اليوم معايير الجودة والفلترة.")
        return "\n".join(lines) + "\n"

    for idx, item in enumerate(items, start=1):
        r = item.repo
        e = item.evaluation
        a = item.audit
        badge = RISK_BADGE.get(e.risk_level, e.risk_level)
        counts = a.severity_counts()

        lines.extend(
            [
                f"## {idx}. {e.name_display} (`{r.full_name}`) — {e.score:.1f}/10",
                "",
                f"- **الرابط:** {r.html_url}",
                f"- **المسار:** {e.track_label} | **اللغة:** {r.language or 'غير محددة'} | **الرخصة:** {r.license_name or 'غير واضحة'}",
                f"- **الأرقام:** ⭐ {r.stars:,} | 🍴 {r.forks:,} (نسبة `{r.fork_ratio:.3f}`) | ⏱ {_format_velocity(item)} | العمر: {r.age_days:.1f} يوم",
                f"- **مستوى الخطر:** {badge}",
                f"- **وضع التقييم:** `{e.evaluator_mode}` | **نطاق الفحص:** {a.files_skipped_note}",
                "",
                f"**🎯 إيش عملها؟**\n{e.what_it_does}",
                "",
                f"**⚙️ كيف تشتغل؟**\n{e.how_it_works}",
                "",
                f"**🚀 طريقة التجربة:** {e.run_hint or 'راجع صفحة الإصدارات أو README'}",
                "",
                f"**💎 ليش تستاهل وقتك؟**\n{e.why_worthy or '—'}",
                "",
                f"**🔒 الأمان وفحص الكود:**\n{e.security_summary}",
                "",
                f"**🧩 الطرف الثالث والاعتماديات:**\n{e.third_party_deps}",
                "",
                f"**🐛 الأخطاء (Bugs) والنضج:**\n{e.bugs_and_maturity}",
                "",
                f"**⚠️ انتبه من:** {e.watch_out}",
                "",
                f"**أرقام الفحص الثابت:** `CRITICAL={counts['CRITICAL']}` | `HIGH={counts['HIGH']}` | `MEDIUM={counts['MEDIUM']}` | `LOW={counts['LOW']}` | `unsafe={a.unsafe_block_count}`",
            ]
        )
        if a.files_scanned:
            lines.append(f"- **الملفات المفحوصة ({len(a.files_scanned)}):** " + ", ".join(f"`{p}`" for p in a.files_scanned))
        if a.external_hosts:
            lines.append("- **نطاقات خارجية في الكود:** " + ", ".join(f"`{h}`" for h in a.external_hosts[:10]))
        if a.findings:
            lines.append("")
            lines.append("**تفاصيل إشارات الفحص الثابت (أبرز 10):**")
            for f in a.findings[:10]:
                lines.append(f"- `[{f.severity}]` **{f.title}** — `{f.file_path}:{f.line_no}` (`{f.snippet[:100]}`)")
        lines.extend(["", "---", ""])

    return "\n".join(lines)


def save_markdown_report(reports_dir: Path, filename: str, content: str) -> Path:
    reports_dir.mkdir(parents=True, exist_ok=True)
    path = reports_dir / filename
    path.write_text(content, encoding="utf-8")
    return path

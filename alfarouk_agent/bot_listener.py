"""Interactive Telegram remote-control listener (locked to your personal chat ID)."""

from __future__ import annotations

import re
import time
from typing import Callable

import httpx

from .config import AppConfig
from .db import Database
from .pipeline import audit_single_repo, run_daily_pipeline
from .telegram_notifier import (
    answer_callback_query,
    send_digest_to_telegram,
    send_item_card_to_telegram,
    send_telegram_messages,
)

GITHUB_URL_RE = re.compile(r"https?://github\.com/([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+)")
OWNER_REPO_RE = re.compile(r"^([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+)$")


def _help_text(agent_name: str) -> str:
    return (
        f"🛡 <b>أوامر {agent_name}</b>\n"
        f"━━━━━━━━━━━━━━━\n"
        f"• أرسل أي رابط GitHub مباشرة (أو <code>/audit owner/repo</code>) لفحصه فوراً.\n"
        f"• <code>/run</code> أو <code>/run 3</code> — جولة اكتشاف جديدة.\n"
        f"• <code>/stats</code> — إحصائيات التتبع والتفضيلات."
    )


def _handle_callback(cfg: AppConfig, cb: dict, log: Callable[[str], None]) -> None:
    cb_id = str(cb.get("id", ""))
    data = str(cb.get("data", ""))
    msg = cb.get("message") or {}
    chat_id = str((msg.get("chat") or {}).get("id", ""))
    if chat_id != str(cfg.telegram_chat_id):
        return

    if ":" not in data:
        return
    action, repo = data.split(":", 1)
    repo = repo.strip()

    if action == "l":
        with Database(cfg.db_path) as db:
            db.add_feedback(repo, "like", "من زر تيليجرام")
        answer_callback_query(cfg.telegram_bot_token, cb_id, f"👍 تم حفظ إعجابك بـ {repo}")
        log(f"Feedback LIKE: {repo}")
    elif action == "x":
        with Database(cfg.db_path) as db:
            db.add_feedback(repo, "dislike", "من زر تيليجرام")
        answer_callback_query(cfg.telegram_bot_token, cb_id, f"👎 تم — سأتجنب المشابه لـ {repo}")
        log(f"Feedback DISLIKE: {repo}")
    elif action == "a":
        with Database(cfg.db_path) as db:
            details = db.get_latest_audit_details(repo)
        if details:
            answer_callback_query(cfg.telegram_bot_token, cb_id, "تم فتح التقرير التقني")
            send_telegram_messages(cfg.telegram_bot_token, cfg.telegram_chat_id, [details])
        else:
            answer_callback_query(cfg.telegram_bot_token, cb_id, "لا توجد تفاصيل محفوظة — جارٍ إعادة الفحص")
            item, _ = audit_single_repo(cfg, repo, progress=log)
            send_item_card_to_telegram(cfg.telegram_bot_token, cfg.telegram_chat_id, item, interactive=True)
        log(f"Details requested: {repo}")


def _handle_message(cfg: AppConfig, msg: dict, log: Callable[[str], None]) -> None:
    chat_id = str((msg.get("chat") or {}).get("id", ""))
    if chat_id != str(cfg.telegram_chat_id):
        # Strictly ignore everyone outside your personal chat ID
        return
    text = str(msg.get("text") or "").strip()
    if not text:
        return

    low = text.lower()
    if low in ("/start", "/help"):
        send_telegram_messages(cfg.telegram_bot_token, cfg.telegram_chat_id, [_help_text(cfg.name)])
        return

    if low == "/stats":
        with Database(cfg.db_path) as db:
            st = db.get_stats()
        reply = (
            f"📊 <b>إحصائيات {cfg.name}</b>\n"
            f"━━━━━━━━━━━━━━━\n"
            f"المستودعات المتتبّعة: <code>{st['repos_tracked']}</code>\n"
            f"المُرسَلة سابقاً: <code>{st['repos_sent']}</code>\n"
            f"لقطات النجوم: <code>{st['snapshots']}</code>\n"
            f"التقييمات: <code>{st['evaluations']}</code>\n"
            f"التفضيلات: <code>{st['feedback']}</code>"
        )
        send_telegram_messages(cfg.telegram_bot_token, cfg.telegram_chat_id, [reply])
        return

    if low.startswith("/run"):
        parts = text.split()
        limit = cfg.max_daily_digest
        if len(parts) >= 2 and parts[1].isdigit():
            limit = max(1, min(int(parts[1]), 10))
        send_telegram_messages(cfg.telegram_bot_token, cfg.telegram_chat_id, [f"⏳ جارٍ البحث وفحص أفضل <b>{limit}</b> مشاريع…"])
        res = run_daily_pipeline(cfg, no_telegram=True, limit_override=limit, progress=log)
        if res.items:
            send_digest_to_telegram(
                cfg.telegram_bot_token,
                cfg.telegram_chat_id,
                cfg.name,
                res.items,
                res.discovered_count,
                res.audited_count,
                interactive=True,
            )
            with Database(cfg.db_path) as db:
                for it in res.items:
                    db.mark_sent(it.repo.full_name, it.repo.stars, it.evaluation.score, it.evaluation.risk_level)
        else:
            send_telegram_messages(cfg.telegram_bot_token, cfg.telegram_chat_id, ["لم يجتز أي مشروع معايير الفلترة اليوم."])
        return

    repo_target = ""
    if low.startswith("/audit "):
        repo_target = text.split(None, 1)[1].strip()
    else:
        m_url = GITHUB_URL_RE.search(text)
        m_slug = OWNER_REPO_RE.match(text)
        if m_url:
            repo_target = m_url.group(1).rstrip("/")
        elif m_slug:
            repo_target = m_slug.group(1)

    if repo_target:
        send_telegram_messages(
            cfg.telegram_bot_token,
            cfg.telegram_chat_id,
            [f"🔎 جارٍ فحص <code>{repo_target}</code> (الكود + الأمان + الـ Issues)…"],
        )
        try:
            item, _ = audit_single_repo(cfg, repo_target, progress=log)
            send_item_card_to_telegram(cfg.telegram_bot_token, cfg.telegram_chat_id, item, interactive=True)
        except Exception as exc:
            send_telegram_messages(cfg.telegram_bot_token, cfg.telegram_chat_id, [f"⚠️ تعذر الفحص: {exc}"])
        return

    send_telegram_messages(cfg.telegram_bot_token, cfg.telegram_chat_id, [_help_text(cfg.name)])


def run_bot_listener(cfg: AppConfig, log: Callable[[str], None]) -> None:
    if not cfg.telegram_bot_token or not cfg.telegram_chat_id:
        raise ValueError("يجب ضبط TELEGRAM_BOT_TOKEN و TELEGRAM_CHAT_ID في ملف .env أولاً.")
    base_url = f"https://api.telegram.org/bot{cfg.telegram_bot_token}"
    offset = 0
    log("بدأ الاستماع لتيليجرام (مقفل على حسابك فقط). أرسل رابط GitHub أو /run أو /stats — Ctrl+C للإيقاف.")

    with httpx.Client(timeout=35.0) as client:
        while True:
            try:
                resp = client.get(
                    f"{base_url}/getUpdates",
                    params={"offset": offset, "timeout": 25, "allowed_updates": '["message","callback_query"]'},
                )
                if resp.status_code != 200:
                    time.sleep(3)
                    continue
                updates = resp.json().get("result", [])
                for upd in updates:
                    offset = max(offset, int(upd["update_id"]) + 1)
                    try:
                        if "callback_query" in upd:
                            _handle_callback(cfg, upd["callback_query"], log)
                        elif "message" in upd:
                            _handle_message(cfg, upd["message"], log)
                    except Exception as inner:
                        log(f"⚠️ خطأ أثناء معالجة تحديث تيليجرام: {inner}")
            except KeyboardInterrupt:
                log("تم إيقاف وضع الاستماع.")
                return
            except Exception as exc:
                log(f"⚠️ تعثر الاتصال المؤقت: {exc}")
                time.sleep(4)

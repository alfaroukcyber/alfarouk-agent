"""Friendly CLI for Alfarouk Agent (وكيل الفاروق)."""

from __future__ import annotations

import argparse
import functools
import http.server
import socketserver
import sys
from typing import Sequence

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .bot_listener import run_bot_listener
from .catalog import export_catalog
from .config import load_config
from .db import Database
from .models import DigestItem
from .pipeline import audit_single_repo, run_daily_pipeline
from .telegram_notifier import send_telegram_messages

RISK_STYLE = {
    "green": ("green", "🟢 أخضر"),
    "yellow": ("yellow", "🟡 أصفر"),
    "red": ("red", "🔴 أحمر"),
}


def _configure_windows_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass


def _print_item(console: Console, item: DigestItem, index: int | None = None) -> None:
    r = item.repo
    e = item.evaluation
    a = item.audit
    style, risk_label = RISK_STYLE.get(e.risk_level, ("white", e.risk_level))
    counts = a.severity_counts()
    title_prefix = f"{index}. " if index is not None else ""
    header = f"{title_prefix}{e.name_display} ({r.full_name}) — {e.score:.1f}/10 | {risk_label}"

    body = (
        f"[bold]الرابط:[/bold] {r.html_url}\n"
        f"[bold]المسار:[/bold] {e.track_label}  |  [bold]اللغة:[/bold] {r.language or 'غير محددة'}  |  [bold]النجوم:[/bold] {r.stars:,}  |  [bold]Forks:[/bold] {r.forks:,} ({r.fork_ratio:.3f})  |  [bold]السرعة:[/bold] {r.stars_per_day:.1f}/يوم\n\n"
        f"[bold cyan]إيش عملها؟[/bold cyan]\n{e.what_it_does}\n\n"
        f"[bold cyan]كيف تشتغل؟[/bold cyan]\n{e.how_it_works}\n\n"
        f"[bold cyan]ليش تستاهل وقتك؟[/bold cyan]\n{e.why_worthy or '—'}\n\n"
        f"[bold {style}]الأمان وفحص الكود ({risk_label}):[/bold {style}]\n{e.security_summary}\n\n"
        f"[bold magenta]الطرف الثالث والاعتماديات:[/bold magenta]\n{e.third_party_deps}\n\n"
        f"[bold blue]الأخطاء (Bugs) والنضج:[/bold blue]\n{e.bugs_and_maturity}\n\n"
        f"[bold yellow]انتبه من:[/bold yellow] {e.watch_out}\n\n"
        f"[dim]فحص ثابت: CRITICAL={counts['CRITICAL']} HIGH={counts['HIGH']} MEDIUM={counts['MEDIUM']} LOW={counts['LOW']} | unsafe={a.unsafe_block_count} | وضع التقييم: {e.evaluator_mode} | الملفات المفحوصة: {len(a.files_scanned)}[/dim]"
    )
    console.print(Panel(body, title=header, border_style=style, expand=False))

    if a.findings:
        tbl = Table(title=f"أبرز إشارات الفحص الثابت — {r.full_name}", show_lines=False)
        tbl.add_column("الخطورة", style="bold")
        tbl.add_column("الوصف")
        tbl.add_column("الموقع")
        tbl.add_column("الدليل")
        for f in a.findings[:8]:
            tbl.add_row(f.severity, f.title, f"{f.file_path}:{f.line_no}", f.snippet[:80])
        console.print(tbl)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="alfarouk",
        description="وكيل الفاروق — اكتشاف مشاريع GitHub السريعة وفحص الكود والمخاطر.",
    )
    parser.add_argument("--config", help="مسار مخصص لملف config.yaml", default=None)
    parser.add_argument("--env", help="مسار مخصص لملف .env", default=None)

    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="تشغيل جولة الاكتشاف والفحص اليومي")
    p_run.add_argument("--dry-run", action="store_true", help="معاينة محلية بدون إرسال تيليجرام أو تحديث حالة الإرسال")
    p_run.add_argument("--no-ai", action="store_true", help="فحص ثابت فقط بدون استدعاء API ذكاء اصطناعي")
    p_run.add_argument("--no-telegram", action="store_true", help="حفظ التقرير محلياً بدون إرسال إلى تيليجرام")
    p_run.add_argument("--interactive", action="store_true", help="إضافة أزرار التفاعل (التقرير الكامل / 👍 / 👎) عند تشغيل listen")
    p_run.add_argument("--summary", action="store_true", help="إرسال رسالة ملخص يومية واحدة مع زر فتح المكتبة")
    p_run.add_argument("--cards", action="store_true", help="إرسال كرت منفصل لكل أداة بدلاً من الملخص الموحد")
    p_run.add_argument("--limit", type=int, default=None, help="عدد المشاريع في التقرير")

    p_audit = sub.add_parser("audit", help="فحص مستودع محدد مباشرة (مثال: Ray-lea/Argus)")
    p_audit.add_argument("repo", help="اسم المستودع بصيغة owner/repo أو رابط GitHub")
    p_audit.add_argument("--no-ai", action="store_true", help="فحص ثابت فقط بدون مفتاح AI")
    p_audit.add_argument("--telegram", action="store_true", help="إرسال نتيجة الفحص إلى تيليجرام أيضاً")
    p_audit.add_argument("--interactive", action="store_true", help="تضمين أزرار التفاعل (يتطلب تشغيل listen)")

    sub.add_parser("export-catalog", help="تحديث ملف miniapp/catalog.json من قاعدة البيانات")

    p_serve = sub.add_parser("serve-miniapp", help="معاينة مكتبة الفاروق (Mini App) محلياً في المتصفح")
    p_serve.add_argument("--port", type=int, default=8765, help="المنفذ المحلي (الافتراضي: 8765)")

    sub.add_parser("listen", help="تشغيل وضع التحكم عن بُعد عبر تيليجرام (فحص روابط + أزرار 👍/👎)")
    sub.add_parser("stats", help="عرض إحصائيات قاعدة البيانات والسجل")

    p_fb = sub.add_parser("feedback", help="تسجيل رأيك في مشروع لتحسين الذوق مستقبلاً")
    p_fb.add_argument("repo", help="owner/repo")
    p_fb.add_argument("verdict", choices=["like", "dislike"])
    p_fb.add_argument("reason", nargs="*", default=[], help="سبب اختياري")

    sub.add_parser("test-telegram", help="إرسال رسالة اختبار إلى بوت تيليجرام")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _configure_windows_utf8()
    console = Console()
    args = build_parser().parse_args(argv)
    cfg = load_config(config_path=args.config, env_path=args.env)

    try:
        if args.command == "run":
            style_override = "summary" if args.summary else ("cards" if args.cards else None)
            console.print(Panel(f"[bold]تشغيل {cfg.name}[/bold] | مزود التقييم: [cyan]{'static_only (--no-ai)' if args.no_ai else cfg.active_llm_provider()}[/cyan]", border_style="cyan"))
            res = run_daily_pipeline(
                cfg,
                dry_run=args.dry_run,
                no_ai=args.no_ai,
                no_telegram=args.no_telegram,
                interactive=args.interactive,
                style_override=style_override,
                limit_override=args.limit,
                progress=lambda m: console.print(f"[dim]• {m}[/dim]"),
            )
            console.print()
            if res.items:
                for idx, it in enumerate(res.items, start=1):
                    _print_item(console, it, index=idx)
            else:
                console.print("[yellow]لم يجتز أي مشروع معايير الفلترة اليوم.[/yellow]")

            console.print(f"\n[bold green]تم حفظ التقرير في:[/bold green] {res.report_path}")
            if res.catalog_path:
                console.print(f"[bold green]تم تحديث مكتبة الفاروق ({res.catalog_total} أداة):[/bold green] {res.catalog_path}")
            if res.telegram_messages_sent:
                console.print(f"[bold green]أُرسلت {res.telegram_messages_sent} رسالة إلى تيليجرام.[/bold green]")
            for w in res.warnings:
                console.print(f"[yellow]تحذير:[/yellow] {w}")
            return 0

        if args.command == "audit":
            item, report_path = audit_single_repo(
                cfg,
                args.repo,
                no_ai=args.no_ai,
                send_telegram=args.telegram,
                interactive=args.interactive,
                progress=lambda m: console.print(f"[dim]• {m}[/dim]"),
            )
            console.print()
            _print_item(console, item)
            console.print(f"\n[bold green]تم حفظ التقرير المفصّل في:[/bold green] {report_path}")
            return 0

        if args.command == "export-catalog":
            path, count = export_catalog(cfg)
            console.print(f"[bold green]تم تصدير {count} أداة إلى المكتبة:[/bold green] {path}")
            return 0

        if args.command == "serve-miniapp":
            path, count = export_catalog(cfg)
            miniapp_dir = cfg.base_dir / "miniapp"
            handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(miniapp_dir))
            socketserver.TCPServer.allow_reuse_address = True
            console.print(Panel(
                f"تم تجهيز [bold]{count}[/bold] أداة في مكتبة الفاروق.\n"
                f"افتح الرابط في المتصفح للمعاينة: [bold cyan]http://127.0.0.1:{args.port}/[/bold cyan]\n"
                f"[dim](اضغط Ctrl+C للإيقاف)[/dim]",
                title="معاينة مكتبة الفاروق (Mini App)",
                border_style="cyan",
            ))
            with socketserver.TCPServer(("127.0.0.1", args.port), handler) as httpd:
                try:
                    httpd.serve_forever()
                except KeyboardInterrupt:
                    console.print("\n[dim]تم إيقاف الخادم المحلي.[/dim]")
            return 0

        if args.command == "listen":
            run_bot_listener(cfg, log=lambda m: console.print(f"[dim]• {m}[/dim]"))
            return 0

        if args.command == "stats":
            with Database(cfg.db_path) as db:
                st = db.get_stats()
            console.print(Panel(
                f"المستودعات المتتبّعة: [bold]{st['repos_tracked']}[/bold]\n"
                f"المُرسَلة سابقاً: [bold]{st['repos_sent']}[/bold]\n"
                f"لقطات النجوم المحفوظة: [bold]{st['snapshots']}[/bold]\n"
                f"التقييمات المحفوظة: [bold]{st['evaluations']}[/bold]\n"
                f"التفضيلات (Feedback): [bold]{st['feedback']}[/bold]",
                title=f"إحصائيات {cfg.name}",
                border_style="cyan",
            ))
            if st["top_repos"]:
                t = Table(title="أعلى المشاريع تقييماً")
                t.add_column("المستودع")
                t.add_column("المسار")
                t.add_column("النجوم")
                t.add_column("التقييم")
                t.add_column("المخاطر")
                for row in st["top_repos"]:
                    t.add_row(row["full_name"], str(row["track_id"]), str(row["last_stars"]), f"{row['last_score']:.1f}", str(row["last_risk_level"]))
                console.print(t)
            return 0

        if args.command == "feedback":
            reason = " ".join(args.reason)
            with Database(cfg.db_path) as db:
                db.add_feedback(args.repo, args.verdict, reason)
            console.print(f"[green]تم حفظ تقييمك ({args.verdict}) للمشروع {args.repo}.[/green]")
            return 0

        if args.command == "test-telegram":
            sent = send_telegram_messages(
                cfg.telegram_bot_token,
                cfg.telegram_chat_id,
                [f"✅ <b>{cfg.name}</b> متصل بنجاح! جاهز لإرسال تقارير GitHub اليومية."],
            )
            console.print(f"[bold green]نجح الاختبار! أُرسلت {sent} رسالة.[/bold green]")
            return 0

    except Exception as exc:
        console.print(f"[bold red]خطأ:[/bold red] {exc}")
        return 1

    return 0

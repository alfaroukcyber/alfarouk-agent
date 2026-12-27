"""AI critic (Gemini / OpenAI-compatible) + strict static fallback evaluator."""

from __future__ import annotations

import json
import re
import time
from typing import Any

import httpx

from .config import AppConfig
from .models import EvaluationResult, RepoCandidate, StaticAuditReport

SYSTEM_PROMPT = """أنت "ناقد الفاروق"، مهندس برمجيات وأمن سيبراني خبير (ويندوز، Rust، C++، Python، أدوات المطورين، AI Agents).
مهمتك فحص مشاريع GitHub بحياد وصرامة كاملة (لا تطبل أبداً ولا تعيد نسخ كلام التسويق).

ذوق المستخدم:
- يعشق "ترسانة ويندوز والمطورين": بدائل ويندوز السريعة والخفيفة والأدوات العميقة (مثل Ray-lea/Argus بـ Rust+GPUI، و gelenmedya/rustyfiles بـ Rust+GPU، و smooth لشريط المهام).
- يهتم بالذكاء الاصطناعي العملي (بدون wrappers فارغة فوق API مدفوع)، وأدوات الأمن السيبراني الحقيقية (هجومي/دفاعي/هندسة عكسية/OSINT).
- يقدّر "الجواهر المدفونة" (مشاريع تحت 1000 نجمة بكود نظيف ومبتكر ونشاط حقيقي) تماماً بقدر الأساطير الكبيرة.

قواعد التقييم والصياغة (مهم: يُعرض على شاشة الآيفون، فكن مختصراً وحاداً):
1. كل حقل يكون قصيراً ومباشراً وواضحاً بالعربية الفصحى السهلة (سطر إلى سطرين كحد أقصى — ممنوع المقالات الطويلة!).
2. اعتمد فقط على الأدلة الموجودة أمامك (README + الكود المفحوص + نتائج الفحص الأمني الثابت + الاعتماديات + الـ Issues + الـ Release). لا تخترع ميزات أو ثغرات غير موجودة.
3. كن ذكياً في فهم السياق الأمني: إذا استخدمت أداة بديل مدير مهام IFEO أو صلاحيات مدير أو درايفر اختياري وكان موثقاً، وضّح ذلك بهدوء كـ "أصفر" (يحتاج حذر ومراجعة) وليس اتهاماً أعمى بالبرمجيات الخبيثة. أما وجود تنفيذ مخفي/تحميل مشبوه/مفاتيح مسرّبة/ملفات تنفيذية مجهولة داخل السورس فقيّمه "أحمر".
4. وضّح اعتماديات الطرف الثالث عند التنفيذ (سيرفرات خارجية، API مدفوع، telemetry، درايفر، ملفات غير موقّعة/SmartScreen). لا تذكر تحذير توقيع رقمي أو نسخة ويندوز تنفيذية إلا إذا ظهر ذلك فعلاً في بيانات الـ Release أمامك.
5. في النصوص العربية استخدم الكلمات العربية: "أخضر" أو "أصفر" أو "أحمر" ولا تكتب كلمات إنجليزية مثل yellow/red داخل الشرح.
6. اذكر حالة الأخطاء (Bugs) والنضج باختصار شديد بناءً على الـ Issues المفتوحة والاختبارات وCI.
7. أرجع كائن JSON صالح فقط بدون أي نص خارجه أو علامات markdown.

الحقول المطلوبة في JSON:
{
  "name_display": "اسم الأداة المختصر",
  "what_it_does": "جملة واحدة حادة (أقل من 18 كلمة) تشرح المشكلة التي تحلها الأداة",
  "how_it_works": "جملة واحدة مختصرة عن التقنية وكيف تشتغل (استنتجها من الملفات والاعتماديات — ممنوع كتابة راجع المستودع للتفاصيل)",
  "run_hint": "طريقة التجربة أو التثبيت في سطر قصير (مثال: حمّل Setup.exe من الإصدارات، أو smooth --try، أو docker compose up)",
  "why_worthy": "جملة واحدة: لماذا تستاهل وقتك مقارنة بالبديل الافتراضي",
  "security_summary": "سطر إلى سطرين عن الأمان وأبرز دليل من الفحص الثابت إن وُجد",
  "third_party_deps": "سطر واحد: سيرفرات خارجية / API مدفوع / telemetry / درايفر / توقيع رقمي",
  "bugs_and_maturity": "سطر واحد: حالة الأخطاء والاختبارات وCI والنضج",
  "watch_out": "سطر واحد: أهم عيب أو فخ يجب تعرفه قبل التحميل",
  "risk_level": "green أو yellow أو red",
  "risk_reason": "سبب مستوى المخاطر في كلمات قليلة",
  "secondary_tracks": ["أضف 0 إلى 2 معرف من: windows_arsenal, ai_agents, cybersecurity فقط إن انطبقت فعلاً"],
  "score": 8.2,
  "recommend": true,
  "wrapper_or_hype": false
}
"""


def _build_user_prompt(repo: RepoCandidate, audit: StaticAuditReport, feedback_summary: str) -> str:
    deps_lines = []
    for d in audit.dependencies:
        line = f"- {d.ecosystem} ({d.manifest_path}): {d.total_deps} deps"
        if d.notable_deps:
            line += f" | بارزة: {', '.join(d.notable_deps[:10])}"
        if d.suspicious_scripts:
            line += f" | سكريبتات: {'; '.join(d.suspicious_scripts[:4])}"
        if d.git_or_url_deps:
            line += f" | روابط git/url: {'; '.join(d.git_or_url_deps[:4])}"
        deps_lines.append(line)

    finding_lines = [
        f"- [{f.severity}/{f.category}] {f.title} @ {f.file_path}:{f.line_no} -> `{f.snippet[:100]}`"
        for f in audit.findings[:18]
    ]
    release_text = "لا يوجد إصدار (Release) منشور."
    if audit.release:
        release_text = (
            f"Tag: {audit.release.tag_name} ({audit.release.published_at[:10]}) | "
            f"Windows asset: {'نعم' if audit.release.has_windows_asset else 'لا'} | "
            f"تحذير توقيع/SmartScreen في الوصف: {'نعم' if audit.release.mentions_unsigned_or_smartscreen else 'لا'} | "
            f"Assets: {', '.join(audit.release.assets[:8])}"
        )

    issues_text = "لا توجد بيانات Issues."
    if audit.issues:
        issues_text = (
            f"عُيّنت {audit.issues.total_sampled} Issue مفتوحة (منها {audit.issues.crash_or_quality_count} تحمل طابع bug/crash/error).\n"
            f"Bug issues: {' | '.join(audit.issues.bug_issues[:6]) or 'لا يوجد'}\n"
            f"Security/AV issues: {' | '.join(audit.issues.security_issues[:5]) or 'لا يوجد'}"
        )

    velocity_line = f"{repo.stars_per_day:.1f} نجمة/يوم منذ الإنشاء"
    if repo.delta_stars is not None and repo.real_stars_per_day is not None:
        velocity_line += f" | نمو مرصود فعلياً: +{repo.delta_stars} نجمة خلال {repo.delta_hours} ساعة (~{repo.real_stars_per_day}/يوم)"

    return f"""بيانات المستودع:
- الاسم: {repo.full_name}
- المسار: {repo.track_label}
- الرابط: {repo.html_url}
- الوصف: {repo.description or 'بدون وصف'}
- اللغة: {repo.language or 'غير محددة'} | الرخصة: {repo.license_name or 'غير واضحة'}
- النجوم: {repo.stars} | Forks: {repo.forks} (نسبة forks: {repo.fork_ratio:.3f}) | Open Issues: {repo.open_issues}
- العمر: {repo.age_days:.1f} يوم | السرعة: {velocity_line}
- ملاحظات الفلترة: {', '.join(repo.filter_notes) or 'لا يوجد'}
- آخر تحديث كود (push): {repo.pushed_at[:10]}
- Topics: {', '.join(repo.topics[:10]) or 'لا يوجد'}

ملخص البنية والفحص الثابت:
- ملفات مصدرية: ~{audit.source_file_count} | ملفات اختبار: {audit.test_file_count} | CI: {'نعم' if audit.has_ci else 'لا'} | Dockerfile: {'نعم' if audit.has_dockerfile else 'لا'}
- مستوى الخطر الثابت المبدئي: {audit.static_risk_level} ({'; '.join(audit.static_risk_reasons)})
- نطاق الفحص: {audit.files_skipped_note}
- ملفات تنفيذية مجمعة داخل السورس: {', '.join(audit.committed_binaries) or 'لا يوجد'}
- سكريبتات تثبيت/بناء: {', '.join(audit.installer_scripts[:8]) or 'لا يوجد'}
- ملفات درايفر/نظام منخفض المستوى: {', '.join(audit.driver_files[:8]) or 'لا يوجد'}
- كتل unsafe في Rust: {audit.unsafe_block_count}
- نطاقات خارجية فريدة مكتشفة في الكود: {', '.join(audit.external_hosts[:12]) or 'لا يوجد'}
- مفاتيح API/بيئة مذكورة: {', '.join(audit.env_keys_referenced) or 'لا يوجد'}

الاعتماديات:
{chr(10).join(deps_lines) or '- لم تُقرأ ملفات اعتماديات.'}

أبرز نتائج الفحص الأمني الثابت:
{chr(10).join(finding_lines) or '- لم تُرصد أنماط مشبوهة في الملفات المفحوصة.'}

الإصدار الأخير (Release):
{release_text}

الـ Issues المفتوحة (مؤشر الأخطاء):
{issues_text}

ذوق المستخدم السابق:
{feedback_summary}

مقتطف README:
\"\"\"{audit.readme_excerpt[:6500]}\"\"\"

عينات من الكود والبناء الفعلية:
\"\"\"{audit.code_bundle[:18000]}\"\"\"
"""


def _extract_json_object(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1)
    else:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    data = json.loads(cleaned)
    if not isinstance(data, dict):
        raise ValueError("AI response JSON is not an object")
    return data


_GEMINI_MODEL_CACHE: dict[str, str] = {}


def _pick_best_gemini_model(models_payload: dict[str, Any], exclude: set[str] | None = None) -> str | None:
    """Pick the best current Flash text model supporting generateContent."""
    skip = exclude or set()
    candidates: list[tuple[int, str]] = []
    for item in models_payload.get("models", []):
        name = str(item.get("name", ""))
        methods = item.get("supportedGenerationMethods") or []
        if "generateContent" not in methods:
            continue
        model_id = name.split("/", 1)[-1]
        if model_id in skip:
            continue
        low = model_id.lower()
        if "gemini" not in low:
            continue
        if any(bad in low for bad in ("embedding", "imagen", "veo", "tts", "audio", "live", "image", "robotics", "computer-use", "thinking")):
            continue
        score = 0
        if "flash-lite" in low:
            score += 40
        elif "flash" in low:
            score += 35
        elif "pro" in low:
            score += 10
        if "preview" in low or "exp" in low:
            score -= 10
        ver_match = re.search(r"gemini-(\d+(?:\.\d+)?)", low)
        ver_num = float(ver_match.group(1)) if ver_match else 0.0
        candidates.append((score * 100 + int(ver_num * 10), model_id))
    if not candidates:
        return None
    candidates.sort(reverse=True)
    return candidates[0][1]


def _call_gemini_once(client: httpx.Client, api_key: str, model: str, user_prompt: str) -> httpx.Response:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    payload = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": {
            "temperature": 0.25,
            "responseMimeType": "application/json",
        },
    }
    return client.post(url, params={"key": api_key}, json=payload)


def _call_gemini(cfg: AppConfig, user_prompt: str) -> dict[str, Any]:
    cache_key = cfg.gemini_model
    model = _GEMINI_MODEL_CACHE.get(cache_key, cfg.gemini_model)
    tried_models: set[str] = set()
    resp: httpx.Response | None = None

    with httpx.Client(timeout=60.0) as client:
        for attempt in range(3):
            tried_models.add(model)
            resp = _call_gemini_once(client, cfg.gemini_api_key, model, user_prompt)
            if resp.status_code == 200:
                break
            if resp.status_code in (404, 429, 500, 502, 503, 504):
                # Retry once on transient overload, or switch to another healthy Flash model
                if resp.status_code in (429, 500, 502, 503, 504) and attempt == 0:
                    time.sleep(1.5)
                list_resp = client.get(
                    "https://generativelanguage.googleapis.com/v1beta/models",
                    params={"key": cfg.gemini_api_key},
                )
                if list_resp.status_code == 200:
                    picked = _pick_best_gemini_model(list_resp.json(), exclude=tried_models)
                    if picked:
                        if resp.status_code == 404:
                            _GEMINI_MODEL_CACHE[cache_key] = picked
                        model = picked
                        continue
                if resp.status_code in (500, 502, 503, 504) and attempt < 2:
                    time.sleep(2.0)
                    continue
            break

    assert resp is not None
    if resp.status_code != 200:
        compact = " ".join(resp.text.split())
        raise RuntimeError(f"Gemini API error ({resp.status_code}) on {model}: {compact[:220]}")
    data = resp.json()
    candidates = data.get("candidates") or []
    if not candidates:
        raise RuntimeError(f"Gemini ({model}) لم يُرجع أي نتيجة.")
    parts = candidates[0].get("content", {}).get("parts", [])
    text = "".join(str(p.get("text", "")) for p in parts)
    return _extract_json_object(text)


def _call_openai_compatible(cfg: AppConfig, user_prompt: str) -> dict[str, Any]:
    url = f"{cfg.openai_base_url}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if cfg.openai_api_key:
        headers["Authorization"] = f"Bearer {cfg.openai_api_key}"
    payload = {
        "model": cfg.openai_model,
        "temperature": 0.25,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    with httpx.Client(timeout=60.0) as client:
        resp = client.post(url, headers=headers, json=payload)
    if resp.status_code != 200:
        raise RuntimeError(f"LLM API error ({resp.status_code}): {resp.text[:300]}")
    data = resp.json()
    text = data["choices"][0]["message"]["content"]
    return _extract_json_object(str(text))


def _clamp_risk(value: str, static_risk: str) -> str:
    norm = str(value).strip().lower()
    if norm not in ("green", "yellow", "red"):
        return static_risk
    # Never let AI downgrade a deterministic RED finding to GREEN silently
    if static_risk == "red" and norm == "green":
        return "yellow"
    return norm


def build_static_fallback_evaluation(repo: RepoCandidate, audit: StaticAuditReport) -> EvaluationResult:
    """Deterministic Arabic report when no AI API key is configured yet."""
    counts = audit.severity_counts()
    desc = repo.description.strip() or "لا يوجد وصف مختصر في GitHub."

    how_bits = [f"مبني بـ {repo.language or 'تقنية غير محددة'}"]
    if audit.dependencies:
        ecos = ", ".join(sorted({d.ecosystem for d in audit.dependencies}))
        how_bits.append(f"نظام اعتماديات: {ecos}")
    if audit.release and audit.release.has_windows_asset:
        how_bits.append(f"يتوفر إصدار جاهز لويندوز ({audit.release.tag_name})")
    elif audit.release:
        how_bits.append(f"آخر إصدار: {audit.release.tag_name} (راجع الأصول للتحقق من نسخة ويندوز)")
    else:
        how_bits.append("لا يوجد Release جاهز — غالباً يحتاج بناء من السورس")
    how_text = "، ".join(how_bits) + "."

    # Security summary
    sec_bits = [
        f"نتيجة الفحص الثابت ({audit.files_skipped_note}): CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}."
    ]
    if audit.findings:
        top = audit.findings[:3]
        sec_bits.append("أبرز الملاحظات: " + " | ".join(f"{f.title} ({f.file_path}:{f.line_no})" for f in top))
    if audit.committed_binaries:
        sec_bits.append("ملفات تنفيذية داخل السورس: " + ", ".join(audit.committed_binaries[:4]))
    if audit.unsafe_block_count:
        sec_bits.append(f"عدد كتل unsafe في Rust: {audit.unsafe_block_count}")

    # Third party summary
    tp_bits = []
    if audit.env_keys_referenced:
        tp_bits.append("يذكر مفاتيح خارجية: " + ", ".join(audit.env_keys_referenced[:6]))
    if audit.external_hosts:
        tp_bits.append("نطاقات خارجية في الكود: " + ", ".join(audit.external_hosts[:6]))
    if audit.driver_files:
        tp_bits.append("ملفات درايفر/وصول منخفض: " + ", ".join(audit.driver_files[:4]))
    if audit.release and audit.release.mentions_unsigned_or_smartscreen:
        tp_bits.append("وصف الإصدار يذكر عدم التوقيع الرقمي أو تحذير SmartScreen/Defender")
    if not tp_bits:
        tp_bits.append("لم تُرصد اعتماديات خارجية خطرة واضحة في الملفات المفحوصة.")

    # Bugs & maturity
    bug_bits = [f"ملفات مصدرية ~{audit.source_file_count}، اختبارات: {audit.test_file_count}، CI: {'نعم' if audit.has_ci else 'لا'}."]
    if audit.issues:
        bug_bits.append(
            f"من آخر {audit.issues.total_sampled} Issue مفتوحة توجد {audit.issues.crash_or_quality_count} مرتبطة بـ bug/crash."
        )
        if audit.issues.bug_issues:
            bug_bits.append("أمثلة: " + " | ".join(audit.issues.bug_issues[:2]))
        if audit.issues.security_issues:
            bug_bits.append("قضايا أمان/حماية: " + " | ".join(audit.issues.security_issues[:2]))

    # Simple honest heuristic score in static-only mode
    score = 6.0
    if repo.stars_per_day >= 25:
        score += 1.2
    elif repo.stars_per_day >= 10:
        score += 0.6
    if audit.test_file_count > 0:
        score += 0.5
    if audit.has_ci:
        score += 0.4
    if audit.release and audit.release.has_windows_asset:
        score += 0.5
    if repo.fork_ratio < 0.02 and repo.stars >= 200:
        score -= 1.0
    if audit.static_risk_level == "red":
        score -= 2.2
    elif audit.static_risk_level == "yellow":
        score -= 0.5
    score = round(max(1.0, min(9.5, score)), 1)

    watch_out = "الوضع الحالي فحص ثابت فقط (بدون مفتاح AI) — أضف GEMINI_API_KEY للحصول على نقد أعمق للكود."
    if audit.static_risk_reasons:
        watch_out = audit.static_risk_reasons[0] + " — راجع التفاصيل قبل التنفيذ."

    return EvaluationResult(
        full_name=repo.full_name,
        name_display=repo.name,
        track_label=repo.track_label,
        what_it_does=desc,
        how_it_works=how_text,
        why_worthy=f"نمو سريع ({repo.stars_per_day:.1f} نجمة/يوم، {repo.stars} نجمة و{repo.forks} fork) ضمن مسار {repo.track_label}.",
        security_summary=" ".join(sec_bits),
        third_party_deps=" | ".join(tp_bits),
        bugs_and_maturity=" ".join(bug_bits),
        watch_out=watch_out,
        risk_level=audit.static_risk_level,
        risk_reason="; ".join(audit.static_risk_reasons[:2]),
        score=score,
        recommend=(score >= 6.0 and audit.static_risk_level != "red"),
        wrapper_or_hype=(repo.fork_ratio < 0.02 and repo.stars >= 200),
        evaluator_mode="static_only",
        run_hint=(
            f"حمّل الإصدار {audit.release.tag_name} لويندوز"
            if (audit.release and audit.release.has_windows_asset)
            else "يحتاج بناء أو مراجعة صفحة المشروع"
        ),
        raw_json={},
    )


def evaluate_repository(
    cfg: AppConfig,
    repo: RepoCandidate,
    audit: StaticAuditReport,
    feedback_summary: str = "",
    force_static_only: bool = False,
) -> EvaluationResult:
    provider = "static_only" if force_static_only else cfg.active_llm_provider()
    if provider == "static_only":
        return build_static_fallback_evaluation(repo, audit)

    user_prompt = _build_user_prompt(repo, audit, feedback_summary or "لا يوجد سجل تفضيلات بعد.")
    try:
        if provider == "gemini":
            data = _call_gemini(cfg, user_prompt)
        else:
            data = _call_openai_compatible(cfg, user_prompt)
    except Exception as exc:
        fallback = build_static_fallback_evaluation(repo, audit)
        fallback.watch_out = f"تعذر استدعاء ناقد AI ({exc.__class__.__name__}: {str(exc)[:120]}) — تم اعتماد الفحص الثابت فقط."
        return fallback

    raw_score = data.get("score", 5.0)
    try:
        score = round(max(1.0, min(10.0, float(raw_score))), 1)
    except (TypeError, ValueError):
        score = 5.0

    risk_level = _clamp_risk(str(data.get("risk_level", audit.static_risk_level)), audit.static_risk_level)
    return EvaluationResult(
        full_name=repo.full_name,
        name_display=str(data.get("name_display") or repo.name),
        track_label=repo.track_label,
        what_it_does=str(data.get("what_it_does") or repo.description or "غير محدد"),
        how_it_works=str(data.get("how_it_works") or "راجع المستودع للتفاصيل."),
        why_worthy=str(data.get("why_worthy") or ""),
        security_summary=str(data.get("security_summary") or ""),
        third_party_deps=str(data.get("third_party_deps") or ""),
        bugs_and_maturity=str(data.get("bugs_and_maturity") or ""),
        watch_out=str(data.get("watch_out") or ""),
        risk_level=risk_level,
        risk_reason=str(data.get("risk_reason") or "; ".join(audit.static_risk_reasons[:2])),
        score=score,
        recommend=bool(data.get("recommend", score >= cfg.min_score_to_send)),
        wrapper_or_hype=bool(data.get("wrapper_or_hype", False)),
        evaluator_mode=provider,
        run_hint=str(data.get("run_hint") or "").strip(),
        secondary_tracks=[str(t).strip() for t in (data.get("secondary_tracks") or []) if isinstance(t, str)],
        raw_json=data,
    )

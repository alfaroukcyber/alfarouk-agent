"""Deterministic static code, security, dependency, and third-party auditor."""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Any

from .github_client import GitHubClient
from .models import (
    DependencySummary,
    RepoCandidate,
    SecurityFinding,
    StaticAuditReport,
)

SOURCE_EXTENSIONS = {
    ".rs", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".go", ".zig", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
    ".cs", ".java", ".kt", ".swift", ".ps1", ".psm1", ".sh", ".bash",
    ".bat", ".cmd", ".nsi", ".wxs", ".toml", ".manifest",
}
TEST_PATH_RE = re.compile(r"(^|/)(tests?|__tests__|spec|testing)/|(_test\.|\.test\.|\.spec\.|^test_)", re.IGNORECASE)
CI_PATH_RE = re.compile(r"^\.github/workflows/.+\.ya?ml$", re.IGNORECASE)
BINARY_EXTS = {".exe", ".dll", ".sys", ".msi", ".scr", ".hta", ".vbs", ".so", ".dylib"}
DRIVER_PATH_RE = re.compile(r"(\.sys$|\.inf$|driver[s]?/|kernel|ring0|winring0|pawnio|wdk)", re.IGNORECASE)
INSTALLER_EXTS = {".ps1", ".psm1", ".bat", ".cmd", ".sh", ".nsi", ".wxs", ".manifest"}

MANIFEST_NAMES = {
    "cargo.toml", "package.json", "pyproject.toml", "requirements.txt", "go.mod", "tauri.conf.json",
}
IGNORED_DIR_PARTS = {
    "node_modules", "target", "dist", "build", "vendor", "third_party", "third-party",
    ".git", "__pycache__", "venv", ".venv", "docs", "website", "site", "screenshots",
    "assets", "images", "img", "icons", "fixtures", "testdata",
}
SENSITIVE_NAME_RE = re.compile(
    r"(telemetry|analytics|metric|track|sentry|posthog|update|updater|autoupdate|"
    r"network|http|client|api|webhook|download|install|setup|uninstall|driver|service|"
    r"registry|winreg|regedit|ifeo|elevat|admin|priv|exec|shell|command|process|proc|"
    r"hook|keylog|inject|persist|crypto|auth|secret|token|beacon|socket|remote|browser)",
    re.IGNORECASE,
)
ENTRY_FILE_RE = re.compile(
    r"^(src/|src-tauri/src/|app/|cmd/[^/]+/)?(main|lib|app|index|program)\.(rs|py|ts|tsx|js|go|zig|cs|cpp|c)$",
    re.IGNORECASE,
)
SKIP_FILE_RE = re.compile(r"(\.min\.js$|\.lock$|Cargo\.lock$|package-lock\.json$|pnpm-lock\.yaml$|yarn\.lock$|\.map$)", re.IGNORECASE)

# Rule table: (severity, category, title, regex, note, context_aware_safe_hint)
STATIC_RULES: list[tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "CRITICAL",
        "secret",
        "مفتاح خاص أو سر مكشوف محتمل في الكود",
        re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9]{32,}|AIza[0-9A-Za-z\-_]{35})"),
        "تحقق أنه ليس مثالاً وهمياً أو تسريباً حقيقياً.",
    ),
    (
        "CRITICAL",
        "remote_exec",
        "تنفيذ سكريبت مباشر من الإنترنت (pipe to shell)",
        re.compile(r"(curl|wget)\s+[^\n|]{3,160}\|\s*(sh|bash|zsh|pwsh|powershell)", re.IGNORECASE),
        "ينزّل كوداً من الإنترنت وينفذه مباشرة بدون مراجعة محلية.",
    ),
    (
        "CRITICAL",
        "obfuscation",
        "تنفيذ أوامر PowerShell مشفّرة أو ديناميكية",
        re.compile(r"(Invoke-Expression|\bIEX\s*[\(\$]|-EncodedCommand\b|-enc\s+[A-Za-z0-9+/=]{16,}|DownloadString\s*\(|FromBase64String\s*\()", re.IGNORECASE),
        "نمط شائع في السكريبتات المخفية أو أدوات التثبيت غير الآمنة.",
    ),
    (
        "HIGH",
        "remote_exec",
        "تنزيل ملف تنفيذي أو استدعاء URLDownloadToFile",
        re.compile(r"(URLDownloadToFile|Invoke-WebRequest[^\n]{0,120}-OutFile|WebClient[^\n]{0,80}DownloadFile)", re.IGNORECASE),
        "ينزّل ملفات من طرف ثالث أثناء التشغيل/التثبيت.",
    ),
    (
        "HIGH",
        "persistence",
        "وصول إلى نقاط استمرارية أو استبدال في ويندوز (IFEO/Run/schtasks)",
        re.compile(r"(Image File Execution Options|CurrentVersion\\+Run|\bschtasks\b|\bsc\s+create\b|HKLM\\+SOFTWARE\\+Microsoft\\+Windows\\+CurrentVersion\\+Run)", re.IGNORECASE),
        "قد يكون اختيارياً ومشروعاً (مثل استبدال مدير المهام) أو مؤشر استمرارية غير مرغوبة — راجع السياق.",
    ),
    (
        "HIGH",
        "privilege",
        "تقنيات حقن عمليات أو صلاحيات حساسة على ويندوز",
        re.compile(r"\b(CreateRemoteThread|VirtualAllocEx|WriteProcessMemory|SetWindowsHookEx|SeDebugPrivilege|NtUnmapViewOfSection)\b"),
        "قد تكون مطلوبة في أدوات أمن/تشخيص نظام، لكنها خطيرة إذا لم تكن موثقة.",
    ),
    (
        "HIGH",
        "obfuscation",
        "سلسلة Base64 طويلة جداً محتملة التمويه",
        re.compile(r"""["'][A-Za-z0-9+/]{160,}={0,2}["']"""),
        "تأكد أنها ليست كوداً مخفياً (قد تكون أحياناً أيقونة أو خطاً مدمجاً).",
    ),
    (
        "HIGH",
        "remote_exec",
        "تشغيل نافذة مخفية أو eval ديناميكي",
        re.compile(r"(-WindowStyle\s+Hidden|windowstyle\s+hidden|\beval\s*\(\s*(?:atob|Buffer\.from|decode|fetch|resp))", re.IGNORECASE),
        "تنفيذ مخفي أو غير مباشر يحتاج مراجعة يدوية قبل التشغيل.",
    ),
    (
        "MEDIUM",
        "telemetry",
        "مؤشر Telemetry أو إرسال تقارير/Webhooks خارجية",
        re.compile(r"\b(sentry\.io|posthog|mixpanel\.com|amplitude\.com|segment\.io|google-analytics|discord(?:app)?\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org/bot|bugsnag|rollbar|datadoghq|clarity\.ms)\b", re.IGNORECASE),
        "الأداة قد ترسل بيانات استخدام أو أخطاء أو رسائل إلى طرف ثالث.",
    ),
    (
        "MEDIUM",
        "privilege",
        "طلب صلاحيات مدير (UAC / requireAdministrator)",
        re.compile(r"(requireAdministrator|requestedExecutionLevel[^\n]{0,60}highestAvailable|runas\b)", re.IGNORECASE),
        "يطلب تشغيل البرنامج بصلاحيات Administrator.",
    ),
    (
        "MEDIUM",
        "persistence",
        "تعديل أو قراءة سجل ويندوز (Registry)",
        re.compile(r"(\bwinreg\b|RegSetValueEx|RegCreateKeyEx|RegOpenKeyEx|\bHKEY_LOCAL_MACHINE\b|\bHKEY_CURRENT_USER\b)"),
        "يتعامل مع Windows Registry.",
    ),
    (
        "MEDIUM",
        "remote_exec",
        "تشغيل أوامر نظام أو عمليات خارجية",
        re.compile(r"(Command::new\s*\(|subprocess\.(?:Popen|run|call)\s*\(|os\.system\s*\(|child_process|\bStart-Process\b|ShellExecute)"),
        "يشغّل عمليات/أوامر خارجية أثناء التنفيذ (شائع في أدوات CLI والنظام).",
    ),
    (
        "LOW",
        "code_quality",
        "تعامل مع مسار أوامر shell عبر bash/cmd/powershell",
        re.compile(r"""(\bcmd(?:\.exe)?\b[^\n]{0,40}\s/[cCkK]\b|\bpowershell(?:\.exe)?\b[^\n]{0,40}\s-Command\b)""", re.IGNORECASE),
        "راجع الأوامر المُمرّرة للتأكد من عدم وجود حقن أو أوامر غير موثقة.",
    ),
]

URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?(?:/[^\s\"'`)>]*)?")
IGNORED_HOSTS = {
    "github.com", "raw.githubusercontent.com", "api.github.com", "objects.githubusercontent.com",
    "docs.rs", "crates.io", "npmjs.com", "www.npmjs.com", "registry.npmjs.org", "pypi.org",
    "w3.org", "www.w3.org", "schema.org", "schemas.microsoft.com", "schemas.xmlsoap.org",
    "opensource.org", "spdx.org", "apache.org", "www.apache.org", "gnu.org", "www.gnu.org",
    "mozilla.org", "developer.mozilla.org", "microsoft.com", "learn.microsoft.com",
    "docs.microsoft.com", "example.com", "www.example.com", "localhost", "127.0.0.1",
    "shields.io", "img.shields.io", "badge.fury.io", "choosealicense.com", "mit-license.org",
    "ietf.org", "tools.ietf.org", "datatracker.ietf.org", "unicode.org", "semver.org",
    "json-schema.org", "rust-lang.org", "doc.rust-lang.org", "python.org", "docs.python.org",
    "nodejs.org", "go.dev", "pkg.go.dev", "ziglang.org", "tauri.app", "v2.tauri.app",
    "fonts.googleapis.com", "fonts.gstatic.com", "youtu.be", "youtube.com", "www.youtube.com",
    "x.com", "twitter.com", "reddit.com", "www.reddit.com", "discord.gg", "discord.com",
}

ENV_KEY_RE = re.compile(
    r"\b(OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|OPENROUTER_API_KEY|"
    r"GROQ_API_KEY|DEEPSEEK_API_KEY|COHERE_API_KEY|MISTRAL_API_KEY|ELEVENLABS_API_KEY|"
    r"AWS_SECRET_ACCESS_KEY|STRIPE_SECRET_KEY|SUPABASE_SERVICE_ROLE_KEY|FIREBASE_API_KEY|"
    r"SENTRY_DSN|POSTHOG_API_KEY|TELEGRAM_BOT_TOKEN|DISCORD_WEBHOOK_URL)\b"
)
UNSAFE_RUST_RE = re.compile(r"\bunsafe\s*\{")

NOTABLE_DEPS = {
    "reqwest", "ureq", "hyper", "curl", "attohttpc", "isahc", "surf",
    "winapi", "windows", "windows-sys", "windows-core", "winreg", "ntapi", "sysinfo",
    "wdk", "windows-kernel-rs", "tokio", "axum", "warp", "tonic", "rustls", "native-tls",
    "sentry", "posthog", "opentelemetry", "tracing", "mixpanel",
    "openai", "anthropic", "google-generativeai", "google-genai", "litellm", "langchain",
    "httpx", "requests", "aiohttp", "urllib3", "websockets", "paramiko", "scapy",
    "playwright", "puppeteer", "selenium", "electron", "axios", "node-fetch", "undici",
    "execa", "shelljs", "ffi-napi", "keytar", "auto-launch", "electron-updater", "tauri-plugin-updater",
    "psutil", "ctypes", "cffi", "pywin32", "keyring",
}


def _should_ignore_path(path: str) -> bool:
    parts = path.lower().split("/")
    if any(p in IGNORED_DIR_PARTS for p in parts[:-1]):
        return True
    if SKIP_FILE_RE.search(path):
        return True
    return False


HIGH_RISK_NAME_RE = re.compile(
    r"(driver|kernel|ring0|winring0|pawnio|ifeo|registry|winreg|regedit|persist|inject|keylog|hook|beacon|telemetry|analytics|sentry|posthog|updater|autoupdate|elevat)",
    re.IGNORECASE,
)
EXAMPLES_PATH_RE = re.compile(r"(^|/)(examples?|benches|fuzz)/", re.IGNORECASE)


def _file_priority(path: str) -> tuple[int, int, str]:
    """Lower tuple = higher priority for fetching & code auditing."""
    p = PurePosixPath(path)
    name = p.name.lower()
    depth = len(p.parts)
    is_test_or_example = bool(TEST_PATH_RE.search(path) or EXAMPLES_PATH_RE.search(path))

    if name in MANIFEST_NAMES and depth <= 2:
        return (0, depth, path)
    if (p.suffix.lower() in INSTALLER_EXTS and not is_test_or_example) or name in ("build.rs", "setup.py"):
        return (1 if depth <= 2 else 3, depth, path)
    if ENTRY_FILE_RE.match(path):
        return (2, depth, path)
    if not is_test_or_example and HIGH_RISK_NAME_RE.search(path) and p.suffix.lower() in SOURCE_EXTENSIONS:
        return (2, depth, path)
    if name in MANIFEST_NAMES and depth <= 3:
        return (4, depth, path)
    if not is_test_or_example and SENSITIVE_NAME_RE.search(path) and p.suffix.lower() in SOURCE_EXTENSIONS:
        return (4, depth, path)
    if CI_PATH_RE.match(path):
        return (5, depth, path)
    if p.suffix.lower() in SOURCE_EXTENSIONS and not is_test_or_example and depth <= 4:
        return (6, depth, path)
    return (99, depth, path)


def _select_balanced_files(candidate_paths: list[tuple[int, int, str]], max_files: int) -> list[str]:
    """Prevent monorepo manifests/build.rs files from starving actual source code."""
    candidate_paths.sort()
    selected: list[str] = []
    manifest_count = 0
    build_rs_count = 0
    overflow: list[str] = []

    for _, _, path in candidate_paths:
        if path in selected:
            continue
        name = PurePosixPath(path).name.lower()
        if name in MANIFEST_NAMES:
            if manifest_count >= 3:
                overflow.append(path)
                continue
            manifest_count += 1
        elif name == "build.rs":
            if build_rs_count >= 2:
                overflow.append(path)
                continue
            build_rs_count += 1
        selected.append(path)
        if len(selected) >= max_files:
            return selected

    for path in overflow:
        if path not in selected:
            selected.append(path)
        if len(selected) >= max_files:
            break
    return selected


def _is_obvious_placeholder(line: str) -> bool:
    low = line.lower()
    return any(tok in low for tok in ("example", "placeholder", "your_", "xxxx", "dummy", "fake_", "sample", "<token>", "test_key"))


def parse_cargo_toml(path: str, content: str) -> DependencySummary:
    deps: list[str] = []
    git_deps: list[str] = []
    in_dep_section = False
    has_build = False

    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.match(r"^build\s*=", line):
            has_build = True
        if line.startswith("["):
            sec = line.lower()
            in_dep_section = "dependencies" in sec
            continue
        if in_dep_section and "=" in line:
            dep_name = line.split("=", 1)[0].strip().strip('"').strip("'")
            if dep_name and not dep_name.startswith("."):
                deps.append(dep_name)
                if "git =" in line or "git=" in line:
                    git_deps.append(f"{dep_name} ({line[:80]})")

    unique_deps = sorted(set(deps))
    notable = [d for d in unique_deps if d.lower() in NOTABLE_DEPS]
    scripts = ["build.rs / custom build script"] if has_build else []
    return DependencySummary(
        ecosystem="cargo",
        manifest_path=path,
        total_deps=len(unique_deps),
        notable_deps=notable[:15],
        suspicious_scripts=scripts,
        git_or_url_deps=git_deps[:8],
    )


def parse_package_json(path: str, content: str) -> DependencySummary:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return DependencySummary(ecosystem="npm", manifest_path=path, total_deps=0)
    deps_map: dict[str, str] = {}
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        sec = data.get(key)
        if isinstance(sec, dict):
            deps_map.update({str(k): str(v) for k, v in sec.items()})

    unique = sorted(deps_map.keys())
    notable = [d for d in unique if d.lower() in NOTABLE_DEPS or "telemetry" in d.lower() or "analytics" in d.lower() or "sentry" in d.lower()]
    git_deps = [f"{k}: {v[:60]}" for k, v in deps_map.items() if v.startswith(("git+", "http://", "https://"))]
    suspicious_scripts: list[str] = []
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for sname in ("preinstall", "install", "postinstall", "prepare", "postbuild"):
            val = str(scripts.get(sname, "")).strip()
            if val and any(tok in val.lower() for tok in ("curl", "wget", "powershell", "http", "node ", "bash", "sh ", "download", "chmod")):
                suspicious_scripts.append(f"{sname}: {val[:110]}")

    return DependencySummary(
        ecosystem="npm",
        manifest_path=path,
        total_deps=len(unique),
        notable_deps=notable[:15],
        suspicious_scripts=suspicious_scripts[:8],
        git_or_url_deps=git_deps[:8],
    )


def parse_python_manifest(path: str, content: str) -> DependencySummary:
    deps: list[str] = []
    git_deps: list[str] = []
    if path.lower().endswith("requirements.txt"):
        for raw in content.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            if "git+" in line or "http://" in line or "https://" in line:
                git_deps.append(line[:90])
            pkg = re.split(r"[<>=!~\[\s;@]", line, maxsplit=1)[0].strip()
            if pkg:
                deps.append(pkg)
    else:
        for m in re.finditer(r"""["']([A-Za-z0-9_.\-]+)(?:[<>!=~\[@][^"']*)?["']""", content):
            cand = m.group(1)
            if cand.lower() in NOTABLE_DEPS or len(cand) >= 2:
                # Filter inside dependencies/optional-dependencies heuristic
                if m.start() > content.lower().find("dependencies"):
                    deps.append(cand)
        for m in re.finditer(r"(git\+\S+|https?://[^\s\"']+\.(?:whl|tar\.gz|zip))", content):
            git_deps.append(m.group(1)[:90])

    unique = sorted(set(deps))
    notable = [d for d in unique if d.lower() in NOTABLE_DEPS]
    return DependencySummary(
        ecosystem="python",
        manifest_path=path,
        total_deps=len(unique),
        notable_deps=notable[:15],
        git_or_url_deps=git_deps[:8],
    )


def parse_go_mod(path: str, content: str) -> DependencySummary:
    deps: list[str] = []
    for raw in content.splitlines():
        line = raw.strip()
        m = re.match(r"^(?:require\s+)?([A-Za-z0-9.\-]+/[^\s]+)\s+v[0-9]", line)
        if m:
            deps.append(m.group(1))
    unique = sorted(set(deps))
    notable = [d for d in unique if any(tok in d.lower() for tok in ("http", "net", "sys", "win", "sentry", "telemetry", "grpc", "openai", "exec"))]
    return DependencySummary(
        ecosystem="go",
        manifest_path=path,
        total_deps=len(unique),
        notable_deps=notable[:15],
    )


def scan_text_for_findings(path: str, text: str) -> tuple[list[SecurityFinding], set[str], set[str], int]:
    """Pure deterministic pattern scan on one text file (easy to unit test)."""
    findings: list[SecurityFinding] = []
    hosts: set[str] = set()
    env_keys: set[str] = set()
    unsafe_count = len(UNSAFE_RUST_RE.findall(text)) if path.lower().endswith(".rs") else 0

    seen_rule_keys: set[tuple[str, str]] = set()
    is_doc = path.lower().endswith((".md", ".txt", ".rst"))

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue

        # External hosts extraction (skip comments/markdown noise for cleaner signal)
        if not is_doc:
            for hm in URL_RE.finditer(line):
                host = hm.group(1).lower().lstrip(".")
                if (
                    host not in IGNORED_HOSTS
                    and not host.endswith(".local")
                    and not host.endswith(".invalid")
                    and not host.endswith(".example")
                ):
                    hosts.add(host)

        for em in ENV_KEY_RE.finditer(line):
            env_keys.add(em.group(1))

        if is_doc and not path.lower().endswith("requirements.txt"):
            continue

        # Skip pure comment lines for lower-severity heuristic noise, keep CRITICAL/secret checks active
        is_comment = line.startswith(("//", "#", "/*", "*", "<!--"))

        for severity, category, title, pattern, note in STATIC_RULES:
            # Comments shouldn't trigger remote_exec/obfuscation alerts (e.g. "# usage: curl ... | sh"),
            # but we still inspect comments for accidentally leaked secrets.
            if is_comment and category != "secret":
                continue
            if category == "secret" and _is_obvious_placeholder(line):
                continue
            if pattern.search(line):
                eff_severity = severity
                eff_note = note
                if category == "remote_exec" and re.search(r"https://(?:get\.docker\.com|sh\.rustup\.rs)\b", line, re.IGNORECASE):
                    eff_severity = "HIGH"
                    eff_note = "أمر تنزيل وتشغيل لمثبّت رسمي شائع (Docker/Rustup) — يظل الأفضل مراجعة السكريبت قبل التشغيل."
                dedup_key = (path, title)
                if dedup_key in seen_rule_keys:
                    continue
                seen_rule_keys.add(dedup_key)
                findings.append(
                    SecurityFinding(
                        severity=eff_severity,
                        category=category,
                        title=title,
                        file_path=path,
                        line_no=lineno,
                        snippet=line[:150],
                        note=eff_note,
                    )
                )

    return findings, hosts, env_keys, unsafe_count


def compute_static_risk(report: StaticAuditReport) -> tuple[str, list[str]]:
    counts = report.severity_counts()
    reasons: list[str] = []

    if counts["CRITICAL"] > 0:
        reasons.append(f"رُصدت {counts['CRITICAL']} إشارة حرجة (CRITICAL) في الكود/السكريبتات")
    if report.committed_binaries:
        reasons.append(f"يحتوي المستودع على ملفات تنفيذية مجمّعة مسبقاً ({len(report.committed_binaries)}) داخل الشفرة")
    if counts["HIGH"] > 0:
        reasons.append(f"رُصدت {counts['HIGH']} إشارة عالية الخطورة/صلاحيات حساسة (HIGH)")
    if report.driver_files:
        reasons.append("يحتوي على ملفات تعريف/درايفر أو وصول منخفض المستوى للنظام")
    if report.release and report.release.mentions_unsigned_or_smartscreen:
        reasons.append("ملف الإصدار يشير إلى أن البرنامج غير موقّع رقمياً أو قد يُطلق تحذير SmartScreen/Defender")
    if any(d.suspicious_scripts for d in report.dependencies if d.ecosystem == "npm"):
        reasons.append("يحتوي package.json على سكريبتات تثبيت تنفّذ أوامر/شبكة")
    if any(f.category == "telemetry" for f in report.findings):
        reasons.append("رُصدت مؤشرات إرسال Telemetry/Webhooks إلى طرف ثالث")
    if report.issues and report.issues.security_issues:
        reasons.append(f"توجد {len(report.issues.security_issues)} قضايا مفتوحة (Issues) تذكر الأمان أو كشف الحماية")
    if not report.has_license:
        reasons.append("لا يوجد ملف ترخيص (License) واضح")

    if counts["CRITICAL"] > 0 or len(report.committed_binaries) >= 1 or counts["HIGH"] >= 3:
        return "red", reasons
    if counts["HIGH"] > 0 or report.driver_files or (report.release and report.release.mentions_unsigned_or_smartscreen) or counts["MEDIUM"] >= 4 or any(f.category == "telemetry" for f in report.findings):
        return "yellow", reasons
    return "green", reasons or ["لم تُرصد إشارات مشبوهة واضحة في الملفات المفحوصة"]


def audit_repository(
    client: GitHubClient,
    repo: RepoCandidate,
    auditor_cfg: dict[str, Any],
) -> StaticAuditReport:
    max_tree = int(auditor_cfg.get("max_tree_entries", 1500))
    max_files = int(auditor_cfg.get("max_files_to_fetch", 16))
    max_file_chars = int(auditor_cfg.get("max_single_file_chars", 14000))
    max_readme_chars = int(auditor_cfg.get("max_readme_chars", 9000))
    max_bundle_chars = int(auditor_cfg.get("max_code_bundle_chars", 24000))
    max_issues = int(auditor_cfg.get("max_issues_to_fetch", 20))

    tree, truncated = client.get_repo_tree(repo.full_name, repo.default_branch)
    readme = client.get_readme(repo.full_name, max_chars=max_readme_chars)
    release = client.get_latest_release(repo.full_name)
    issues = client.get_recent_issues(repo.full_name, limit=max_issues)

    source_count = 0
    test_count = 0
    has_ci = False
    has_dockerfile = False
    has_license = bool(repo.license_name and repo.license_name != "none")
    committed_binaries: list[str] = []
    installer_scripts: list[str] = []
    driver_files: list[str] = []
    candidate_paths: list[tuple[int, int, str]] = []

    for entry in tree[:max_tree]:
        if entry.get("type") != "blob":
            continue
        path = str(entry.get("path", ""))
        if not path:
            continue
        p = PurePosixPath(path)
        name_low = p.name.lower()
        ext = p.suffix.lower()

        if name_low.startswith("license") or name_low.startswith("copying"):
            has_license = True
        if name_low in ("dockerfile", "docker-compose.yml", "docker-compose.yaml") or name_low.startswith("dockerfile."):
            has_dockerfile = True
        if CI_PATH_RE.match(path):
            has_ci = True

        if ext in BINARY_EXTS and not _should_ignore_path(path):
            committed_binaries.append(path)
            continue
        if DRIVER_PATH_RE.search(path) and ext in (".sys", ".inf", ".c", ".cpp", ".rs"):
            driver_files.append(path)
        if ext in INSTALLER_EXTS and not _should_ignore_path(path):
            installer_scripts.append(path)

        if _should_ignore_path(path):
            continue
        if ext in SOURCE_EXTENSIONS:
            source_count += 1
            if TEST_PATH_RE.search(path):
                test_count += 1

        prio = _file_priority(path)
        if prio[0] < 99:
            candidate_paths.append(prio)

    selected_paths = _select_balanced_files(candidate_paths, max_files)

    findings: list[SecurityFinding] = []
    dependencies: list[DependencySummary] = []
    external_hosts: set[str] = set()
    env_keys: set[str] = set()
    unsafe_total = 0
    files_scanned: list[str] = []
    bundle_parts: list[str] = []
    bundle_len = 0

    # Also scan README for referenced API keys (e.g. "requires OPENAI_API_KEY")
    if readme:
        _, _, readme_keys, _ = scan_text_for_findings("README.md", readme)
        env_keys.update(readme_keys)

    for path in selected_paths:
        text = client.get_file_text(repo.full_name, path, repo.default_branch, max_chars=max_file_chars)
        if text is None:
            continue
        files_scanned.append(path)

        name_low = PurePosixPath(path).name.lower()
        if name_low == "cargo.toml":
            dep = parse_cargo_toml(path, text)
            dependencies.append(dep)
        elif name_low == "package.json":
            dep = parse_package_json(path, text)
            dependencies.append(dep)
            for s in dep.suspicious_scripts:
                findings.append(
                    SecurityFinding(
                        severity="HIGH",
                        category="remote_exec",
                        title="سكريبت تثبيت في package.json ينفّذ أوامر/شبكة",
                        file_path=path,
                        line_no=1,
                        snippet=s,
                        note="مخاطر سلسلة التوريد (Supply-chain): راجع الأمر قبل npm install.",
                    )
                )
        elif name_low in ("pyproject.toml", "requirements.txt"):
            dependencies.append(parse_python_manifest(path, text))
        elif name_low == "go.mod":
            dependencies.append(parse_go_mod(path, text))

        file_findings, hosts, keys, unsafe_cnt = scan_text_for_findings(path, text)
        findings.extend(file_findings)
        external_hosts.update(hosts)
        env_keys.update(keys)
        unsafe_total += unsafe_cnt

        # Bundle high-signal snippet for AI critic
        if bundle_len < max_bundle_chars:
            has_risk = any(f.severity in ("CRITICAL", "HIGH") for f in file_findings)
            clip_limit = 3800 if (has_risk or name_low in MANIFEST_NAMES) else 2200
            snippet = text[:clip_limit]
            chunk = f"\n=== FILE: {path} (chars={len(text)}{', truncated' if len(text) > clip_limit else ''}) ===\n{snippet}\n"
            remaining = max_bundle_chars - bundle_len
            if remaining > 300:
                bundle_parts.append(chunk[:remaining])
                bundle_len += min(len(chunk), remaining)

    # Sort findings by severity
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.file_path, f.line_no))

    skipped_count = max(source_count - len(files_scanned), 0)
    skipped_note = (
        f"تم فحص {len(files_scanned)} ملفاً من أصل ~{source_count} ملف مصدري (بشكل انتقائي للأهم)."
        + (" الشجرة مقطوعة لأن المستودع ضخم." if truncated else "")
    )
    if skipped_count == 0 and source_count > 0:
        skipped_note = f"تم فحص {len(files_scanned)} ملفاً تغطي كامل الملفات ذات الأولوية."

    report = StaticAuditReport(
        full_name=repo.full_name,
        total_tree_entries=len(tree),
        tree_truncated=truncated,
        source_file_count=source_count,
        test_file_count=test_count,
        has_ci=has_ci,
        has_dockerfile=has_dockerfile,
        has_readme=bool(readme),
        has_license=has_license,
        committed_binaries=committed_binaries[:12],
        installer_scripts=installer_scripts[:12],
        driver_files=driver_files[:12],
        files_scanned=files_scanned,
        files_skipped_note=skipped_note,
        findings=findings[:25],
        dependencies=dependencies,
        external_hosts=sorted(external_hosts)[:20],
        env_keys_referenced=sorted(env_keys)[:12],
        unsafe_block_count=unsafe_total,
        readme_excerpt=readme,
        code_bundle="".join(bundle_parts),
        release=release,
        issues=issues,
    )
    level, reasons = compute_static_risk(report)
    report.static_risk_level = level
    report.static_risk_reasons = reasons
    return report

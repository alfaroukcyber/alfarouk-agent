"""GitHub REST API client with rate-limit protection and safe file fetching."""

from __future__ import annotations

import base64
import re
import time
from typing import Any
from urllib.parse import quote

import httpx

from .models import IssueSummary, ReleaseInfo

GITHUB_API = "https://api.github.com"

BUG_KEYWORDS = re.compile(
    r"\b(bug|crash|panic|freeze|hang|broken|error|regression|memory\s*leak|fail|segfault|unusable|corrupt)\b",
    re.IGNORECASE,
)
SECURITY_KEYWORDS = re.compile(
    r"\b(security|vuln|vulnerability|cve|malware|trojan|virus|backdoor|telemetry|spyware|beacon|false[\s-]?positive|smartscreen|unsigned|defender)\b",
    re.IGNORECASE,
)
UNSIGNED_RELEASE_RE = re.compile(
    r"(unsigned|code[\s-]?sign|smartscreen|false[\s-]?positive|windows\s*defender|velopack|not\s+signed)",
    re.IGNORECASE,
)
WIN_ASSET_RE = re.compile(r"(win|windows|msvc|setup\.exe|\.msi|\.exe|x64|amd64)", re.IGNORECASE)


class GitHubError(RuntimeError):
    """Base error for GitHub API failures."""


class GitHubRateLimitError(GitHubError):
    """Raised when GitHub API rate limit is exhausted."""


class GitHubClient:
    def __init__(self, token: str = "", timeout: float = 20.0) -> None:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "alfarouk-agent/0.1 (+local-code-auditor)",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._client = httpx.Client(base_url=GITHUB_API, headers=headers, timeout=timeout, follow_redirects=True)
        self.last_rate_remaining: int | None = None
        self.last_rate_limit: int | None = None

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GitHubClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _update_rate(self, resp: httpx.Response) -> None:
        rem = resp.headers.get("X-RateLimit-Remaining")
        lim = resp.headers.get("X-RateLimit-Limit")
        if rem is not None and rem.isdigit():
            self.last_rate_remaining = int(rem)
        if lim is not None and lim.isdigit():
            self.last_rate_limit = int(lim)

    def _get(self, path: str, params: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> httpx.Response:
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                resp = self._client.get(path, params=params, headers=headers)
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt < 2:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                raise GitHubError(f"فشل الاتصال بـ GitHub ({path}): {exc}") from exc

            self._update_rate(resp)

            if resp.status_code in (403, 429):
                remaining = resp.headers.get("X-RateLimit-Remaining")
                body_lower = resp.text.lower()
                if remaining == "0" or "rate limit" in body_lower or resp.status_code == 429:
                    reset_ts = resp.headers.get("X-RateLimit-Reset")
                    raise GitHubRateLimitError(
                        f"انتهى حد طلبات GitHub API (Reset: {reset_ts or 'قريباً'}). أضف GITHUB_TOKEN في ملف .env لرفع الحد إلى 5000/ساعة."
                    )

            if resp.status_code >= 500 and attempt < 2:
                time.sleep(1.2 * (attempt + 1))
                continue

            return resp

        raise GitHubError(f"تعذر إكمال الطلب {path}: {last_exc}")

    def search_repos(self, query: str, per_page: int = 12) -> list[dict[str, Any]]:
        resp = self._get(
            "/search/repositories",
            params={"q": query, "sort": "stars", "order": "desc", "per_page": min(per_page, 30)},
        )
        if resp.status_code == 422:
            # Query syntax rejected (rare edge case)
            return []
        if resp.status_code != 200:
            raise GitHubError(f"خطأ في بحث GitHub ({resp.status_code}): {resp.text[:250]}")
        data = resp.json()
        return list(data.get("items", []))

    def get_repo(self, full_name: str) -> dict[str, Any]:
        resp = self._get(f"/repos/{full_name}")
        if resp.status_code == 404:
            raise GitHubError(f"المستودع غير موجود أو خاص: {full_name}")
        if resp.status_code != 200:
            raise GitHubError(f"خطأ في جلب بيانات {full_name} ({resp.status_code}): {resp.text[:200]}")
        return resp.json()

    def get_repo_tree(self, full_name: str, branch: str) -> tuple[list[dict[str, Any]], bool]:
        ref = quote(branch or "HEAD", safe="")
        resp = self._get(f"/repos/{full_name}/git/trees/{ref}", params={"recursive": "1"})
        if resp.status_code != 200:
            return [], False
        data = resp.json()
        return list(data.get("tree", [])), bool(data.get("truncated", False))

    def get_readme(self, full_name: str, max_chars: int = 9000) -> str:
        resp = self._get(f"/repos/{full_name}/readme")
        if resp.status_code != 200:
            return ""
        data = resp.json()
        if data.get("encoding") == "base64" and data.get("content"):
            try:
                raw = base64.b64decode(data["content"])
                return raw.decode("utf-8", errors="replace")[:max_chars]
            except Exception:
                return ""
        return ""

    def get_file_text(
        self,
        full_name: str,
        path: str,
        branch: str,
        max_bytes: int = 160_000,
        max_chars: int = 14_000,
    ) -> str | None:
        encoded = "/".join(quote(part, safe="") for part in path.split("/"))
        resp = self._get(f"/repos/{full_name}/contents/{encoded}", params={"ref": branch})
        if resp.status_code != 200:
            return None
        data = resp.json()
        if not isinstance(data, dict) or data.get("type") != "file":
            return None
        size = int(data.get("size", 0))
        if size > max_bytes:
            return None
        content = data.get("content", "")
        if data.get("encoding") == "base64" and content:
            try:
                raw = base64.b64decode(content)
                if b"\x00" in raw[:1024]:
                    return None
                return raw.decode("utf-8", errors="replace")[:max_chars]
            except Exception:
                return None
        return None

    def get_latest_release(self, full_name: str) -> ReleaseInfo | None:
        resp = self._get(f"/repos/{full_name}/releases/latest")
        if resp.status_code != 200:
            return None
        data = resp.json()
        assets = [str(a.get("name", "")) for a in data.get("assets", []) if a.get("name")]
        body = str(data.get("body") or "")
        has_win = any(WIN_ASSET_RE.search(a) for a in assets)
        mentions_unsigned = bool(UNSIGNED_RELEASE_RE.search(body))
        return ReleaseInfo(
            tag_name=str(data.get("tag_name", "")),
            published_at=str(data.get("published_at", "")),
            assets=assets[:12],
            has_windows_asset=has_win,
            mentions_unsigned_or_smartscreen=mentions_unsigned,
            body_excerpt=body[:800],
        )

    def get_recent_issues(self, full_name: str, limit: int = 20) -> IssueSummary:
        resp = self._get(
            f"/repos/{full_name}/issues",
            params={"state": "open", "sort": "created", "direction": "desc", "per_page": min(limit, 40)},
        )
        if resp.status_code != 200:
            return IssueSummary(total_sampled=0)
        items = resp.json()
        bug_issues: list[str] = []
        security_issues: list[str] = []
        total = 0
        crash_or_q = 0

        for item in items:
            if "pull_request" in item:
                continue
            total += 1
            title = str(item.get("title", "")).strip()
            labels = [str(lbl.get("name", "")) for lbl in item.get("labels", []) if isinstance(lbl, dict)]
            blob = f"{title} {' '.join(labels)}"

            if SECURITY_KEYWORDS.search(blob):
                if len(security_issues) < 6:
                    security_issues.append(f"#{item.get('number')}: {title[:110]}")
            if BUG_KEYWORDS.search(blob):
                crash_or_q += 1
                if len(bug_issues) < 8:
                    bug_issues.append(f"#{item.get('number')}: {title[:110]}")

        return IssueSummary(
            total_sampled=total,
            bug_issues=bug_issues,
            security_issues=security_issues,
            crash_or_quality_count=crash_or_q,
        )

    def get_rate_limit(self) -> dict[str, Any]:
        resp = self._get("/rate_limit")
        if resp.status_code != 200:
            return {}
        return resp.json().get("rate", {})

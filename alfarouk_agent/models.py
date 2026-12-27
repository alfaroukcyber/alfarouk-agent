"""Typed data models shared across Alfarouk Agent."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class RepoCandidate:
    full_name: str
    name: str
    owner: str
    html_url: str
    description: str
    language: str
    stars: int
    forks: int
    open_issues: int
    size_kb: int
    topics: list[str]
    license_name: str
    created_at: str
    pushed_at: str
    default_branch: str
    is_fork: bool
    is_archived: bool
    track_id: str
    track_label: str
    age_days: float = 1.0
    stars_per_day: float = 0.0
    fork_ratio: float = 0.0
    delta_stars: int | None = None
    delta_hours: float | None = None
    real_stars_per_day: float | None = None
    discovery_score: float = 0.0
    discovery_bucket: str = "rising"   # legendary | hidden_gem | rising
    filter_notes: list[str] = field(default_factory=list)


@dataclass
class SecurityFinding:
    severity: str       # CRITICAL | HIGH | MEDIUM | LOW | INFO
    category: str       # obfuscation | remote_exec | persistence | network | telemetry | third_party | privilege | binary | secret | code_quality
    title: str
    file_path: str
    line_no: int
    snippet: str
    note: str = ""


@dataclass
class DependencySummary:
    ecosystem: str      # cargo | npm | python | go
    manifest_path: str
    total_deps: int
    notable_deps: list[str] = field(default_factory=list)
    suspicious_scripts: list[str] = field(default_factory=list)
    git_or_url_deps: list[str] = field(default_factory=list)


@dataclass
class ReleaseInfo:
    tag_name: str
    published_at: str
    assets: list[str] = field(default_factory=list)
    has_windows_asset: bool = False
    mentions_unsigned_or_smartscreen: bool = False
    body_excerpt: str = ""


@dataclass
class IssueSummary:
    total_sampled: int
    bug_issues: list[str] = field(default_factory=list)
    security_issues: list[str] = field(default_factory=list)
    crash_or_quality_count: int = 0


@dataclass
class StaticAuditReport:
    full_name: str
    total_tree_entries: int
    tree_truncated: bool
    source_file_count: int
    test_file_count: int
    has_ci: bool
    has_dockerfile: bool
    has_readme: bool
    has_license: bool
    committed_binaries: list[str] = field(default_factory=list)
    installer_scripts: list[str] = field(default_factory=list)
    driver_files: list[str] = field(default_factory=list)
    files_scanned: list[str] = field(default_factory=list)
    files_skipped_note: str = ""
    findings: list[SecurityFinding] = field(default_factory=list)
    dependencies: list[DependencySummary] = field(default_factory=list)
    external_hosts: list[str] = field(default_factory=list)
    env_keys_referenced: list[str] = field(default_factory=list)
    unsafe_block_count: int = 0
    static_risk_level: str = "green"   # green | yellow | red
    static_risk_reasons: list[str] = field(default_factory=list)
    readme_excerpt: str = ""
    code_bundle: str = ""
    release: ReleaseInfo | None = None
    issues: IssueSummary | None = None

    def severity_counts(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


@dataclass
class EvaluationResult:
    full_name: str
    name_display: str
    track_label: str
    what_it_does: str
    how_it_works: str
    why_worthy: str
    security_summary: str
    third_party_deps: str
    bugs_and_maturity: str
    watch_out: str
    risk_level: str          # green | yellow | red
    risk_reason: str
    score: float
    recommend: bool
    wrapper_or_hype: bool
    evaluator_mode: str      # gemini | openai_compatible | static_only
    run_hint: str = ""
    secondary_tracks: list[str] = field(default_factory=list)
    raw_json: dict[str, Any] = field(default_factory=dict)


@dataclass
class DigestItem:
    repo: RepoCandidate
    audit: StaticAuditReport
    evaluation: EvaluationResult

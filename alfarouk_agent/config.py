"""Configuration loader combining config.yaml and .env secrets."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv


@dataclass
class TrackConfig:
    track_id: str
    label: str
    description: str
    queries: list[str]


@dataclass
class AppConfig:
    base_dir: Path
    name: str
    max_daily_digest: int
    max_per_track: int
    max_candidates_to_audit: int
    max_candidates_to_eval: int
    min_score_to_send: float
    report_cooldown_days: int
    re_alert_star_jump_pct: float
    re_alert_min_star_jump: int
    db_path: Path
    reports_dir: Path
    filters: dict[str, Any]
    auditor: dict[str, Any]
    tracks: dict[str, TrackConfig] = field(default_factory=dict)

    # Secrets / runtime env
    github_token: str = ""
    llm_provider: str = "gemini"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-4o-mini"
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    miniapp_url: str = ""
    catalog_path: Path = field(default_factory=lambda: Path("miniapp/catalog.json"))
    digest_style: str = "auto"   # auto | summary | cards

    def active_llm_provider(self) -> str:
        provider = (self.llm_provider or "none").strip().lower()
        if provider == "gemini" and self.gemini_api_key:
            return "gemini"
        if provider in ("openai", "openai_compatible", "openrouter", "groq") and (
            self.openai_api_key or "localhost" in self.openai_base_url or "127.0.0.1" in self.openai_base_url
        ):
            return "openai_compatible"
        if provider == "auto":
            if self.gemini_api_key:
                return "gemini"
            if self.openai_api_key:
                return "openai_compatible"
        return "static_only"


def load_config(config_path: str | Path | None = None, env_path: str | Path | None = None) -> AppConfig:
    base_dir = Path(__file__).resolve().parent.parent
    cfg_file = Path(config_path) if config_path else base_dir / "config.yaml"
    env_file = Path(env_path) if env_path else base_dir / ".env"

    if env_file.exists():
        load_dotenv(env_file, override=False)
    else:
        load_dotenv(override=False)

    with cfg_file.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}

    agent = raw.get("agent", {})
    filters = raw.get("filters", {})
    auditor = raw.get("auditor", {})
    tracks_raw = raw.get("tracks", {})

    tracks: dict[str, TrackConfig] = {}
    for tid, data in tracks_raw.items():
        tracks[tid] = TrackConfig(
            track_id=tid,
            label=str(data.get("label", tid)),
            description=str(data.get("description", "")),
            queries=list(data.get("queries", [])),
        )

    db_rel = Path(agent.get("db_path", "data/alfarouk.db"))
    reports_rel = Path(agent.get("reports_dir", "reports"))
    catalog_rel = Path(agent.get("catalog_path", "miniapp/catalog.json"))

    return AppConfig(
        base_dir=base_dir,
        name=str(agent.get("name", "وكيل الفاروق")),
        max_daily_digest=int(agent.get("max_daily_digest", 5)),
        max_per_track=int(agent.get("max_per_track", 2)),
        max_candidates_to_audit=int(agent.get("max_candidates_to_audit", 18)),
        max_candidates_to_eval=int(agent.get("max_candidates_to_eval", 12)),
        min_score_to_send=float(agent.get("min_score_to_send", 6.5)),
        report_cooldown_days=int(agent.get("report_cooldown_days", 30)),
        re_alert_star_jump_pct=float(agent.get("re_alert_star_jump_pct", 50)),
        re_alert_min_star_jump=int(agent.get("re_alert_min_star_jump", 200)),
        db_path=db_rel if db_rel.is_absolute() else base_dir / db_rel,
        reports_dir=reports_rel if reports_rel.is_absolute() else base_dir / reports_rel,
        filters=filters,
        auditor=auditor,
        tracks=tracks,
        github_token=os.getenv("GITHUB_TOKEN", "").strip(),
        llm_provider=os.getenv("LLM_PROVIDER", "gemini").strip(),
        gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
        gemini_model=os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite",
        openai_api_key=os.getenv("OPENAI_API_KEY", "").strip(),
        openai_base_url=(os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").strip() or "https://api.openai.com/v1").rstrip("/"),
        openai_model=os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini",
        telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
        telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", "").strip(),
        miniapp_url=os.getenv("MINIAPP_URL", "").strip(),
        catalog_path=catalog_rel if catalog_rel.is_absolute() else base_dir / catalog_rel,
        digest_style=str(agent.get("digest_style", "auto")).strip().lower(),
    )

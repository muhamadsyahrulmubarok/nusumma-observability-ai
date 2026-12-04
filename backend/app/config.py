"""Application settings.

Settings are loaded from a YAML file (``OBS_AI_CONFIG``, default
``config/config.yaml``). ``${VAR}`` and ``${VAR:-default}`` placeholders are
expanded from the environment so secrets never have to live in the file.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

StreamType = Literal["logs", "metrics", "traces"]

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _expand_env(value: Any) -> Any:
    if isinstance(value, str):
        return _ENV_PATTERN.sub(
            lambda m: os.environ.get(m.group(1), m.group(2) if m.group(2) is not None else ""),
            value,
        )
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    return value


class ServerSettings(BaseModel):
    serve_ui: bool = True
    ui_dir: str = "../frontend"
    # Path prefix added by the reverse proxy (e.g. "/ai-api"); used for OpenAPI docs.
    root_path: str = ""
    cors_origins: list[str] = Field(default_factory=list)
    expose_api_docs: bool = False


class OpenObserveSettings(BaseModel):
    base_url: str = "http://127.0.0.1:5080"
    # Dedicated least-privilege service identity (never a superuser).
    username: str = ""
    password: str = ""
    verify_tls: bool = True
    timeout_seconds: float = 30.0
    schema_cache_ttl_seconds: int = 300


class ProviderSettings(BaseModel):
    enabled: bool = False
    # Adapter to use; defaults to the entry's name. Lets e.g. a "9router" entry
    # reuse the OpenAI-compatible adapter alongside a real "openai" entry.
    type: Literal["gemini", "openai", "claude", "ollama"] | None = None
    model: str = ""
    api_key: str = ""
    base_url: str | None = None
    timeout_seconds: float = 60.0
    max_retries: int = 2
    temperature: float | None = 0.0
    max_output_tokens: int = 4096
    # Send the provider's native JSON-output flag. Turn off for gateways whose
    # upstream models reject it; replies are still parsed leniently.
    json_mode: bool = True


class RoutingSettings(BaseModel):
    query_planning: str = "default"
    result_analysis: str = "default"


class AISettings(BaseModel):
    default_provider: str = "gemini"
    providers: dict[str, ProviderSettings] = Field(default_factory=dict)
    routing: RoutingSettings = Field(default_factory=RoutingSettings)
    # How many times the planner may retry after a validation error.
    max_plan_attempts: int = 2
    # Previous conversation turns given to the planner for follow-up questions.
    history_turns: int = 4


class QuerySettings(BaseModel):
    default_limit: int = 100
    max_limit: int = 1000
    default_time_range: str = "last_1_hours"
    max_time_range_hours: int = 168
    timezone: str = "Asia/Jakarta"
    sql_dialect: str = "postgres"
    max_sql_length: int = 8000
    max_streams_in_prompt: int = 15
    max_fields_per_stream: int = 200
    preview_ttl_seconds: int = 900
    # Cross-signal questions may run several queries (logs + metrics + traces).
    max_queries_per_question: int = 3
    # PromQL: points per series in a range query, and series kept per result.
    promql_max_points: int = 120
    promql_max_series: int = 50
    max_promql_length: int = 2000
    # Spans fetched when reconstructing one trace.
    max_trace_spans: int = 1000


class DataProtectionSettings(BaseModel):
    max_rows_to_llm: int = 50
    max_value_chars: int = 500
    max_rows_to_ui: int = 500
    redact_ui_results: bool = True
    mask_ipv4: bool = False
    # Case-insensitive regexes matched against field names; matching fields are masked.
    sensitive_field_patterns: list[str] = Field(
        default_factory=lambda: [
            r"pass(word|wd)?",
            r"secret",
            r"token",
            r"authorization",
            r"cookie",
            r"api[_-]?key",
            r"private[_-]?key",
            r"(^|[_.-])nik($|[_.-])",
            r"ktp",
            r"npwp",
            r"(^|[_.-])(card|cc)[_.-]?(no|num|number)?($|[_.-])",
            r"cvv",
            r"(^|[_.-])pin($|[_.-])",
            r"account[_.-]?(no|num|number)",
            r"rekening",
        ]
    )


class TokenUser(BaseModel):
    user_id: str
    # SHA-256 hex digest of the bearer token. Plain tokens are never stored.
    token_sha256: str
    groups: list[str] = Field(default_factory=list)


class TrustedHeaderSettings(BaseModel):
    user_header: str = "X-Remote-User"
    groups_header: str = "X-Remote-Groups"
    secret_header: str = "X-Proxy-Secret"
    shared_secret: str = ""


class OpenObserveAuthSettings(BaseModel):
    # Session cookies set by OpenObserve login, forwarded (only these) for verification.
    cookie_names: list[str] = Field(default_factory=lambda: ["auth_tokens", "auth_ext"])
    # Also accept "Authorization: Basic ..." (OpenObserve user credentials) from API clients.
    accept_authorization_header: bool = True
    cache_ttl_seconds: int = 60
    # Groups given to every verified OpenObserve user, e.g. a read-everything-in-my-orgs group.
    default_groups: list[str] = Field(default_factory=list)
    # Custom header required on non-GET requests (CSRF protection for cookie auth).
    csrf_header: str = "X-Obs-AI-Client"


class AuthSettings(BaseModel):
    mode: Literal["token", "trusted_header", "openobserve"] = "token"
    tokens: list[TokenUser] = Field(default_factory=list)
    trusted_header: TrustedHeaderSettings = Field(default_factory=TrustedHeaderSettings)
    openobserve: OpenObserveAuthSettings = Field(default_factory=OpenObserveAuthSettings)


class OrgGrant(BaseModel):
    # Glob patterns of stream names (fnmatch, case-sensitive).
    streams: list[str] = Field(default_factory=list)
    stream_types: list[StreamType] = Field(default_factory=lambda: ["logs"])


class GroupPolicy(BaseModel):
    # Admin may manage AI providers. It does NOT grant telemetry access.
    admin: bool = False
    organizations: dict[str, OrgGrant] = Field(default_factory=dict)


class AuthorizationSettings(BaseModel):
    groups: dict[str, GroupPolicy] = Field(default_factory=dict)
    # Extra group membership by user id (merged with groups from authentication).
    users: dict[str, list[str]] = Field(default_factory=dict)


class RateLimitSettings(BaseModel):
    per_user_per_minute: int = 20
    per_org_per_minute: int = 120


class StorageSettings(BaseModel):
    sqlite_path: str = "data/observability_ai.db"
    conversation_retention_days: int = 30
    audit_retention_days: int = 365
    # When false, the audit store keeps only a hash of the question.
    store_question_text: bool = True


class MonitoringSettings(BaseModel):
    """Background anomaly detection and automatic root-cause investigation."""

    enabled: bool = False
    interval_seconds: int = Field(300, ge=60)
    # The current window is compared with the period just before it.
    window_minutes: int = Field(5, ge=1, le=60)
    baseline_minutes: int = Field(60, ge=5, le=1440)
    # Organizations to watch. The monitor reads them as a synthetic principal
    # whose access comes from these authorization groups (least privilege).
    organizations: list[str] = Field(default_factory=list)
    principal_groups: list[str] = Field(default_factory=lambda: ["monitor"])
    # Error spike: at least this many errors AND this many times the baseline.
    error_min_count: int = 10
    error_ratio: float = 3.0
    # Latency (traces): p95 at least this many times the baseline and above the floor.
    latency_ratio: float = 2.0
    latency_min_ms: float = 200.0
    latency_min_spans: int = 20
    # "Stopped sending data": rows expected per window before silence counts.
    silence_min_baseline: int = 50
    # Streams (glob patterns) never checked for silence: traffic-driven data such as RUM is
    # legitimately empty when nobody uses the app.
    silence_exclude_streams: list[str] = Field(default_factory=lambda: ["_rum*"])
    max_streams_per_run: int = 30
    # Same signal again within this time updates the open incident instead of opening a new one.
    cooldown_minutes: int = 30
    # An incident resolves after this many consecutive clean checks.
    resolve_after_checks: int = 3
    # Investigations call the LLM; this caps the cost of an incident storm.
    max_investigations_per_hour: int = 6
    investigation_lookback_minutes: int = 30
    # Language of incident reports and notifications ("id" or "en").
    language: Literal["id", "en"] = "id"
    # Shared secret for the OpenObserve alert webhook. Empty disables the webhook.
    webhook_token: str = ""
    # Alert incidents with no new firing for this long are resolved.
    alert_resolve_minutes: int = 60
    # Shift windows back so late-arriving data does not look like silence.
    ingest_delay_seconds: int = 60
    incident_retention_days: int = 90


class TelegramSettings(BaseModel):
    enabled: bool = False
    bot_token: str = ""
    chat_id: str = ""
    message_thread_id: int | None = None
    api_base: str = "https://api.telegram.org"


class NotificationSettings(BaseModel):
    # Base URL of the OpenObserve UI; links open the panel on the incident.
    panel_url: str = ""
    min_severity: Literal["warning", "critical"] = "warning"
    notify_resolved: bool = True
    max_per_hour: int = 20
    # Local hour (query.timezone) for the daily summary; None disables it.
    daily_digest_hour: int | None = Field(8, ge=0, le=23)
    telegram: TelegramSettings = Field(default_factory=TelegramSettings)


class Settings(BaseModel):
    server: ServerSettings = Field(default_factory=ServerSettings)
    openobserve: OpenObserveSettings = Field(default_factory=OpenObserveSettings)
    ai: AISettings = Field(default_factory=AISettings)
    query: QuerySettings = Field(default_factory=QuerySettings)
    data_protection: DataProtectionSettings = Field(default_factory=DataProtectionSettings)
    auth: AuthSettings = Field(default_factory=AuthSettings)
    authorization: AuthorizationSettings = Field(default_factory=AuthorizationSettings)
    rate_limit: RateLimitSettings = Field(default_factory=RateLimitSettings)
    storage: StorageSettings = Field(default_factory=StorageSettings)
    monitoring: MonitoringSettings = Field(default_factory=MonitoringSettings)
    notifications: NotificationSettings = Field(default_factory=NotificationSettings)


def load_settings(path: str | os.PathLike[str] | None = None) -> Settings:
    config_path = Path(path or os.environ.get("OBS_AI_CONFIG", "config/config.yaml"))
    if not config_path.exists():
        raise FileNotFoundError(
            f"Config file not found: {config_path}. Copy config/config.example.yaml and adjust it."
        )
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    return Settings.model_validate(_expand_env(raw))

"""Background monitoring: detect → open incident → investigate → notify → resolve.

Runs inside the API process (single instance). The monitor reads telemetry as
a synthetic principal limited by ``monitoring.principal_groups``; every query
still goes through the same compiler and guards as user questions.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from app.agents.orchestrator import Executed, Orchestrator
from app.agents.planner import PlannerFailed
from app.agents.rca import RCAAnalyst
from app.config import Settings
from app.monitoring.detectors import Signal, build_check, evaluate, silence_candidates
from app.monitoring.notifier import Notifier, NotifyError, format_signal
from app.providers.base import ProviderError
from app.schemas.plan import QueryPlan, TimeRange
from app.security.authorization import AuthorizationError, Authorizer, Principal
from app.security.query_guard import QueryRejected
from app.storage.audit import AuditEvent, AuditStore
from app.storage.incidents import SEVERITY_RANK, IncidentStore
from app.storage.kv import SettingsStore
from app.tools.compiler import quote_ident, quote_literal
from app.tools.results import TRACE_KEYS, correlate
from app.tools.schema_discovery import SchemaRegistry

log = logging.getLogger("obs_ai.monitor")

MONITOR_USER = "system:monitor"
EVIDENCE_ROWS = 20
DIGEST_KEY = "monitoring.last_digest_date"
_ERROR_WORDS = ("error", "fatal", "critical", "exception", "fail", "timeout", "panic")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _clip(value: Any, n: int = 200) -> str:
    return " ".join(str(value or "").split())[:n]


def _trace_id_from(executed: list[Executed]) -> str | None:
    """Pick a trace id from the results, preferring rows that look like errors."""
    best: tuple[int, str] | None = None
    for e in executed:
        if e.failed:
            continue
        for row in e.rows[:200]:
            tid = next((str(row[k]) for k in TRACE_KEYS if row.get(k)), None)
            if not tid:
                continue
            text = " ".join(str(v).lower() for v in row.values() if isinstance(v, str))
            score = 1 if any(w in text for w in _ERROR_WORDS) else 0
            if best is None or score > best[0]:
                best = (score, tid)
                if score:
                    return tid
    return best[1] if best else None


class MonitorService:
    def __init__(
        self,
        settings: Settings,
        authorizer: Authorizer,
        schemas: SchemaRegistry,
        orchestrator: Orchestrator,
        rca: RCAAnalyst,
        incidents: IncidentStore,
        notifier: Notifier,
        audit: AuditStore,
        settings_store: SettingsStore,
    ) -> None:
        self.s = settings
        self.m = settings.monitoring
        self.authorizer = authorizer
        self.schemas = schemas
        self.orch = orchestrator
        self.rca = rca
        self.incidents = incidents
        self.notifier = notifier
        self.audit = audit
        self.kv = settings_store
        self._investigations: deque[float] = deque()
        self._sem = asyncio.Semaphore(2)
        self._tasks: set[asyncio.Task[Any]] = set()
        self._run_lock = asyncio.Lock()
        self.last_run: dict[str, Any] = {}

    # ------------------------------------------------------------ principal

    def principal(self) -> Principal:
        return self.authorizer.principal_for(MONITOR_USER, self.m.principal_groups, self.m.organizations)

    @property
    def webhook_enabled(self) -> bool:
        return bool(self.m.webhook_token)

    # ----------------------------------------------------------------- loop

    async def loop(self) -> None:
        await asyncio.sleep(5)  # let the app finish starting
        while True:
            started = time.monotonic()
            try:
                await self.run_once()
                await self.maybe_digest()
            except Exception:  # noqa: BLE001 - the loop must survive anything
                log.exception("monitor run failed")
            await asyncio.sleep(max(5.0, self.m.interval_seconds - (time.monotonic() - started)))

    async def aclose(self) -> None:
        for t in list(self._tasks):
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    def _spawn(self, coro: Any) -> asyncio.Task[Any]:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def wait_idle(self) -> None:
        """Wait for background investigations (tests and the manual run endpoint)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    # ------------------------------------------------------------ detection

    async def run_once(self) -> dict[str, Any]:
        async with self._run_lock:
            t0 = time.monotonic()
            principal = self.principal()
            checks: list[dict[str, Any]] = []
            opened: list[str] = []
            for org in self.m.organizations:
                if org not in principal.grants:
                    checks.append({"organization": org, "status": "skipped",
                                   "note": "The monitor principal has no access to this organization."})
                    continue
                try:
                    signals, checked, org_checks = await self._detect(principal, org)
                except Exception as e:  # noqa: BLE001
                    log.exception("detection failed for %s", org)
                    checks.append({"organization": org, "status": "failed", "note": str(e)[:200]})
                    continue
                checks.extend(org_checks)
                opened += self._apply(org, signals, checked)
                self._resolve_stale_alerts(org)
            self.last_run = {
                "at": _now().isoformat(),
                "duration_ms": int((time.monotonic() - t0) * 1000),
                "checks": checks,
                "incidents_opened": len(opened),
            }
            for iid in opened:
                self._spawn(self.investigate(iid))
            return self.last_run

    async def _detect(
        self, principal: Principal, org: str
    ) -> tuple[list[Signal], set[tuple[str, str]], list[dict[str, Any]]]:
        streams = [s for s in await self.schemas.authorized_streams(principal, org) if s[0] in ("logs", "traces")]
        streams = streams[: self.m.max_streams_per_run]
        end_us = int((time.time() - self.m.ingest_delay_seconds) * 1_000_000)
        w_us = self.m.window_minutes * 60_000_000
        b_us = self.m.baseline_minutes * 60_000_000
        sem = asyncio.Semaphore(4)

        async def one(stream_type: str, name: str) -> tuple[list[Signal], dict[str, Any], bool]:
            async with sem:
                info = {"organization": org, "stream_type": stream_type, "stream": name}
                try:
                    schema = await self.schemas.get_schema(principal, org, stream_type, name)
                    check = build_check(schema)
                    if check is None:
                        return [], {**info, "status": "skipped", "note": "no usable fields"}, False
                    cur, base = await asyncio.gather(
                        self.orch.run_sql(principal, org, stream_type, check.sql, end_us - w_us, end_us),
                        self.orch.run_sql(principal, org, stream_type, check.sql, end_us - w_us - b_us, end_us - w_us),
                    )
                    if cur.failed or base.failed:
                        err = cur.info.error if cur.failed else base.info.error
                        return [], {**info, "status": "failed", "note": str(err)[:200]}, False
                    previous = None
                    if silence_candidates(check, cur.rows, base.rows, self.m):
                        prev = await self.orch.run_sql(
                            principal, org, stream_type, check.sql, end_us - 2 * w_us, end_us - w_us)
                        if prev.failed:
                            return [], {**info, "status": "failed", "note": str(prev.info.error)[:200]}, False
                        previous = prev.rows
                    signals = evaluate(org, check, cur.rows, base.rows, self.m, previous)
                    note = None if check.error_rule else "no error field found; only silence is checked"
                    return signals, {**info, "status": "ok", "signals": len(signals),
                                     "error_rule": check.error_rule, **({"note": note} if note else {})}, True
                except (QueryRejected, PermissionError, AuthorizationError) as e:
                    return [], {**info, "status": "skipped", "note": str(e)[:200]}, False
                except Exception as e:  # noqa: BLE001
                    log.exception("check failed for %s/%s", org, name)
                    return [], {**info, "status": "failed", "note": str(e)[:200]}, False

        results = await asyncio.gather(*(one(t, n) for t, n in streams))
        signals = [sig for r in results for sig in r[0]]
        checked = {(t, n) for (t, n), r in zip(streams, results) if r[2]}
        return signals, checked, [r[1] for r in results]

    def _apply(self, org: str, signals: list[Signal], checked: set[tuple[str, str]]) -> list[str]:
        """Open, update and resolve detector incidents. Returns ids needing investigation."""
        new_ids: list[str] = []
        active = set()
        for sig in signals:
            active.add(sig.key)
            existing = self.incidents.open_by_key(org, sig.key)
            if existing:
                escalate = SEVERITY_RANK[sig.severity] > SEVERITY_RANK.get(existing["severity"], 0)
                self.incidents.touch(existing["id"], sig.metrics, sig.severity if escalate else None)
                continue
            recent = self.incidents.recently_resolved(org, sig.key, self.m.cooldown_minutes)
            if recent:
                self.incidents.reopen(recent["id"], sig.metrics)
                continue
            inc = self.incidents.create(
                organization=org, key=sig.key, source="detector", kind=sig.kind, severity=sig.severity,
                title=sig.title, signal=sig.metrics, stream_type=sig.stream_type, stream=sig.stream,
                service=sig.service,
            )
            log.info("incident opened: %s (%s)", inc["title"], inc["id"])
            new_ids.append(inc["id"])
        for inc in self.incidents.list_open(org, source="detector"):
            if inc["key"] in active or (inc["stream_type"], inc["stream"]) not in checked:
                continue
            if self.incidents.quiet(inc["id"]) >= self.m.resolve_after_checks:
                if self.incidents.resolve(inc["id"], MONITOR_USER):
                    log.info("incident resolved: %s", inc["id"])
                    self._spawn(self._notify_resolved(inc["id"]))
        return new_ids

    def _resolve_stale_alerts(self, org: str) -> None:
        cutoff = (_now() - timedelta(minutes=self.m.alert_resolve_minutes)).isoformat()
        for inc in self.incidents.list_open(org, source="alert"):
            if inc["last_seen"] < cutoff and self.incidents.resolve(inc["id"], MONITOR_USER):
                self._spawn(self._notify_resolved(inc["id"]))

    # --------------------------------------------------------------- alerts

    async def handle_alert(self, payload: dict[str, Any]) -> dict[str, Any]:
        """OpenObserve alert webhook. Fields follow OpenObserve's template variables."""
        data = dict(payload)
        if isinstance(payload.get("context"), dict):
            data = {**payload["context"], **{k: v for k, v in payload.items() if k != "context"}}
        name = _clip(data.get("alert_name"), 150)
        if not name:
            raise ValueError("The payload needs 'alert_name'.")
        org = _clip(data.get("org_name") or (self.m.organizations[0] if self.m.organizations else ""), 100)
        if org not in self.m.organizations:
            raise AuthorizationError(f"Organization '{org}' is not monitored.")
        stream = _clip(data.get("stream_name"), 200) or None
        stream_type = _clip(data.get("stream_type"), 20).lower() or None
        if stream_type not in ("logs", "metrics", "traces"):
            stream_type = None
        key = f"{org}|alert|{name}|{stream or '*'}"
        status = _clip(data.get("alert_status"), 30).lower()
        if status in ("resolved", "ok", "recovered", "normal"):
            existing = self.incidents.open_by_key(org, key)
            if existing and self.incidents.resolve(existing["id"], "openobserve-alert"):
                self._spawn(self._notify_resolved(existing["id"]))
                return {"incident_id": existing["id"], "status": "resolved"}
            return {"incident_id": None, "status": "ignored"}

        level = _clip(data.get("alert_level") or data.get("alert_priority"), 20).lower()
        severity = "critical" if level in ("critical", "crit", "error", "p1", "p0", "high") else "warning"
        signal = {
            k.removeprefix("alert_"): _clip(data.get(k), 120)
            for k in ("alert_type", "alert_count", "alert_agg_value", "alert_operator", "alert_threshold",
                      "alert_period", "alert_start_time", "alert_end_time", "alert_description")
            if data.get(k) not in (None, "")
        }
        existing = self.incidents.open_by_key(org, key)
        if existing:
            self.incidents.touch(existing["id"], signal)
            return {"incident_id": existing["id"], "status": "updated"}
        inc = self.incidents.create(
            organization=org, key=key, source="alert", kind="alert", severity=severity,
            title=f"OpenObserve alert: {name}" + (f" ({stream})" if stream else ""), signal=signal,
            stream_type=stream_type, stream=stream, service=None,
        )
        self._spawn(self.investigate(inc["id"]))
        return {"incident_id": inc["id"], "status": "opened"}

    # -------------------------------------------------------- investigation

    def _budget_ok(self) -> bool:
        now = time.monotonic()
        while self._investigations and now - self._investigations[0] > 3600:
            self._investigations.popleft()
        if len(self._investigations) >= self.m.max_investigations_per_hour:
            return False
        self._investigations.append(now)
        return True

    def _question(self, inc: dict[str, Any]) -> str:
        parts = [f"Automatic incident investigation. Detected: {inc['title']}."]
        if inc["kind"] != "alert":
            parts.append(f"Kind: {inc['kind']}.")
        if inc.get("service"):
            parts.append(f"Service: {inc['service']}.")
        if inc.get("stream"):
            parts.append(f"Stream: {inc['stream']} ({inc.get('stream_type') or 'unknown type'}).")
        if inc.get("signal"):
            parts.append(f"Signal: {format_signal(inc['signal'])}.")
        parts.append(f"First seen {inc['first_seen']}.")
        parts.append(
            "Find the most likely root cause: the main error messages or failing operations and their "
            "counts, the affected endpoints or hosts, whether latency or related metrics changed, and "
            "trace ids of failing requests. Compare with the period before the incident when useful."
        )
        return " ".join(parts)[:3500]

    async def investigate(self, iid: str) -> None:
        async with self._sem:
            inc = self.incidents.get(iid)
            if inc is None:
                return
            if not self._budget_ok():
                self.incidents.set_rca(iid, "skipped", error="investigation limit per hour reached")
                await self._notify_incident(iid)
                return
            self.incidents.set_rca(iid, "running")
            audit = AuditEvent(user_id=MONITOR_USER, action="incident_investigation",
                               organization=inc["organization"], question=inc["title"])
            t0 = time.monotonic()
            try:
                await self._investigate(inc, audit)
            except ProviderError as e:
                self.incidents.set_rca(iid, "failed", error="The AI provider is unavailable.")
                audit.status, audit.detail = "failed", str(e)
            except PlannerFailed as e:
                self.incidents.set_rca(iid, "failed", error=f"No valid query could be built: {e.last_error or e}")
                audit.status, audit.detail = "failed", str(e)
            except (AuthorizationError, QueryRejected) as e:
                self.incidents.set_rca(iid, "failed", error=str(e)[:300])
                audit.status, audit.detail = "rejected", str(e)
            except Exception:  # noqa: BLE001
                log.exception("investigation failed for %s", iid)
                self.incidents.set_rca(iid, "failed", error="internal error")
                audit.status, audit.detail = "failed", "internal error"
            audit.duration_ms = int((time.monotonic() - t0) * 1000)
            self.audit.record(audit)
            await self._notify_incident(iid)

    async def _investigate(self, inc: dict[str, Any], audit: AuditEvent) -> None:
        org = inc["organization"]
        principal = self.principal()
        first = _parse_time(inc["first_seen"]) or _now()
        start = first - timedelta(minutes=self.m.investigation_lookback_minutes)
        end = _now()
        tr = TimeRange(start=start, end=end)
        context: dict[str, Any] = {}
        if inc.get("stream") and inc.get("stream_type") and self.authorizer.can_access_stream(
            principal, org, inc["stream_type"], inc["stream"]
        ):
            context["stream"] = inc["stream"]
        if inc.get("service"):
            context["application"] = inc["service"]

        inv, executed, resp = await self.orch.investigate(principal, org, self._question(inc), context, tr)
        audit.provider, audit.model = resp.provider, resp.model
        executed += await self._follow_up(principal, org, inc, executed, start, end)
        if not executed:
            self.incidents.set_rca(inc["id"], "failed", error=inv.message or "No query could be run for this incident.")
            audit.status = "failed"
            return

        prepared = self.orch.prepare_results(executed)
        correlation = correlate(
            [{"title": t.title or f"query {i + 1}", "rows": t.rows} for i, t in enumerate(prepared.tables)]
        ) if len(prepared.tables) > 1 else {}
        incident_view = {k: inc.get(k) for k in (
            "title", "kind", "severity", "service", "stream", "stream_type", "signal", "first_seen", "last_seen",
            "occurrences",
        )}
        out, an_resp = await self.rca.analyze(
            incident_view, prepared.analyst_results, correlation,
            prepared.limitations + inv.missing_telemetry, self.m.language,
        )
        evidence = []
        for e, table in zip(executed, prepared.tables):
            evidence.append({
                "title": e.compiled.title, "method": e.compiled.kind, "language": e.compiled.language,
                "telemetry_type": e.compiled.stream_type, "streams": e.compiled.streams,
                "query": e.compiled.query, "time_range": e.compiled.time_range_label,
                "status": e.info.status, "error": e.info.error, "rows_returned": e.info.rows_returned,
                "columns": table.columns, "rows": table.rows[:EVIDENCE_ROWS], "summary": table.summary,
            })
        streams_used = sorted({(e.compiled.stream_type, s) for e in executed for s in e.compiled.streams})
        audit.query_type = ",".join(dict.fromkeys(f"{e.compiled.language}:{e.compiled.stream_type}" for e in executed))
        audit.query = "\n\n".join(e.compiled.query for e in executed)
        audit.streams = sorted({s for _, s in streams_used})
        audit.rows_returned = sum(e.info.rows_returned or 0 for e in executed)
        audit.policy = {"llm_redaction": prepared.redaction, "llm_redaction_rules": sorted(prepared.rules)}
        if out is None:
            self.incidents.set_rca(inc["id"], "failed", error="The AI report was not in a valid format.",
                                   evidence=evidence, streams_used=[list(x) for x in streams_used])
            audit.status = "failed"
            return
        rca = {
            **out.model_dump(),
            "limitations": prepared.limitations + inv.missing_telemetry,
            "correlation": correlation,
            "provider": an_resp.provider, "model": an_resp.model,
            "generated_at": _now().isoformat(),
        }
        self.incidents.set_rca(inc["id"], "done", rca=rca, evidence=evidence,
                               streams_used=[list(x) for x in streams_used])
        audit.status = "success"

    async def _follow_up(
        self, principal: Principal, org: str, inc: dict[str, Any], executed: list[Executed],
        start: datetime, end: datetime,
    ) -> list[Executed]:
        """Second step: open the trace of a failing (or slow) request. Values come from results, not the LLM."""
        if any(e.compiled.kind == "trace" for e in executed):
            return []
        traces = [n for t, n in await self.schemas.authorized_streams(principal, org) if t == "traces"]
        if not traces:
            return []
        stream = inc["stream"] if inc.get("stream_type") == "traces" and inc.get("stream") in traces else traces[0]
        trace_id = _trace_id_from(executed)
        start_us, end_us = int(start.timestamp() * 1e6), int(end.timestamp() * 1e6)
        if not trace_id and inc.get("stream_type") == "traces" and inc.get("service"):
            where = f'{quote_ident("service_name")} = {quote_literal(inc["service"])}'
            if inc["kind"] == "error_spike":
                where += f" AND {quote_ident('span_status')} = 'ERROR'"
            sql = (f'SELECT {quote_ident("trace_id")}, {quote_ident("duration")} FROM {quote_ident(stream)} '
                   f'WHERE {where} ORDER BY {quote_ident("duration")} DESC LIMIT 1')
            try:
                found = await self.orch.run_sql(principal, org, "traces", sql, start_us, end_us)
                if not found.failed and found.rows:
                    trace_id = str(found.rows[0].get("trace_id") or "") or None
            except QueryRejected:
                trace_id = None
        if not trace_id:
            return []
        title = "Trace of a failing request" if inc["kind"] != "latency" else "Trace of a slow request"
        plan = QueryPlan(method="trace", telemetry_type="traces", stream=stream, trace_id=trace_id, title=title,
                         time_range=TimeRange(start=start - timedelta(hours=1), end=end))
        try:
            return [await self.orch.run_plan(principal, org, plan)]
        except Exception as e:  # noqa: BLE001 - a follow-up must not sink the investigation
            log.warning("trace follow-up failed: %s", e)
            return []

    # -------------------------------------------------------- notifications

    async def _notify_incident(self, iid: str) -> None:
        inc = self.incidents.get(iid)
        if not inc or not self.notifier.enabled or not self.notifier.wants(inc["severity"]):
            return
        try:
            if await self.notifier.send(self.notifier.incident_message(inc), incident_id=inc["id"]):
                self.incidents.mark_notified(iid)
        except NotifyError as e:
            log.warning("notification failed: %s", e)

    async def _notify_resolved(self, iid: str) -> None:
        inc = self.incidents.get(iid)
        if not inc or not inc.get("notified_at") or not self.s.notifications.notify_resolved:
            return
        try:
            await self.notifier.send(self.notifier.resolved_message(inc), incident_id=inc["id"])
        except NotifyError as e:
            log.warning("notification failed: %s", e)

    async def maybe_digest(self, now: datetime | None = None) -> bool:
        hour = self.s.notifications.daily_digest_hour
        if hour is None or not self.notifier.enabled:
            return False
        local = (now or _now()).astimezone(ZoneInfo(self.s.query.timezone))
        today = local.date().isoformat()
        if local.hour != hour or self.kv.get(DIGEST_KEY) == today:
            return False
        since = (_now() - timedelta(hours=24)).isoformat()
        counts = self.incidents.counts_since(self.m.organizations, since)
        latest = self.incidents.list(self.m.organizations, limit=5, since=since)
        try:
            await self.notifier.send(self.notifier.digest_message(counts, latest), force=True)
        except NotifyError as e:
            log.warning("digest failed: %s", e)
            return False
        self.kv.set(DIGEST_KEY, today, MONITOR_USER)
        return True

    # ---------------------------------------------------------- read access

    def can_view(self, principal: Principal, inc: dict[str, Any]) -> bool:
        org = inc["organization"]
        if org not in principal.grants:
            return False
        used = [tuple(x) for x in inc.get("streams_used") or []]
        if inc.get("stream_type") and inc.get("stream"):
            used.append((inc["stream_type"], inc["stream"]))
        return all(self.authorizer.can_access_stream(principal, org, t, s) for t, s in used)

    def status(self, principal: Principal) -> dict[str, Any]:
        checks = [
            c for c in self.last_run.get("checks", [])
            if c.get("organization") in principal.grants and (
                "stream" not in c or self.authorizer.can_access_stream(
                    principal, c["organization"], c["stream_type"], c["stream"])
            )
        ]
        orgs = [o for o in self.m.organizations if o in principal.grants]
        open_count = sum(len(self.incidents.list_open(o)) for o in orgs)
        return {
            "enabled": self.m.enabled,
            "interval_seconds": self.m.interval_seconds,
            "window_minutes": self.m.window_minutes,
            "baseline_minutes": self.m.baseline_minutes,
            "last_run_at": self.last_run.get("at"),
            "last_run_duration_ms": self.last_run.get("duration_ms"),
            "checks": checks,
            "open_incidents": open_count,
            "notifications": {"telegram": self.notifier.enabled},
            "webhook_enabled": self.webhook_enabled,
        }

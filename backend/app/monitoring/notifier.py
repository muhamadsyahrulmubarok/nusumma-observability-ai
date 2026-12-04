"""Incident notifications (Telegram).

Messages carry the AI report, which was produced from redacted data, and are
redacted once more before they leave. The bot token is never logged.
"""

from __future__ import annotations

import html
import logging
import time
from collections import deque
from typing import Any

import httpx

from app.config import NotificationSettings
from app.security.redaction import Redactor
from app.storage.incidents import SEVERITY_RANK

log = logging.getLogger("obs_ai.notify")

MAX_TELEGRAM_CHARS = 4000

TEXT = {
    "id": {
        "critical": "KRITIS", "warning": "PERINGATAN", "resolved": "Selesai",
        "service": "Service", "stream": "Stream", "signal": "Sinyal", "root_cause": "Kemungkinan penyebab",
        "confidence": "Keyakinan", "impact": "Dampak", "actions": "Saran tindakan",
        "no_rca": "Analisa AI belum tersedia", "open": "Buka di panel",
        "conf": {"low": "rendah", "medium": "sedang", "high": "tinggi"},
        "resolved_msg": "Kejadian sudah normal kembali", "duration": "Durasi",
        "digest": "Ringkasan 24 jam Observability AI", "total": "Total kejadian",
        "critical_n": "Kritis", "still_open": "Masih terbuka", "latest": "Terbaru",
        "none": "Tidak ada kejadian. Semua normal.", "test": "Tes notifikasi Observability AI berhasil.",
        "unknown_cause": "belum bisa dipastikan dari data",
    },
    "en": {
        "critical": "CRITICAL", "warning": "WARNING", "resolved": "Resolved",
        "service": "Service", "stream": "Stream", "signal": "Signal", "root_cause": "Likely cause",
        "confidence": "Confidence", "impact": "Impact", "actions": "Suggested actions",
        "no_rca": "AI analysis not available yet", "open": "Open in panel",
        "conf": {"low": "low", "medium": "medium", "high": "high"},
        "resolved_msg": "The incident is back to normal", "duration": "Duration",
        "digest": "Observability AI 24-hour summary", "total": "Incidents",
        "critical_n": "Critical", "still_open": "Still open", "latest": "Latest",
        "none": "No incidents. Everything looks normal.", "test": "Observability AI test notification succeeded.",
        "unknown_cause": "cannot be determined from the data",
    },
}

ICON = {"critical": "\U0001F534", "warning": "\U0001F7E0", "resolved": "\U0001F7E2"}


class NotifyError(Exception):
    pass


def _e(text: Any) -> str:
    return html.escape(str(text), quote=False)


def format_signal(signal: dict[str, Any]) -> str:
    parts = []
    for k, v in signal.items():
        if k in ("window", "error_rule") or v in (None, ""):
            continue
        parts.append(f"{k}={v}")
    window = signal.get("window")
    return (f"[{window}] " if window else "") + ", ".join(parts)


class Notifier:
    def __init__(
        self,
        settings: NotificationSettings,
        redactor: Redactor,
        language: str = "id",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.s = settings
        self.redactor = redactor
        self.t = TEXT.get(language, TEXT["en"])
        self._client = httpx.AsyncClient(timeout=15.0, transport=transport)
        self._sent: deque[float] = deque()

    @property
    def enabled(self) -> bool:
        tg = self.s.telegram
        return tg.enabled and bool(tg.bot_token) and bool(tg.chat_id)

    async def aclose(self) -> None:
        await self._client.aclose()

    def link(self, incident_id: str) -> str | None:
        if not self.s.panel_url:
            return None
        sep = "&" if "?" in self.s.panel_url else "?"
        return f"{self.s.panel_url}{sep}obsAiIncident={incident_id}"

    def _allowed(self) -> bool:
        now = time.monotonic()
        while self._sent and now - self._sent[0] > 3600:
            self._sent.popleft()
        return len(self._sent) < self.s.max_per_hour

    def wants(self, severity: str) -> bool:
        return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(self.s.min_severity, 1)

    # ------------------------------------------------------------ formatting

    def incident_message(self, inc: dict[str, Any]) -> str:
        t = self.t
        sev = inc.get("severity", "warning")
        lines = [f"{ICON.get(sev, '')} <b>{_e(t.get(sev, sev))}</b> · {_e(inc['title'])}"]
        if inc.get("service"):
            lines.append(f"{t['service']}: <code>{_e(inc['service'])}</code>")
        if inc.get("stream"):
            lines.append(f"{t['stream']}: <code>{_e(inc['stream'])}</code> ({_e(inc.get('stream_type') or '')})")
        if inc.get("signal"):
            lines.append(f"{t['signal']}: {_e(format_signal(inc['signal']))}")
        rca = inc.get("rca") or {}
        if rca.get("summary"):
            lines.append("")
            lines.append(_e(rca["summary"]))
            cause = rca.get("root_cause") or t["unknown_cause"]
            conf = t["conf"].get(rca.get("confidence", "low"), rca.get("confidence", ""))
            lines.append(f"<b>{t['root_cause']}:</b> {_e(cause)} ({t['confidence']}: {_e(conf)})")
            if rca.get("impact"):
                lines.append(f"<b>{t['impact']}:</b> {_e(rca['impact'])}")
            actions = rca.get("recommended_actions") or []
            if actions:
                lines.append(f"<b>{t['actions']}:</b>")
                lines.extend(f"• {_e(a)}" for a in actions[:3])
        else:
            reason = inc.get("rca_error")
            lines.append("")
            lines.append(f"<i>{t['no_rca']}{': ' + _e(reason) if reason else ''}</i>")
        return "\n".join(lines)

    def resolved_message(self, inc: dict[str, Any]) -> str:
        t = self.t
        lines = [f"{ICON['resolved']} <b>{t['resolved']}</b> · {_e(inc['title'])}", t["resolved_msg"] + "."]
        return "\n".join(lines)

    def digest_message(self, counts: dict[str, int], latest: list[dict[str, Any]]) -> str:
        t = self.t
        lines = [f"\U0001F4CA <b>{t['digest']}</b>"]
        if not counts.get("total"):
            lines.append(t["none"])
            return "\n".join(lines)
        lines.append(f"{t['total']}: {counts['total']} · {t['critical_n']}: {counts['critical']} · "
                     f"{t['still_open']}: {counts['open']}")
        if latest:
            lines.append(f"<b>{t['latest']}:</b>")
            for inc in latest[:5]:
                cause = (inc.get("rca") or {}).get("root_cause")
                lines.append(
                    f"• {ICON.get(inc['severity'], '')} {_e(inc['title'])}"
                    + (f" — {_e(cause)}" if cause else "")
                )
        return "\n".join(lines)

    # --------------------------------------------------------------- sending

    def link_html(self, incident_id: str | None) -> str:
        link = self.link(incident_id) if incident_id else None
        return f'\n\n<a href="{_e(link)}">{self.t["open"]}</a>' if link else ""

    async def send(self, text: str, force: bool = False, incident_id: str | None = None) -> bool:
        """Redact and send ``text``; ``incident_id`` appends a link to the incident in the panel.

        The link is added after redaction: it is built from the configured panel URL and our own
        incident id, and redaction patterns can match parts of a UUID and break it.
        """
        if not self.enabled:
            return False
        if not force and not self._allowed():
            log.warning("notification skipped: hourly limit reached")
            return False
        text = self.redactor.redact_text(text)
        footer = self.link_html(incident_id)
        limit = MAX_TELEGRAM_CHARS - len(footer)
        if len(text) > limit:
            text = text[: limit - 1] + "…"
        text += footer
        tg = self.s.telegram
        body: dict[str, Any] = {
            "chat_id": tg.chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True,
        }
        if tg.message_thread_id:
            body["message_thread_id"] = tg.message_thread_id
        url = f"{tg.api_base.rstrip('/')}/bot{tg.bot_token}/sendMessage"
        try:
            resp = await self._client.post(url, json=body)
        except httpx.HTTPError as e:
            raise NotifyError(f"Telegram request failed ({type(e).__name__})") from None
        if resp.status_code >= 400:
            try:
                detail = str(resp.json().get("description", ""))[:200]
            except ValueError:
                detail = ""
            raise NotifyError(f"Telegram HTTP {resp.status_code}: {detail.replace(tg.bot_token, '[REDACTED]')}")
        self._sent.append(time.monotonic())
        return True

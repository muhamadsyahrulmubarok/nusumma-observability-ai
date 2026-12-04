# Observability AI

An AI layer for **OpenObserve Community Edition**. People ask questions in plain language. The service finds the telemetry schemas each user is allowed to see, builds and validates a query, runs it through the OpenObserve API, and explains the results. Every factual statement in an answer comes from the rows the query returned.

This repository delivers the first milestones of the technical architecture document:

| Milestone | Status |
|---|---|
| **M1 – AI Query Engine (logs)** | ✅ Done: schema discovery, structured plans, compiler, query guard, execution, evidence-based analysis |
| **M2 – Multi-LLM providers** | ✅ Done: Gemini / OpenAI (+ compatible gateways such as 9router) / Claude / Ollama adapters, admin default switch, health test, retry/timeout |
| Standalone UI (validation before the fork) | ✅ Done: chat, SSE progress, query preview + copy, table, chart, history |
| Security baseline (part of M6) | ✅ Done: authN, per-stream authZ, parser-based guard, redaction, rate limit, audit, retention |
| **M3 – Metrics & traces** | ✅ Done: PromQL adapter (structured plan + parser-based guard), trace reconstruction by `trace_id`, telemetry-aware planning, up to 3 queries per question, normalized results, deterministic correlation (services, hosts, trace ids, peak times), explicit missing-telemetry reporting. Verified against mocks; still to be checked on real data |
| **M4 – Embedded panel in an OpenObserve fork** | ✅ Built (repo `openobserve-ai`, auth mode `openobserve`); tested against a mock OpenObserve, still to be verified on a real v1.1.2 |
| **M5 – Automatic incident detection & RCA** | ✅ Built: background detectors (error spikes, latency, missing data) plus the OpenObserve alert webhook, incident lifecycle (dedup, cooldown, auto-resolve), automatic two-step investigation (planned queries, then the trace of a failing request) with a root-cause report, Telegram notifications with a daily summary, and an Incidents tab in the panel. Verified against mocks; still to be checked on real data |
| M5+ – Deeper investigation | ⏳ Open-ended multi-step loops chosen by the LLM, change/deploy correlation, new error-pattern detection |

## How a question is answered

```
question ─► authN (token / trusted proxy header)
         ─► authZ: user's orgs + stream allowlist (config, server-side)
         ─► schema discovery (only authorized streams; cached, TTL)
         ─► LLM → structured JSON investigation: 1–3 sub-queries   (never raw SQL/PromQL)
               logs: sql · metrics: promql · traces: sql or trace (one trace_id)
         ─► compile each against the real schema/labels (unknown name ⇒ repair loop)
         ─► guard each: QueryGuard (sqlglot) or PromQLGuard (promql-parser)
         ─► OpenObserve /_search or /prometheus/api/v1/query[_range], in parallel,
             with explicit time bounds (service identity)
         ─► normalize (series summaries, trace tree) + correlate across results
         ─► redact + minimize rows (≤50 rows in total, truncated values)
         ─► LLM analysis → observations / interpretations / recommendations / limitations
         ─► response + audit event + conversation record
```

Key rules from the design:

- The LLM only proposes a **plan**. The backend compiles that plan into SQL itself: every identifier is quoted, every literal escaped, and every field is checked against the discovered schema.
- The **QueryGuard** also checks raw SQL sent to `/query/preview`. It parses the query instead of matching keywords. It rejects DML/DDL, multiple statements, UNION, CTEs, `SELECT INTO`, table functions, schema-qualified tables, and any stream outside the user's allowlist. It adds or lowers `LIMIT`.
- **PromQL is built, not written.** The planner fills a structured spec (metric, label matchers, range function, window, aggregation, `by`, quantile, topk); labels are checked against the metric stream's schema and values are escaped. The **PromQLGuard** parses the result again and requires every selector to name exactly one authorized metric (no `__name__` regex, no `@` modifier, no `or` matchers, windows/offsets within the maximum range). In OpenObserve each metric is its own stream, so metric names are checked against the same stream allowlist as SQL.
- **Traces** are queried with SQL for aggregations (slowest operations, error counts) or reconstructed by `trace_id` (the same query the OpenObserve trace view uses), giving a span tree with depths, offsets, error spans and slowest spans.
- **Correlation is computed, not guessed.** When a question runs several queries, the backend lists the services, hosts and trace ids that appear in more than one result and the peak time of each. The analyst is told to relate results only through that evidence, and every signal that returned no data, failed, or does not exist is listed under limitations.
- The **time range** is passed only as `start_time`/`end_time` to the API, with a configurable maximum span (7 days by default).
- **Telemetry is masked before it leaves the server.** Sensitive field names (password, token, NIK, KTP, card, account number, …) are masked whole. Values are scanned for JWTs, bearer tokens, `key=value` secrets, emails, Indonesian phone numbers, 16-digit NIKs, and Luhn-valid card numbers.
- **Empty results** get a fixed answer without an LLM call. Truncated or masked data is always listed under limitations.
- **Admin** rights only allow managing providers and reading the audit log. They give no access to telemetry.

## Automatic incidents (monitoring)

```
every interval ─► detectors (no LLM) per authorized logs/traces stream:
                    current window vs. the period before it
                    logs   : error count per service (level / status ≥ 500), missing data
                    traces : error spans and p95 latency per service
OpenObserve alert ─► POST /api/v1/incidents/webhook/openobserve  (shared secret)
                 ─► incident: dedup by key, cooldown, escalation, auto-resolve after clean checks
                 ─► investigation (≤ N per hour): planner → 1–3 guarded queries
                      → follow-up: trace of a failing/slow request (id taken from the results, not the LLM)
                      → redacted results → RCA report (summary, likely cause, confidence, impact,
                        timeline, evidence, actions, unknowns)
                 ─► Telegram message (redacted again, link to the incident) · panel Incidents tab
```

- The monitor reads as a synthetic principal, `system:monitor`, whose scope comes from `monitoring.principal_groups` (the `monitor` group in the example config). Its queries pass the same compiler and guards as user questions.
- Users see an incident only if they may read every stream it used. Admin rights do not show incidents.
- Detection is deterministic and cheap; the LLM is called only for a new incident, capped by `max_investigations_per_hour`. Above the cap the incident is still reported, without an AI report.
- Incidents store the signal, the AI report, the queries and at most 20 redacted rows per query; raw rows are not stored.
- "Missing data" means a sudden stop: no rows now, enough in the baseline, **and** the window just before was still busy (at least `silence_min_baseline` rows and half the usual volume). Traffic that fades out because nobody uses the app is not reported. Streams matching `silence_exclude_streams` (default `_rum*`) are never checked for missing data.
- Metrics have no built-in detector. Create OpenObserve alerts for the metrics you care about and send them to the webhook.
- The monitor runs inside the API process. Run one backend instance (as with the in-memory rate limiter).

**Setup**

1. Telegram: create a bot with @BotFather, add it to the team group, get the chat id (for example from `https://api.telegram.org/bot<token>/getUpdates` after posting in the group). Put `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` in the env file, and set `notifications.telegram.enabled: true` and `notifications.panel_url` (for example `https://observe.example.com/web/`).
2. Config: set `monitoring.enabled: true`, `monitoring.organizations`, and the `monitor` authorization group. Restart the backend.
3. Check: `POST /api/v1/monitoring/test-notification` and `POST /api/v1/monitoring/run?wait=true` (admin), `GET /api/v1/monitoring/status`.
4. OpenObserve alerts (optional): set `OBS_AI_WEBHOOK_TOKEN`. In OpenObserve, create a webhook destination with URL `http://127.0.0.1:8090/api/v1/incidents/webhook/openobserve`, method POST, header `X-Obs-AI-Webhook-Token: <token>`, and a template such as:

   ```json
   {"alert_name": "{alert_name}", "org_name": "{org_name}", "stream_name": "{stream_name}",
    "stream_type": "{stream_type}", "alert_status": "{alert_status}", "alert_level": "{alert_level}",
    "alert_count": "{alert_count}", "alert_agg_value": "{alert_agg_value}",
    "alert_operator": "{alert_operator}", "alert_threshold": "{alert_threshold}",
    "alert_start_time": "{alert_start_time}", "alert_end_time": "{alert_end_time}",
    "alert_description": "{alert_description}"}
   ```

   Attach the destination to the alerts that should trigger an investigation.

| Method | Path | Notes |
|---|---|---|
| GET | `/api/v1/incidents[?status=open\|resolved]`, `/api/v1/incidents/{id}` | Filtered by the user's stream access. The detail carries the analysis, not the queries or rows behind it |
| POST | `/api/v1/incidents/{id}/resolve` | Any user who can see it; audited |
| POST | `/api/v1/incidents/{id}/investigate` | Admin: run the investigation again |
| GET | `/api/v1/monitoring/status` | Last run, checks (filtered), open count |
| POST | `/api/v1/monitoring/run[?wait=true]`, `/api/v1/monitoring/test-notification` | Admin |
| POST | `/api/v1/incidents/webhook/openobserve` | OpenObserve alerts; shared secret, no user session |

## Repository layout

```
backend/app/
  main.py                FastAPI factory, error mapping, security headers, retention loop
  config.py              YAML config with ${ENV} expansion
  api/                   chat (+SSE), conversations, query preview/execute, admin, health
  agents/                orchestrator, planner (plan + repair loop), analyst, rca (incident report)
  monitoring/            detectors, service (loop, incidents, investigation, webhook), notifier (Telegram)
  providers/             base (retry/timeout/sanitize), gemini, openai, claude, ollama, router
  tools/                 openobserve_client, schema_discovery, compiler (SQL), promql (compiler + guard),
                         results (series/trace normalization, correlation), time_range
  security/              authentication, authorization, query_guard, redaction, rate_limit
  storage/               SQLite: conversations, audit, previews, settings, incidents
backend/tests/           147 tests (guards, compilers, redaction, authz, providers, M3, monitoring, API e2e)
backend/scripts/         hash_token.py, check_openobserve.py (pre-M1 environment checks)
frontend/                standalone UI (vanilla JS, no build step)
config/config.example.yaml
deploy/apache/  deploy/systemd/  docker-compose.yml  .env.example
```

## Quick start

```bash
cd backend
```

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
```

```bash
.venv/bin/pytest
```

Configure:

```bash
cp ../config/config.example.yaml ../config/config.yaml && cp ../.env.example ../.env
```

```bash
.venv/bin/python scripts/hash_token.py
```

Put the printed `token_sha256` into `.env` (`PILOT_TOKEN_SHA256_1`). Then fill in the OpenObserve service account and one approved LLM provider (API key + model).

Check the real OpenObserve before anything else (architecture §16, steps 1–3):

```bash
set -a; . ../.env; set +a; OBS_AI_CONFIG=../config/config.yaml .venv/bin/python scripts/check_openobserve.py --org default --stream <log_stream> --metric <metric_stream> --traces <traces_stream>
```

Run:

```bash
set -a; . ../.env; set +a; OBS_AI_CONFIG=../config/config.yaml .venv/bin/uvicorn app.main:app_factory --factory --host 127.0.0.1 --port 8090
```

Open `http://127.0.0.1:8090/ui/` and sign in with the token.

With Docker (from the repository root, after creating `config/config.yaml` and `.env`):

```bash
docker compose up -d --build
```

## Using an OpenAI-compatible gateway (9router, LiteLLM, OpenRouter, vLLM)

Add an entry under `ai.providers` with any name and `type: openai`. It sits next to the built-in providers, and the name you choose is what the admin API and the audit log show. The example config has a disabled `9router` entry:

1. Start 9router and create an API key in its dashboard (`http://127.0.0.1:20128/dashboard`).
2. Pick a model ID from `curl http://127.0.0.1:20128/v1/models` (a combo name also works).
3. In `.env`, set `NINEROUTER_API_KEY` and `NINEROUTER_MODEL` (and `NINEROUTER_BASE_URL` if 9router runs elsewhere).
4. In `config.yaml`, set `ai.providers.9router.enabled: true` and `ai.default_provider: 9router`, or switch it at runtime with `PUT /api/v1/providers/default`.
5. Check it with `POST /api/v1/providers/9router/test`.

Notes:

- For a custom `base_url` the adapter sends `max_tokens`, the name compatible servers accept. `json_mode: false` stops it from sending `response_format`, which some upstream models reject; replies are still parsed when a model wraps the JSON in prose or code fences.
- **Data governance:** masked query results go to whatever upstream model the gateway routes to, including its fallbacks. Configure the gateway so it only uses providers and accounts the organization has approved, and keep its API key requirement on.

## API

| Method | Path | Notes |
|---|---|---|
| POST | `/api/v1/chat` | Question → `ChatResponse` |
| POST | `/api/v1/chat/stream` | SSE: `status`, `plan`, `query`, then `final` or `error` |
| GET/DELETE | `/api/v1/conversations[/{id}]` | Owner only (others get 404) |
| POST | `/api/v1/query/preview` | `question` **or** `sql` → validated query + `query_id`; nothing is executed |
| POST | `/api/v1/query/execute` | `query_id` from the same user; authorization and guard are checked again |
| GET | `/api/v1/me`, `/api/v1/streams` | Identity and authorized streams (for the UI) |
| GET | `/api/v1/providers` | Admin |
| PUT | `/api/v1/providers/default` | Admin, audited |
| POST | `/api/v1/providers/{name}/test` | Admin, makes a small live call |
| GET | `/api/v1/audit` | Admin |
| GET | `/health/live`, `/health/ready` | `ready` checks the DB, OpenObserve and the provider |

## Authentication modes

- **`token`** (pilot): `Authorization: Bearer <token>`. Only SHA-256 digests are stored in the config.
- **`trusted_header`** (production with SSO/LDAP): Apache authenticates the user, then forwards `X-Remote-User`, `X-Remote-Groups` and a shared secret. See `deploy/apache/observability-ai.conf`. In this mode the backend port must not be reachable except through Apache. Compose binds it to `127.0.0.1`.
- **`openobserve`** (panel inside the OpenObserve UI): the browser sends the user's OpenObserve session cookie (`auth_tokens`) to `/ai-api/` on the same origin. The backend verifies it by calling OpenObserve's `GET /api/organizations` as the user, and caches the result for `cache_ttl_seconds`. The user can only query organizations they belong to in OpenObserve; the groups in `auth.openobserve.default_groups` can narrow that further but never widen it. Non-GET requests must carry the `X-Obs-AI-Client` header, which blocks cross-site request forgery. Searches still use the service account, never the user's credentials. The patched UI lives in the private repository `openobserve-ai` (see `observability-ai/README.md` there).

## Must be verified against the deployed OpenObserve (§15)

The code follows the OpenObserve API as documented. Confirm each item on the real version with `scripts/check_openobserve.py` and a few manual questions:

1. The endpoints `/api/{org}/streams`, `/streams/{s}/schema` and `/_search?type=` exist, along with their response shapes (`list`, `schema`, `hits`).
2. The SQL functions used by the compiler work: `histogram(_timestamp, '5 minute')`, `approx_percentile_cont(col, 0.95)`, `count(DISTINCT col)`, `LIKE`.
3. The guard regenerates SQL in the `postgres` dialect (functions come out in UPPERCASE, quoted identifiers are kept). Check that OpenObserve accepts it, or change `query.sql_dialect`.
4. The service account has read-only roles in the organizations it needs.
5. PromQL: `/api/{org}/prometheus/api/v1/query_range` answers for the service account, and `metrics_meta.metric_type` is set for your metrics (it drives `rate()` vs. gauges vs. `histogram_quantile`). Run the script with `--metric`.
6. Traces: the traces stream has `trace_id`, `span_id`, `reference_parent_span_id`, `service_name`, `operation_name`, `start_time`/`end_time` (ns), `duration` (µs) and `span_status`. Run the script with `--traces`.

## Known limitations / next steps

- Up to 3 queries per question (`query.max_queries_per_question`). In chat, queries do not feed each other yet; automatic incident investigations add one deterministic follow-up step (the trace of a failing request). An open-ended loop is M5+.
- Detector thresholds are generic defaults. Tune `monitoring.*` per environment after a few days of real traffic, and check which streams were skipped in `GET /api/v1/monitoring/status`.
- PromQL and trace handling follow the OpenObserve v1.1.2 source and are tested against mocks. Verify on real data: metric labels, `metrics_meta` types, the trace field names (`duration` in microseconds, `start_time` in nanoseconds) and the PromQL functions you rely on.
- `/query/preview` accepts raw SQL only; PromQL is produced through questions.
- Result rows are not stored in conversation history (data minimization). The UI says to re-run the question to see them.
- The rate limiter runs in memory, so it only works for a single instance. Use Redis or the proxy when you scale out.
- The MVP storage is SQLite. Port `storage/` to PostgreSQL if you need multiple instances or larger volumes.
- Next: run the 5 MVP evaluation scenarios (§13) against real data with the chosen provider, then deploy the OpenObserve UI panel (`openobserve-ai`, auth mode `openobserve`).

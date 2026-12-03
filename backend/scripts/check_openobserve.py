"""Pre-M1 checks against the real OpenObserve deployment (architecture §15/§16).

Uses the service identity from config to: check health, list streams per type,
fetch one schema, and run one bounded read-only SQL query. Prints a summary to
record in the decision log. Run from backend/:

    python scripts/check_openobserve.py --org default --stream <a_log_stream> \
        [--metric <a_metric_stream>] [--traces <a_traces_stream>]

The metric check runs a PromQL range query (M3) and prints the metric type and
labels; the traces check confirms the span fields the trace reconstruction uses.
"""

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import load_settings  # noqa: E402
from app.tools.compiler import quote_ident  # noqa: E402
from app.tools.openobserve_client import OpenObserveClient, OpenObserveError  # noqa: E402
from app.tools.promql import labels_of  # noqa: E402
from app.tools.schema_discovery import StreamSchema  # noqa: E402

TRACE_FIELDS = ("trace_id", "span_id", "reference_parent_span_id", "service_name",
                "operation_name", "start_time", "end_time", "duration", "span_status")


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=None)
    ap.add_argument("--org", default="default")
    ap.add_argument("--stream", help="log stream for the schema + query test")
    ap.add_argument("--metric", help="metric stream for the PromQL test")
    ap.add_argument("--traces", help="traces stream for the span-field test")
    args = ap.parse_args()

    settings = load_settings(args.config)
    client = OpenObserveClient(settings.openobserve)
    ok = True
    try:
        print(f"OpenObserve: {settings.openobserve.base_url}")
        print(f"healthz: {'OK' if await client.health() else 'FAILED'}")
        for t in ("logs", "metrics", "traces"):
            try:
                streams = await client.list_streams(args.org, t)
                names = [s["name"] for s in streams]
                print(f"{t:8s}: {len(names)} streams {names[:10]}{' …' if len(names) > 10 else ''}")
            except OpenObserveError as e:
                ok = False
                print(f"{t:8s}: ERROR {e}")
        if args.stream:
            schema = await client.get_schema(args.org, "logs", args.stream)
            print(f"schema of {args.stream}: {len(schema)} fields")
            print(json.dumps(schema[:30], indent=2))
            now = int(time.time() * 1_000_000)
            sql = f"SELECT count(*) AS c FROM {quote_ident(args.stream)} LIMIT 1"
            res = await client.search(args.org, "logs", sql, now - 3600 * 1_000_000, now, 1)
            print(f"test query: {sql}")
            print(f"  -> hits={res.hits} took={res.took_ms}ms roundtrip={res.duration_ms}ms")
        now_s = int(time.time())
        if args.metric:
            meta = next((s.get("metrics_meta") for s in await client.list_streams(args.org, "metrics")
                         if s["name"] == args.metric), None)
            fields = await client.get_schema(args.org, "metrics", args.metric)
            labels = sorted(labels_of(StreamSchema(args.metric, "metrics", {f["name"]: f["type"] for f in fields})))
            print(f"metric {args.metric}: metrics_meta={meta} labels={labels}")
            q = f'count({{__name__="{args.metric}"}})'
            prom = await client.promql(args.org, q, now_s - 3600, now_s, 60)
            print(f"PromQL test: {q} -> resultType={prom.result_type} series={len(prom.result)} "
                  f"roundtrip={prom.duration_ms}ms")
        if args.traces:
            fields = {f["name"] for f in await client.get_schema(args.org, "traces", args.traces)}
            missing = [f for f in TRACE_FIELDS if f not in fields]
            print(f"traces {args.traces}: {len(fields)} fields; missing expected span fields: {missing or 'none'}")
            now = int(time.time() * 1_000_000)
            sql = (f"SELECT trace_id, duration, start_time FROM {quote_ident(args.traces)} "
                   "ORDER BY duration DESC LIMIT 1")
            res = await client.search(args.org, "traces", sql, now - 3600 * 1_000_000, now, 1)
            print(f"slowest span (last hour): {res.hits}  (duration is expected in microseconds, "
                  "start_time in nanoseconds)")
    except OpenObserveError as e:
        ok = False
        print(f"ERROR: {e}")
    finally:
        await client.aclose()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

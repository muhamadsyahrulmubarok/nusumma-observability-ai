"""Pre-M1 checks against the real OpenObserve deployment (architecture §15/§16).

Uses the service identity from config to: check health, list streams per type,
fetch one schema, and run one bounded read-only SQL query. Prints a summary to
record in the decision log. Run from backend/:

    python scripts/check_openobserve.py --org default --stream <a_log_stream>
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


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=None)
    ap.add_argument("--org", default="default")
    ap.add_argument("--stream", help="log stream for the schema + query test")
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
    except OpenObserveError as e:
        ok = False
        print(f"ERROR: {e}")
    finally:
        await client.aclose()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

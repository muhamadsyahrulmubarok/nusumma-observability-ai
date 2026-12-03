"""End-to-end API tests with a fake OpenObserve and a scripted LLM."""

import json

from app.providers.base import ProviderError
from tests.conftest import ANALYSIS, SLOWEST_PLAN, auth


def ask(client, who="hris", message="Show the 10 slowest HRIS endpoints during the last 24 hours.", **ctx):
    return client.post("/api/v1/chat", headers=auth(who), json={"message": message, "context": ctx})


def test_health(client):
    assert client.get("/health/live").json() == {"status": "ok"}
    r = client.get("/health/ready")
    assert r.status_code == 200 and r.json()["checks"]["openobserve"] is True


def test_requires_authentication(client):
    assert client.post("/api/v1/chat", json={"message": "hi"}).status_code == 401
    r = client.post("/api/v1/chat", headers={"Authorization": "Bearer wrong"}, json={"message": "hi"})
    assert r.status_code == 401


def test_end_to_end_question_to_answer(client, oo, llm):
    llm.planner = [SLOWEST_PLAN]
    llm.analyst = [ANALYSIS]
    r = ask(client)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "completed"
    assert body["answer"] == ANALYSIS["answer"]
    assert body["analysis"]["observations"] == ANALYSIS["observations"]
    q = body["queries"][0]
    assert q["status"] == "success" and q["streams"] == ["hris_access_logs"]
    assert "APPROX_PERCENTILE_CONT" in q["query"].upper()
    assert body["evidence"]["rows_returned"] == 2
    assert body["visualization"]["type"] == "bar"
    assert body["result"]["rows"][0]["http_route"] == "/api/payroll"

    # The query went to OpenObserve with an explicit time window and service identity.
    search = oo.searches[0]
    assert search["params"] == {"type": "logs"}
    window = search["body"]["query"]["end_time"] - search["body"]["query"]["start_time"]
    assert window == 24 * 3600 * 1_000_000
    assert search["auth"].startswith("Basic ")

    # The planner only saw streams bob is authorized for.
    planner_payload = json.loads(llm.calls[0]["messages"][0].content)
    names = {s["stream"] for s in planner_payload["available_streams"]}
    assert names == {"hris_access_logs"}


def test_planner_repairs_invented_field(client, llm):
    bad = {**SLOWEST_PLAN, "metrics": [{"function": "avg", "field": "latency"}], "sort": []}
    llm.planner = [bad, SLOWEST_PLAN]
    llm.analyst = [ANALYSIS]
    body = ask(client).json()
    assert body["status"] == "completed"
    planner_calls = [c for c in llm.calls if c["kind"] == "planner"]
    assert len(planner_calls) == 2
    assert "does not exist" in planner_calls[1]["messages"][-1].content


def test_unauthorized_stream_is_never_queried(client, oo, llm):
    sneaky = {**SLOWEST_PLAN, "stream": "core_banking_logs", "dimensions": [], "metrics": [{"function": "count"}], "sort": []}
    llm.planner = [sneaky]
    body = ask(client, who="hris").json()
    assert body["status"] == "failed"
    assert oo.searches == []


def test_unauthorized_org_rejected(client):
    r = ask(client, who="hris", organization="other_org")
    assert r.status_code == 403


def test_user_without_grants_rejected(client):
    assert ask(client, who="nobody").status_code == 403


def test_clarification(client, llm, oo):
    llm.planner = [{"action": "clarify", "intent": "x", "message": "Which application do you mean?"}]
    body = ask(client, message="why slow?").json()
    assert body["status"] == "clarification_needed"
    assert body["answer"] == "Which application do you mean?"
    assert oo.searches == []


def test_empty_result_answer_is_deterministic(client, llm, oo):
    oo.hits = []
    llm.planner = [SLOWEST_PLAN]
    body = ask(client).json()
    assert body["status"] == "completed"
    assert "No matching records" in body["answer"]
    assert not [c for c in llm.calls if c["kind"] == "analyst"]


def test_openobserve_error_reported(client, llm, oo):
    oo.search_status = 400
    llm.planner = [SLOWEST_PLAN]
    body = ask(client).json()
    assert body["status"] == "failed"
    assert body["queries"][0]["status"] == "failed"
    assert "Search field not found" in body["queries"][0]["error"]


def test_provider_failure_is_controlled(client, llm):
    llm.fail = ProviderError("fake", "HTTP 503: overloaded", retryable=True)
    body = ask(client).json()
    assert body["status"] == "failed"
    assert "provider is currently unavailable" in body["answer"]


def test_sensitive_values_are_masked_before_llm(client, llm, oo):
    oo.hits = [{"_timestamp": 1, "message": "login failed for budi@bank.co.id password=Secr3t!", "auth_token": "tok_live_123"}]
    llm.planner = [{**SLOWEST_PLAN, "dimensions": [], "metrics": [], "sort": [], "select_fields": ["_timestamp", "message", "auth_token"]}]
    llm.analyst = [ANALYSIS]
    body = ask(client).json()
    analyst_input = [c for c in llm.calls if c["kind"] == "analyst"][0]["messages"][0].content
    assert "budi@bank.co.id" not in analyst_input
    assert "Secr3t!" not in analyst_input
    assert "tok_live_123" not in analyst_input
    assert "tok_live_123" not in json.dumps(body["result"])
    assert any("masked" in lim for lim in body["limitations"])


def test_conversations_are_owner_scoped(client, llm):
    llm.planner = [SLOWEST_PLAN]
    llm.analyst = [ANALYSIS]
    cid = ask(client, who="hris").json()["conversation_id"]

    mine = client.get("/api/v1/conversations", headers=auth("hris")).json()
    assert [c["id"] for c in mine] == [cid]
    conv = client.get(f"/api/v1/conversations/{cid}", headers=auth("hris")).json()
    assert [m["role"] for m in conv["messages"]] == ["user", "assistant"]

    assert client.get(f"/api/v1/conversations/{cid}", headers=auth("sre")).status_code == 404
    assert client.get("/api/v1/conversations", headers=auth("sre")).json() == []
    assert client.delete(f"/api/v1/conversations/{cid}", headers=auth("sre")).status_code == 404
    # Another user cannot append to someone else's conversation either.
    r = client.post("/api/v1/chat", headers=auth("sre"), json={"message": "x", "conversation_id": cid})
    assert r.status_code == 404

    assert client.delete(f"/api/v1/conversations/{cid}", headers=auth("hris")).status_code == 204
    assert client.get(f"/api/v1/conversations/{cid}", headers=auth("hris")).status_code == 404


def test_follow_up_receives_history(client, llm):
    llm.planner = [SLOWEST_PLAN]
    llm.analyst = [ANALYSIS]
    cid = ask(client).json()["conversation_id"]
    client.post("/api/v1/chat", headers=auth("hris"), json={"message": "and only 5xx?", "conversation_id": cid})
    payload = json.loads([c for c in llm.calls if c["kind"] == "planner"][-1]["messages"][0].content)
    roles = [h["role"] for h in payload["conversation_history"]]
    assert roles == ["user", "assistant"]
    prev = payload["conversation_history"][1]["queries"][0]
    assert prev["method"] == "sql" and "hris_access_logs" in prev["query"]


def test_audit_records_metadata(client, llm):
    llm.planner = [SLOWEST_PLAN]
    llm.analyst = [ANALYSIS]
    ask(client)
    events = client.get("/api/v1/audit", headers=auth("admin")).json()
    chat = [e for e in events if e["action"] == "chat"][0]
    assert chat["user_id"] == "bob" and chat["status"] == "completed"
    assert chat["provider"] == "fake" and chat["model"] == "fake-model"
    assert chat["query_sha256"] and chat["rows_returned"] == 2
    assert json.loads(chat["streams"]) == ["hris_access_logs"]
    assert client.get("/api/v1/audit", headers=auth("hris")).status_code == 403


def test_provider_admin_endpoints(client):
    assert client.get("/api/v1/providers", headers=auth("sre")).status_code == 403
    providers = client.get("/api/v1/providers", headers=auth("admin")).json()
    assert providers == [{"name": "fake", "enabled": True, "model": "fake-model", "is_default": True}]
    r = client.put("/api/v1/providers/default", headers=auth("admin"), json={"provider": "nope"})
    assert r.status_code == 422
    r = client.put("/api/v1/providers/default", headers=auth("sre"), json={"provider": "fake"})
    assert r.status_code == 403
    r = client.post("/api/v1/providers/fake/test", headers=auth("admin"))
    assert r.json()["ok"] is True


def test_preview_and_execute_sql(client, oo):
    r = client.post("/api/v1/query/preview", headers=auth("hris"),
                    json={"sql": "SELECT level, count(*) AS c FROM hris_access_logs GROUP BY level",
                          "time_range": {"relative": "today"}})
    assert r.status_code == 200, r.text
    preview = r.json()
    assert preview["sql"].endswith("LIMIT 100") and preview["notes"]
    assert oo.searches == []  # preview never executes

    # Only the user who created the preview can execute it.
    assert client.post("/api/v1/query/execute", headers=auth("sre"), json={"query_id": preview["query_id"]}).status_code == 404
    r = client.post("/api/v1/query/execute", headers=auth("hris"), json={"query_id": preview["query_id"]})
    assert r.status_code == 200, r.text
    assert r.json()["result"]["total"] == 2
    assert len(oo.searches) == 1


def test_preview_rejects_unsafe_sql(client):
    for sql in ["DROP TABLE hris_access_logs", "SELECT * FROM core_banking_logs",
                "SELECT * FROM hris_access_logs; DELETE FROM hris_access_logs"]:
        r = client.post("/api/v1/query/preview", headers=auth("hris"), json={"sql": sql})
        assert r.status_code == 422, sql
        assert "rejected" in r.json()["detail"].lower()
    r = client.post("/api/v1/query/preview", headers=auth("hris"), json={"sql": "SELECT 1 FROM hris_access_logs", "stream_type": "metrics"})
    assert r.status_code == 403


def test_preview_from_question(client, llm):
    llm.planner = [SLOWEST_PLAN]
    r = client.post("/api/v1/query/preview", headers=auth("hris"), json={"question": "slowest endpoints?"})
    assert r.status_code == 200, r.text
    assert '"hris_access_logs"' in r.json()["sql"]


def test_streams_and_me(client):
    me = client.get("/api/v1/me", headers=auth("hris")).json()
    assert me == {"user_id": "bob", "groups": ["hris-team"], "is_admin": False, "organizations": ["default"]}
    streams = client.get("/api/v1/streams", headers=auth("hris")).json()["streams"]
    assert streams == [{"telemetry_type": "logs", "stream": "hris_access_logs"}]


def test_sse_stream(client, llm):
    llm.planner = [SLOWEST_PLAN]
    llm.analyst = [ANALYSIS]
    with client.stream("POST", "/api/v1/chat/stream", headers=auth("hris"),
                       json={"message": "slowest endpoints"}) as r:
        assert r.status_code == 200
        text = "".join(r.iter_text())
    events = [line.split(": ", 1)[1] for line in text.splitlines() if line.startswith("event: ")]
    assert events[0] == "status" and "query" in events and events[-1] == "final"
    final = json.loads(text.strip().split("data: ")[-1])
    assert final["status"] == "completed"


def test_rate_limit(make_client, llm):
    client = make_client(rate_limit={"per_user_per_minute": 1})
    llm.planner = [SLOWEST_PLAN]
    llm.analyst = [ANALYSIS]
    assert ask(client).status_code == 200
    r = ask(client)
    assert r.status_code == 429 and "Retry-After" in r.headers


def test_security_headers(client):
    r = client.get("/health/live")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors" in r.headers["Content-Security-Policy"]

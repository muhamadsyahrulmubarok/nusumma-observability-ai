"""Auth mode ``openobserve``: the user's OpenObserve session is verified by OpenObserve."""

import base64
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import AuthorizationSettings
from app.main import create_app
from app.security.authorization import Authorizer
from tests.conftest import ANALYSIS, SLOWEST_PLAN, make_settings

CSRF = {"X-Nusumma-Client": "openobserve-web"}


def session_cookie(email: str, password: str = "pw") -> str:
    access = "Basic " + base64.b64encode(f"{email}:{password}".encode()).decode()
    return base64.b64encode(json.dumps({"access_token": access, "refresh_token": ""}).encode()).decode()


GOOD = session_cookie("Bob@Bank.co.id")
MEMBERSHIPS = {GOOD: ["default"]}


@pytest.fixture
def oo_client(tmp_path, oo, llm):
    whoami_calls = []
    base = oo.handler

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/organizations":
            whoami_calls.append(request)
            cookie = request.headers.get("cookie", "")
            token = cookie.split("auth_tokens=", 1)[1].split(";")[0] if "auth_tokens=" in cookie else ""
            if token not in MEMBERSHIPS:
                return httpx.Response(401, json={"message": "Unauthorized"})
            email = "bob@bank.co.id"
            return httpx.Response(
                200,
                json={"data": [{"identifier": o, "name": o, "user_email": email, "UserObj": {"email": email}}
                               for o in MEMBERSHIPS[token]]},
                headers={"set-cookie": "leak=1; Path=/"},
            )
        return base(request)

    settings = make_settings(
        tmp_path,
        auth={"mode": "openobserve", "openobserve": {"default_groups": ["oo-users"]}},
        authorization={"groups": {
            "oo-users": {"organizations": {"*": {"streams": ["hris_*"], "stream_types": ["logs"]}}},
        }},
    )
    app = create_app(settings, openobserve_transport=httpx.MockTransport(handler), llm_providers={"fake": llm})
    with TestClient(app) as client:
        client.whoami_calls = whoami_calls
        yield client


def test_verified_session_gets_identity_and_orgs(oo_client):
    oo_client.cookies.set("auth_tokens", GOOD)
    me = oo_client.get("/api/v1/me").json()
    assert me["user_id"] == "bob@bank.co.id"
    assert me["organizations"] == ["default"]
    sent = oo_client.whoami_calls[0]
    assert sent.headers["cookie"] == f"auth_tokens={GOOD}"
    assert "authorization" not in sent.headers  # service identity is NOT attached


def test_only_session_cookies_are_forwarded(oo_client):
    oo_client.cookies.set("auth_tokens", GOOD)
    oo_client.cookies.set("unrelated", "secret-value")
    oo_client.get("/api/v1/me")
    assert "unrelated" not in oo_client.whoami_calls[0].headers["cookie"]


def test_invalid_or_missing_session_rejected(oo_client):
    assert oo_client.get("/api/v1/me").status_code == 401
    oo_client.cookies.set("auth_tokens", session_cookie("eve@x"))
    assert oo_client.get("/api/v1/me").status_code == 401


def test_session_verification_is_cached(oo_client):
    oo_client.cookies.set("auth_tokens", GOOD)
    for _ in range(3):
        assert oo_client.get("/api/v1/me").status_code == 200
    assert len(oo_client.whoami_calls) == 1


def test_post_requires_csrf_header(oo_client, llm):
    oo_client.cookies.set("auth_tokens", GOOD)
    r = oo_client.post("/api/v1/chat", json={"message": "hi"})
    assert r.status_code == 401 and "X-Nusumma-Client" in r.json()["detail"]
    llm.planner = [SLOWEST_PLAN]
    llm.analyst = [ANALYSIS]
    r = oo_client.post("/api/v1/chat", json={"message": "slowest?"}, headers=CSRF)
    assert r.status_code == 200 and r.json()["status"] == "completed"


def test_org_outside_membership_is_forbidden(oo_client):
    oo_client.cookies.set("auth_tokens", GOOD)
    r = oo_client.post("/api/v1/chat", json={"message": "x", "context": {"organization": "other"}}, headers=CSRF)
    assert r.status_code == 403


def test_user_cookies_never_reach_service_calls(oo_client, oo, llm):
    oo_client.cookies.set("auth_tokens", GOOD)
    llm.planner = [SLOWEST_PLAN]
    llm.analyst = [ANALYSIS]
    oo_client.post("/api/v1/chat", json={"message": "slowest?"}, headers=CSRF)
    assert oo.searches and oo.searches[0]["auth"].startswith("Basic ")
    container = oo_client.app.state.container
    assert dict(container.openobserve._client.cookies) == {}  # noqa: SLF001


def test_wildcard_org_needs_verified_membership():
    authz = Authorizer(AuthorizationSettings.model_validate(
        {"groups": {"g": {"organizations": {"*": {"streams": ["*"]}, "fixed": {"streams": ["*"]}}}}}
    ))
    assert authz.principal_for("u", ["g"]).organizations == ["fixed"]
    assert authz.principal_for("u", ["g"], ("a", "b")).organizations == ["a", "b"]
    assert authz.principal_for("u", ["g"], ("fixed",)).organizations == ["fixed"]

"""Authentication of incoming requests.

Three modes are supported:

``token``
    ``Authorization: Bearer <token>``. Only SHA-256 digests of tokens are kept
    in configuration. Suitable for the pilot and for service-to-service calls.

``trusted_header``
    The reverse proxy (Apache with the organization's SSO/LDAP module)
    authenticates the user and forwards ``X-Remote-User`` / ``X-Remote-Groups``.
    A shared secret header proves the request came through the proxy; the
    backend port must never be reachable directly.

``openobserve``
    For the panel embedded in the OpenObserve UI. The browser sends the user's
    OpenObserve session cookie (same origin). The backend forwards only that
    cookie to OpenObserve's ``/api/organizations``; OpenObserve itself decides
    whether the session is valid and returns the user's email and organization
    memberships. Memberships restrict which organizations the policy may grant.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass

from fastapi import Request

from app.config import AuthSettings
from app.tools.openobserve_client import OpenObserveAuthError, OpenObserveClient

_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_CACHE_MAX = 10_000


class AuthenticationError(Exception):
    """The request could not be authenticated."""


@dataclass(frozen=True)
class Identity:
    user_id: str
    groups: tuple[str, ...]
    # When set, the user may only act in these organizations (verified by OpenObserve).
    organizations: tuple[str, ...] | None = None


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Authenticator:
    def __init__(self, settings: AuthSettings, openobserve: OpenObserveClient | None = None) -> None:
        self._settings = settings
        self._openobserve = openobserve
        self._cache: dict[str, tuple[float, Identity]] = {}
        if settings.mode == "trusted_header" and len(settings.trusted_header.shared_secret) < 16:
            raise ValueError(
                "auth.trusted_header.shared_secret must be set (>= 16 chars) in trusted_header mode"
            )
        if settings.mode == "openobserve" and openobserve is None:
            raise ValueError("openobserve auth mode needs an OpenObserve client")

    async def authenticate(self, request: Request) -> Identity:
        if self._settings.mode == "token":
            return self._from_token(request)
        if self._settings.mode == "trusted_header":
            return self._from_trusted_header(request)
        return await self._from_openobserve(request)

    def _from_token(self, request: Request) -> Identity:
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise AuthenticationError("Missing bearer token.")
        digest = hash_token(token.strip())
        match: Identity | None = None
        # Compare against every entry to keep timing independent of position.
        for user in self._settings.tokens:
            if hmac.compare_digest(digest, user.token_sha256.lower()):
                match = Identity(user.user_id, tuple(user.groups))
        if match is None:
            raise AuthenticationError("Invalid token.")
        return match

    def _from_trusted_header(self, request: Request) -> Identity:
        cfg = self._settings.trusted_header
        secret = request.headers.get(cfg.secret_header, "")
        if not hmac.compare_digest(secret.encode(), cfg.shared_secret.encode()):
            raise AuthenticationError("Request did not come through the trusted proxy.")
        user = request.headers.get(cfg.user_header, "").strip()
        if not user:
            raise AuthenticationError("No authenticated user forwarded by the proxy.")
        groups = tuple(
            g.strip() for g in request.headers.get(cfg.groups_header, "").split(",") if g.strip()
        )
        return Identity(user, groups)

    async def _from_openobserve(self, request: Request) -> Identity:
        cfg = self._settings.openobserve
        if request.method.upper() not in _SAFE_METHODS and not request.headers.get(cfg.csrf_header):
            raise AuthenticationError(f"Missing {cfg.csrf_header} header.")

        cookie_header = "; ".join(
            f"{name}={request.cookies[name]}" for name in cfg.cookie_names if request.cookies.get(name)
        )
        authorization = request.headers.get("authorization", "") if cfg.accept_authorization_header else ""
        if not authorization.lower().startswith("basic "):
            authorization = ""
        if not cookie_header and not authorization:
            raise AuthenticationError("Not signed in to OpenObserve.")

        key = hash_token(f"{cookie_header}\n{authorization}")
        now = time.monotonic()
        cached = self._cache.get(key)
        if cached and cached[0] > now:
            return cached[1]

        assert self._openobserve is not None
        try:
            session = await self._openobserve.whoami(cookie_header or None, authorization or None)
        except OpenObserveAuthError as e:
            self._cache.pop(key, None)
            raise AuthenticationError(str(e)) from e
        identity = Identity(session.email, tuple(cfg.default_groups), session.organizations)

        if len(self._cache) >= _CACHE_MAX:
            self._cache = {k: v for k, v in self._cache.items() if v[0] > now}
            if len(self._cache) >= _CACHE_MAX:
                self._cache.clear()
        self._cache[key] = (now + cfg.cache_ttl_seconds, identity)
        return identity

"""Authentication of incoming requests.

Two modes are supported:

``token``
    ``Authorization: Bearer <token>``. Only SHA-256 digests of tokens are kept
    in configuration. Suitable for the pilot and for service-to-service calls.

``trusted_header``
    The reverse proxy (Apache with the organization's SSO/LDAP module)
    authenticates the user and forwards ``X-Remote-User`` / ``X-Remote-Groups``.
    A shared secret header proves the request came through the proxy; the
    backend port must never be reachable directly.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from fastapi import Request

from app.config import AuthSettings


class AuthenticationError(Exception):
    """The request could not be authenticated."""


@dataclass(frozen=True)
class Identity:
    user_id: str
    groups: tuple[str, ...]


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Authenticator:
    def __init__(self, settings: AuthSettings) -> None:
        self._settings = settings
        if settings.mode == "trusted_header" and len(settings.trusted_header.shared_secret) < 16:
            raise ValueError(
                "auth.trusted_header.shared_secret must be set (>= 16 chars) in trusted_header mode"
            )

    def authenticate(self, request: Request) -> Identity:
        if self._settings.mode == "token":
            return self._from_token(request)
        return self._from_trusted_header(request)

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

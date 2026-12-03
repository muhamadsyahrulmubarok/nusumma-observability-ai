"""Server-side authorization: which organizations and streams a user may query.

Access is derived only from configuration and the authenticated identity,
never from client-supplied organization, role or user id fields.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from app.config import AuthorizationSettings


class AuthorizationError(Exception):
    """The principal is not allowed to perform the requested action."""


@dataclass(frozen=True)
class Grant:
    patterns: tuple[str, ...]
    stream_types: frozenset[str]


@dataclass(frozen=True)
class Principal:
    user_id: str
    groups: tuple[str, ...]
    is_admin: bool = False
    grants: dict[str, tuple[Grant, ...]] = field(default_factory=dict)

    @property
    def organizations(self) -> list[str]:
        return sorted(self.grants)


class Authorizer:
    def __init__(self, settings: AuthorizationSettings) -> None:
        self._settings = settings

    def principal_for(
        self,
        user_id: str,
        groups: list[str] | tuple[str, ...],
        organizations: tuple[str, ...] | list[str] | None = None,
    ) -> Principal:
        all_groups = list(dict.fromkeys([*groups, *self._settings.users.get(user_id, [])]))
        is_admin = False
        grants: dict[str, list[Grant]] = {}
        for group in all_groups:
            policy = self._settings.groups.get(group)
            if policy is None:
                continue  # unknown groups grant nothing
            is_admin = is_admin or policy.admin
            for org_key, grant in policy.organizations.items():
                if not grant.streams or not grant.stream_types:
                    continue
                if org_key == "*":
                    # Only meaningful with verified membership (openobserve auth mode).
                    targets = list(organizations or ())
                elif organizations is not None and org_key not in organizations:
                    continue  # outside the user's verified organization membership
                else:
                    targets = [org_key]
                for org in targets:
                    grants.setdefault(org, []).append(
                        Grant(tuple(grant.streams), frozenset(grant.stream_types))
                    )
        return Principal(
            user_id=user_id,
            groups=tuple(all_groups),
            is_admin=is_admin,
            grants={org: tuple(g) for org, g in grants.items()},
        )

    @staticmethod
    def resolve_organization(principal: Principal, requested: str | None) -> str:
        orgs = principal.organizations
        if not orgs:
            raise AuthorizationError("You are not authorized to query any organization.")
        if requested:
            if requested not in principal.grants:
                raise AuthorizationError(f"You are not authorized for organization '{requested}'.")
            return requested
        return orgs[0]

    @staticmethod
    def can_access_stream(principal: Principal, org: str, stream_type: str, stream: str) -> bool:
        for grant in principal.grants.get(org, ()):
            if stream_type in grant.stream_types and any(
                fnmatchcase(stream, p) for p in grant.patterns
            ):
                return True
        return False

    @staticmethod
    def allowed_stream_types(principal: Principal, org: str) -> set[str]:
        types: set[str] = set()
        for grant in principal.grants.get(org, ()):
            types |= grant.stream_types
        return types

    def require_admin(self, principal: Principal) -> None:
        if not principal.is_admin:
            raise AuthorizationError("Administrator privileges are required.")

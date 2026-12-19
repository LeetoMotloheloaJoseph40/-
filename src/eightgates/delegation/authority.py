"""
DelegationAuthority: the trust root for agent-to-agent delegation.

It (1) knows which agent identities exist, (2) signs and verifies grants with an
HMAC key, and (3) tracks revocations. Agents that should be able to delegate to or
accept delegation from one another must share one authority instance.

`issue()` is a trust-root primitive: it signs whatever it is asked to and performs NO
policy checks. All checks live in DelegationGate, and SecureAgent only ever reaches
`issue()` through it. Anyone holding the authority object itself can mint grants, so
treat it like a signing key. Not provided here: key rotation, persistence, or
distribution across processes.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import secrets
import uuid
from collections.abc import Callable, Sequence

from eightgates.core.models import AgentIdentity
from eightgates.delegation.grant import DelegationGrant

Clock = Callable[[], _dt.datetime]


def _utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


class DelegationAuthority:
    def __init__(self, secret: bytes | None = None, clock: Clock | None = None):
        self._secret = secret or secrets.token_bytes(32)
        self._clock: Clock = clock or _utcnow
        self._identities: dict[str, AgentIdentity] = {}
        self._revoked: set[str] = set()

    def now(self) -> _dt.datetime:
        return self._clock()

    # -- identities -------------------------------------------------------------
    def register(self, identity: AgentIdentity) -> None:
        existing = self._identities.get(identity.id)
        if existing is not None and existing != identity:
            # Refuse to let a second agent take over an id that is already registered.
            raise ValueError(f"Agent id '{identity.id}' is already registered with a different identity.")
        self._identities[identity.id] = identity

    def identity(self, agent_id: str) -> AgentIdentity | None:
        return self._identities.get(agent_id)

    # -- signing ----------------------------------------------------------------
    def _sign(self, payload: bytes) -> str:
        return hmac.new(self._secret, payload, hashlib.sha256).hexdigest()

    def issue(
        self,
        *,
        delegator: str,
        delegate: str,
        permissions: Sequence[str],
        origin_trace_id: str,
        ttl_seconds: int,
        max_depth: int,
        parent: DelegationGrant | None = None,
    ) -> DelegationGrant:
        grant_id = uuid.uuid4().hex
        expires_at = self.now() + _dt.timedelta(seconds=ttl_seconds)
        if parent is not None:
            expires_at = min(expires_at, parent.expires_at)  # a child never outlives its parent
        unsigned = DelegationGrant(
            id=grant_id,
            origin_trace_id=parent.origin_trace_id if parent else origin_trace_id,
            delegator=delegator,
            delegate=delegate,
            permissions=tuple(sorted(set(permissions))),
            chain=((parent.chain if parent else (delegator,)) + (delegate,)),
            lineage=((parent.lineage if parent else ()) + (grant_id,)),
            max_depth=parent.max_depth if parent else max_depth,
            expires_at=expires_at,
            signature="",
        )
        return unsigned.model_copy(update={"signature": self._sign(unsigned.signing_payload())})

    def signature_valid(self, grant: DelegationGrant) -> bool:
        return hmac.compare_digest(grant.signature, self._sign(grant.signing_payload()))

    # -- revocation -------------------------------------------------------------
    def revoke(self, grant_id: str) -> None:
        """Revoke a grant. Every grant derived from it (re-delegations) dies with it."""
        self._revoked.add(grant_id)

    def is_revoked(self, grant: DelegationGrant) -> bool:
        return any(gid in self._revoked for gid in grant.lineage)

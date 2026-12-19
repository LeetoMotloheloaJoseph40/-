"""
DelegationGrant: a signed, scoped, expiring statement of delegated authority.

A grant says "agent `delegator` lets agent `delegate` act on its behalf for exactly
these permissions, until `expires_at`". It is a capability: possessing a valid grant
is what lets the delegate exceed nothing (the delegate is still bound by its own
policy) but act within the delegator's authority. Grants are signed by the
DelegationAuthority, so a delegate cannot widen one or forge one.
"""

from __future__ import annotations

import datetime as _dt
import json

from pydantic import BaseModel, ConfigDict


class DelegationGrant(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    origin_trace_id: str  # shared by every audit event in the delegation chain
    delegator: str
    delegate: str
    permissions: tuple[str, ...]
    chain: tuple[str, ...]  # agent ids, root delegator first, this delegate last
    lineage: tuple[str, ...]  # grant ids, root grant first, this grant last
    max_depth: int  # inherited from the ROOT delegator's policy; re-delegation can't exceed it
    expires_at: _dt.datetime
    signature: str

    @property
    def depth(self) -> int:
        return len(self.chain) - 1

    def signing_payload(self) -> bytes:
        """Canonical bytes covered by the signature: every field except the signature itself."""
        return json.dumps(
            {
                "id": self.id,
                "origin_trace_id": self.origin_trace_id,
                "delegator": self.delegator,
                "delegate": self.delegate,
                "permissions": list(self.permissions),
                "chain": list(self.chain),
                "lineage": list(self.lineage),
                "max_depth": self.max_depth,
                "expires_at": self.expires_at.isoformat(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()

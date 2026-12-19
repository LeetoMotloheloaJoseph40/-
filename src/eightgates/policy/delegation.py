"""
Delegation policy: who an agent may hand work to, and how far that can go.

Deliberately absent: an `allow_privilege_escalation` switch. Delegation can only
ever ATTENUATE authority (a delegate never receives more than its delegator
holds), so there is nothing to configure — see gates/delegation.py.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from eightgates.core.models import TrustLevel


class DelegationPolicy(BaseModel):
    # Exact agent ids. No wildcards, by design: delegation is opt-in per delegate.
    allowed_agents: list[str] = Field(default_factory=list)
    # Longest delegation chain this policy permits (A->B is depth 1, A->B->C is depth 2).
    max_depth: int = Field(default=1, ge=1)
    # A delegate whose registered trust level is below this is refused.
    min_delegate_trust: TrustLevel = TrustLevel.PARTIALLY_TRUSTED
    # Lifetime of grants issued under this policy.
    ttl_seconds: int = Field(default=900, gt=0)

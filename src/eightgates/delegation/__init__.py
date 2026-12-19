"""Agent-to-agent delegation: signed, attenuating, expiring, revocable grants."""

from eightgates.delegation.authority import DelegationAuthority
from eightgates.delegation.grant import DelegationGrant

__all__ = ["DelegationAuthority", "DelegationGrant"]

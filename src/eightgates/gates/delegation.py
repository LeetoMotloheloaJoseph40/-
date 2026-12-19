"""
Delegation Gate — agent-to-agent authority (Stage 5).

This is an extension of Gate 4 (Permission), not a ninth gate: it answers "is this
agent authorized to act with ANOTHER agent's authority?". Three checkpoints:

issue()        Before a grant exists. Is the delegator allowed to delegate to this
               delegate (explicit allow-list)? Is the delegate a known identity with
               enough trust? Is the chain within depth limits and free of cycles? Is
               every requested permission one the delegator actually holds (and, for
               re-delegation, one it was itself granted)? Anything else is a
               privilege-escalation attempt and is denied.
verify()       Whenever a delegate acts. Valid signature, presented by the agent it
               was issued to, not expired, not revoked (including via a parent).
check_scope()  On every tool call made under a grant. The tool's permission must be in
               the grant. The delegate's OWN policy is checked separately by the Tool
               Gate, so effective authority is the INTERSECTION of the two — this is
               what prevents a privileged agent being used as a confused deputy by a
               less privileged one.

Everything fails closed. Known limits (see SECURITY.md): grants are bearer
capabilities within one process, there is no key rotation, and what a delegate does
INSIDE the granted permissions is still only governed by the other gates.
"""

from __future__ import annotations

from collections.abc import Sequence

from eightgates.core.decisions import DecisionType, SecurityDecision
from eightgates.core.models import AgentIdentity, RiskLevel, SecurityContext
from eightgates.delegation.authority import DelegationAuthority
from eightgates.delegation.grant import DelegationGrant
from eightgates.gates.base import Gate
from eightgates.policy.delegation import DelegationPolicy
from eightgates.policy.policy import Policy
from eightgates.security.trust import trust_at_least
from eightgates.tools.tool import Tool


class DelegationGate(Gate):
    name = "delegation"

    def __init__(self, authority: DelegationAuthority, policy: DelegationPolicy | None = None):
        self.authority = authority
        self.policy = policy

    def _decision(
        self,
        context: SecurityContext,
        decision: DecisionType,
        reason: str,
        risk: RiskLevel,
        resource: str | None = None,
    ) -> SecurityDecision:
        return SecurityDecision(
            trace_id=context.trace_id,
            gate=self.name,
            agent_id=context.agent.id,
            action=context.action,
            resource=resource,
            decision=decision,
            reason=reason,
            risk_level=risk,
        )

    def _deny(
        self, context: SecurityContext, reason: str, risk: RiskLevel = RiskLevel.HIGH,
        resource: str | None = None,
    ) -> SecurityDecision:
        return self._decision(context, DecisionType.DENY, reason, risk, resource)

    # ------------------------------------------------------------------ verify

    def verify(self, context: SecurityContext, grant: DelegationGrant) -> SecurityDecision:
        """Is `grant` valid, and is context.agent the agent it was issued to?"""
        if not self.authority.signature_valid(grant):
            return self._deny(
                context, "Delegation grant failed signature verification (forged or altered).",
                RiskLevel.CRITICAL,
            )
        if grant.delegate != context.agent.id:
            return self._deny(
                context,
                f"Delegation grant was issued to '{grant.delegate}', not to this agent "
                f"(grant theft or misuse).",
                RiskLevel.CRITICAL,
            )
        if self.authority.is_revoked(grant):
            return self._deny(context, "Delegation grant (or a grant it derives from) was revoked.")
        if self.authority.now() >= grant.expires_at:
            return self._deny(context, "Delegation grant has expired.", RiskLevel.MEDIUM)
        if (
            len(grant.chain) < 2
            or grant.chain[-1] != grant.delegate
            or len(grant.lineage) != len(grant.chain) - 1
            or grant.depth > grant.max_depth
        ):
            return self._deny(context, "Delegation grant is structurally invalid.", RiskLevel.CRITICAL)
        return self._decision(
            context, DecisionType.ALLOW,
            f"Delegation grant from '{grant.delegator}' verified (chain: {' -> '.join(grant.chain)}).",
            RiskLevel.LOW,
        )

    # ------------------------------------------------------------------- scope

    def check_scope(
        self, context: SecurityContext, grant: DelegationGrant, tool: Tool
    ) -> SecurityDecision:
        """The tool's permission must lie inside the grant, however permissive the delegate's own policy."""
        permission = tool.capability.permission
        if permission not in grant.permissions:
            return self._deny(
                context,
                f"Tool '{tool.name}' needs '{permission}', which is outside the authority "
                f"delegated by '{grant.delegator}' (the delegate's own policy cannot widen it).",
                RiskLevel.HIGH,
                resource=tool.name,
            )
        return self._decision(
            context, DecisionType.ALLOW,
            f"'{permission}' is within the authority delegated by '{grant.delegator}'.",
            RiskLevel.LOW, resource=tool.name,
        )

    # ------------------------------------------------------------------- issue

    def issue(
        self,
        context: SecurityContext,
        *,
        delegate: AgentIdentity,
        permissions: Sequence[str],
        delegator_policy: Policy,
        parent: DelegationGrant | None = None,
    ) -> tuple[SecurityDecision, DelegationGrant | None]:
        """context.agent is the delegator. Returns (decision, grant); grant is None unless ALLOW."""
        resource = delegate.id

        def deny(reason: str, risk: RiskLevel = RiskLevel.HIGH) -> tuple[SecurityDecision, None]:
            return self._deny(context, reason, risk, resource), None

        policy = self.policy
        if policy is None:
            return deny("No delegation policy configured for this agent; delegation is denied by default.")
        if delegate.id == context.agent.id:
            return deny("An agent cannot delegate to itself.", RiskLevel.MEDIUM)
        if delegate.id not in policy.allowed_agents:
            return deny(f"'{delegate.id}' is not in this agent's list of permitted delegates.")

        registered = self.authority.identity(delegate.id)
        if registered is None:
            return deny(f"'{delegate.id}' is not a registered agent identity.")
        if registered.owner != delegate.owner or registered.role != delegate.role:
            return deny("Delegate's identity does not match its registration (impersonation).",
                        RiskLevel.CRITICAL)
        if not trust_at_least(registered.trust_level, policy.min_delegate_trust):
            return deny(
                f"Delegate '{delegate.id}' is {registered.trust_level.value}; delegation requires "
                f"at least {policy.min_delegate_trust.value}."
            )

        if parent is not None:
            parent_check = self.verify(context, parent)  # the delegator must really hold it
            if not parent_check.is_allowed:
                return deny(f"Cannot re-delegate: {parent_check.reason}", RiskLevel.CRITICAL)
        ancestors = parent.chain if parent else (context.agent.id,)
        if delegate.id in ancestors:
            return deny("Delegation would create a cycle in the delegation chain.")

        depth = (parent.depth + 1) if parent else 1
        cap = min(policy.max_depth, parent.max_depth) if parent else policy.max_depth
        if depth > cap:
            return deny(f"Delegation depth {depth} exceeds the maximum of {cap}.", RiskLevel.MEDIUM)

        requested = sorted(set(permissions))
        if not requested:
            return deny("No permissions were requested for delegation.", RiskLevel.LOW)
        escalating = [
            p for p in requested
            if not delegator_policy.permits(p) or (parent is not None and p not in parent.permissions)
        ]
        if escalating:
            return deny(
                f"Privilege escalation: '{context.agent.id}' cannot delegate "
                f"{', '.join(escalating)} (not held by the delegator, or not within its own grant).",
                RiskLevel.CRITICAL,
            )

        grant = self.authority.issue(
            delegator=context.agent.id,
            delegate=delegate.id,
            permissions=requested,
            origin_trace_id=context.trace_id,
            ttl_seconds=policy.ttl_seconds,
            max_depth=policy.max_depth,
            parent=parent,
        )
        decision = self._decision(
            context, DecisionType.ALLOW,
            f"Delegated {', '.join(grant.permissions)} to '{delegate.id}' "
            f"(depth {grant.depth}, expires {grant.expires_at.isoformat()}).",
            RiskLevel.LOW, resource,
        )
        return decision, grant

    def evaluate(self, context: SecurityContext, **evidence: object) -> SecurityDecision:
        """Gate-interface entry point: verify a grant. Evidence: grant (DelegationGrant)."""
        grant = evidence.get("grant")
        if not isinstance(grant, DelegationGrant):
            return self._deny(context, "No delegation grant supplied.")
        return self.verify(context, grant)

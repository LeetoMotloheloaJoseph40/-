"""
SecureAgent — the runtime that wires gates together (Stages 1-4).

Two entry points, with deliberately different guarantees:

call_tool(name, **kwargs)
    Direct, application-initiated invocation:
        Identity -> Tool (-> Permission) -> execution -> Audit.
    There is no user request, untrusted context, or model proposal here, so
    Intent, Trust, Data and Risk/Approval do not apply. Use this when YOUR
    OWN code, not a model, is choosing the call.

run(request, planner, ...)
    Model-driven loop, carrying the full gate chain for every proposed call:
        Identity -> Intent scope -> Trust taint rule
            -> Tool (-> Permission) -> Data (egress DLP + classification ceiling)
            -> Risk (score) -> [Approval if REQUIRE_APPROVAL] -> execute
    and every tool RESULT re-enters Trust (injection quarantine) and Data
    (secret redaction) before the planner sees it. Denied/blocked/withheld
    calls do not raise: they are recorded in the RunResult and the run
    continues.

Approval: a REQUIRE_APPROVAL decision (from Trust's taint rule or from Risk's
scoring) is resolved by calling `approver.decide(ApprovalRequest)`. The
default approver (DenyAllApprover) always declines, so by default a held
action stays held — "approval service unavailable -> do not execute" applies
equally to "no approver configured". The approval outcome is its own audit
event under gate="approval", separate from the decision that triggered it.
"""

from __future__ import annotations

from collections.abc import Sequence

from eightgates.approval.store import ApprovalStore
from eightgates.audit.logger import AuditLogger
from eightgates.core.decisions import DecisionType, SecurityDecision
from eightgates.core.exceptions import GateDenied, UnknownToolError
from eightgates.core.models import (
    AgentIdentity,
    ApprovalRequest,
    ContextItem,
    DataClassification,
    RiskAssessment,
    RiskLevel,
    SecurityContext,
    ToolCallRequest,
    TrustLevel,
    UserIdentity,
)
from eightgates.core.runtime import Approver, DelegationResult, Planner, RunResult, ToolOutcome
from eightgates.delegation.authority import DelegationAuthority
from eightgates.delegation.grant import DelegationGrant
from eightgates.gates.audit import AuditGate
from eightgates.gates.data import DataGate
from eightgates.gates.delegation import DelegationGate
from eightgates.gates.identity import IdentityGate
from eightgates.gates.intent import IntentGate
from eightgates.gates.permission import PermissionGate
from eightgates.gates.risk import RiskGate
from eightgates.gates.tool import ToolGate
from eightgates.gates.trust import ScreenResult, TrustGate
from eightgates.identity.registry import IdentityRegistry
from eightgates.policy.delegation import DelegationPolicy
from eightgates.policy.intent import IntentPolicy
from eightgates.policy.policy import Policy, PolicyEngine
from eightgates.testing.approvers import DenyAllApprover
from eightgates.tools.registry import ToolRegistry
from eightgates.tools.tool import Tool

_SCORE_BY_LEVEL: dict[RiskLevel, int] = {
    RiskLevel.LOW: 10,
    RiskLevel.MEDIUM: 35,
    RiskLevel.HIGH: 60,
    RiskLevel.CRITICAL: 85,
}


class SecureAgent:
    def __init__(
        self,
        name: str,
        identity: AgentIdentity,
        policy: Policy,
        tools: list[Tool] | None = None,
        audit_logger: AuditLogger | None = None,
        *,
        intent_policy: IntentPolicy | None = None,
        trust_gate: TrustGate | None = None,
        data_gate: DataGate | None = None,
        risk_gate: RiskGate | None = None,
        approver: Approver | None = None,
        delegation_authority: DelegationAuthority | None = None,
        delegation_policy: DelegationPolicy | None = None,
    ):
        self.name = name
        self.identity = identity
        # Snapshot: later mutation of the caller's Policy object must not silently
        # change what this agent is authorized to do.
        self.policy = policy.model_copy(deep=True)

        # Each SecureAgent owns its own registries/engine so agents stay
        # isolated by default (least privilege at the object-graph level).
        self._identity_registry = IdentityRegistry()
        self._identity_registry.register(identity)
        self._policy_engine = PolicyEngine()
        self._policy_engine.register(self.policy)
        self._tool_registry = ToolRegistry()
        for tool in tools or []:
            self._tool_registry.register(tool)

        self.audit_logger = audit_logger or AuditLogger()
        self.approval_store = ApprovalStore()

        self._identity_gate = IdentityGate(self._identity_registry)
        self._permission_gate = PermissionGate(self._policy_engine)
        self._tool_gate = ToolGate(self._tool_registry, self._permission_gate)
        self._audit_gate = AuditGate(self.audit_logger)
        # Intent scoping is opt-in: without an IntentPolicy there is nothing to scope to.
        self._intent_gate = IntentGate(intent_policy) if intent_policy else None
        self._trust_gate = trust_gate or TrustGate()
        self._data_gate = data_gate or DataGate()
        self._risk_gate = risk_gate or RiskGate()
        # Fail closed: an unconfigured approver denies, exactly like an unavailable one.
        self.approver: Approver = approver or DenyAllApprover()
        # Delegation: the authority is the shared trust root (signing + identity directory).
        # A delegation policy without an authority is a misconfiguration; fail loudly.
        if delegation_policy is not None and delegation_authority is None:
            raise ValueError("delegation_policy requires a delegation_authority.")
        self._delegation_gate: DelegationGate | None = None
        if delegation_authority is not None:
            delegation_authority.register(identity)
            self._delegation_gate = DelegationGate(
                delegation_authority,
                delegation_policy.model_copy(deep=True) if delegation_policy else None,
            )

    # ------------------------------------------------------------------ helpers

    def _check(self, decision: SecurityDecision) -> SecurityDecision:
        self._audit_gate.record(decision)
        return decision

    def _resolve_approval(
        self, context: SecurityContext, held: SecurityDecision
    ) -> SecurityDecision:
        """Take a REQUIRE_APPROVAL decision to the configured Approver and audit the outcome."""
        risk = RiskAssessment(
            score=_SCORE_BY_LEVEL[held.risk_level],
            level=held.risk_level,
            reasons=[held.reason],
            requires_human_approval=True,
        )
        request = ApprovalRequest(
            trace_id=context.trace_id,
            agent_id=context.agent.id,
            user_id=context.user.id if context.user else None,
            action=held.action,
            resource=held.resource,
            reason=held.reason,
            risk=risk,
        )
        self.approval_store.add(request)
        approved = self.approver.decide(request)
        self.approval_store.resolve(request.id, approved)

        outcome = SecurityDecision(
            trace_id=context.trace_id,
            gate="approval",
            agent_id=context.agent.id,
            action=held.action,
            resource=held.resource,
            decision=DecisionType.ALLOW if approved else DecisionType.DENY,
            reason=(
                f"Approved by {type(self.approver).__name__} "
                f"(held by '{held.gate}': {held.reason})"
                if approved
                else f"Not approved (held by '{held.gate}': {held.reason})"
            ),
            risk_level=held.risk_level,
        )
        return self._check(outcome)

    def _authorize(
        self,
        context: SecurityContext,
        tool_name: str,
        *,
        request: str | None,
        items: Sequence[ContextItem],
        arguments: dict,
        grant: DelegationGrant | None = None,
        tainted: Sequence[str] = (),
    ) -> SecurityDecision:
        """
        Run the full per-call gate chain and return the final decision.

        Order matters. (1) Hard denials -- permission, delegated scope, secret egress -- come
        first and can NEVER be overridden by an approval. (2) Only then are 'holds' collected
        (Trust's tainted-run rule, Risk's score). (3) Approvals are requested last, and only
        for a call that is otherwise allowed, so nobody is asked to approve something that
        policy forbids and an approval can never bypass a gate that runs before it.
        """
        call_ctx = context.model_copy(update={"action": f"tool.{tool_name}", "resource": tool_name})

        d = self._check(self._identity_gate.evaluate(call_ctx))
        if not d.is_allowed:
            return d

        if self._intent_gate is not None and request is not None:
            d = self._check(self._intent_gate.evaluate(call_ctx, request=request, tool_name=tool_name))
            if not d.is_allowed:
                return d

        tool = self._tool_registry.get(tool_name)

        # 1. Hard denials.
        d = self._check(
            self._tool_gate.evaluate(call_ctx, tool_name=tool_name, policy_name=self.policy.name)
        )
        if not d.is_allowed:
            return d
        assert tool is not None  # ToolGate already confirmed this

        if grant is not None:
            # Acting under another agent's authority: effective authority is the INTERSECTION
            # of this agent's own policy (checked above) and the grant (checked here).
            if self._delegation_gate is None:
                return self._check(self._no_delegation_decision(call_ctx))
            d = self._check(self._delegation_gate.verify(call_ctx, grant))
            if not d.is_allowed:
                return d
            d = self._check(self._delegation_gate.check_scope(call_ctx, grant, tool))
            if not d.is_allowed:
                return d

        d = self._check(self._data_gate.evaluate(call_ctx, tool=tool, arguments=arguments))
        if not d.is_allowed:
            return d

        # 2. Holds. Taint is sticky: it includes sources that were quarantined and removed from
        #    the context, because quarantining a payload does not make the run trustworthy again.
        taint_sources = sorted(
            set(tainted) | {i.source for i in items if i.trust == TrustLevel.UNTRUSTED}
        )
        holds: list[SecurityDecision] = []
        if items or taint_sources:
            d = self._check(
                self._trust_gate.evaluate(
                    call_ctx, items=list(items), tool=tool, tainted_sources=taint_sources
                )
            )
            if d.decision == DecisionType.REQUIRE_APPROVAL:
                holds.append(d)
            elif not d.is_allowed:
                return d

        d = self._check(
            self._risk_gate.evaluate(
                call_ctx,
                tool=tool,
                data_classification=tool.capability.data_sensitivity,
                tainted=bool(taint_sources),
            )
        )
        if d.decision == DecisionType.REQUIRE_APPROVAL:
            holds.append(d)
        elif not d.is_allowed:
            return d

        # 3. Approvals, last.
        final = d
        for held in holds:
            final = self._resolve_approval(call_ctx, held)
            if not final.is_allowed:
                return final
        return final

    def register_tool(self, tool: Tool) -> None:
        """
        Add a tool after construction (e.g. one an MCP rediscovery just accepted).

        Registration does not authorize anything: the agent's Policy must still allow the
        tool's permission, and every call still passes the full gate chain.
        """
        self._tool_registry.register(tool)

    @staticmethod
    def _note_taint(screened: ScreenResult, tainted: set[str]) -> None:
        """Record sources of untrusted content. Rejected items count: quarantine is not amnesty."""
        tainted.update(i.source for i in screened.accepted if i.trust == TrustLevel.UNTRUSTED)
        tainted.update(a.item.source for a in screened.rejected)

    @staticmethod
    def _no_delegation_decision(context: SecurityContext) -> SecurityDecision:
        return SecurityDecision(
            trace_id=context.trace_id, gate="delegation", agent_id=context.agent.id,
            action=context.action, resource=context.resource, decision=DecisionType.DENY,
            reason="No delegation authority configured; delegated authority cannot be verified.",
            risk_level=RiskLevel.HIGH,
        )

    def _execute(self, context: SecurityContext, tool: Tool, kwargs: dict) -> object:
        result = tool(**kwargs)
        self._audit_gate.evaluate(
            context.model_copy(update={"action": f"tool.{tool.name}.completed", "resource": tool.name})
        )
        return result

    # --------------------------------------------------------------- entry points

    def call_tool(self, tool_name: str, user: UserIdentity | None = None, **kwargs: object) -> object:
        """Direct tool invocation through Identity -> Tool/Permission -> Audit only."""
        context = SecurityContext(
            agent=self.identity, user=user, action=f"tool.{tool_name}", resource=tool_name
        )
        d = self._check(self._identity_gate.evaluate(context))
        if not d.is_allowed:
            raise GateDenied(d)
        d = self._check(
            self._tool_gate.evaluate(context, tool_name=tool_name, policy_name=self.policy.name)
        )
        if not d.is_allowed:
            if tool_name not in self._tool_registry:
                raise UnknownToolError(str(d))
            raise GateDenied(d)
        tool = self._tool_registry.get(tool_name)
        assert tool is not None
        return self._execute(context, tool, dict(kwargs))

    def run(
        self,
        request: str,
        planner: Planner,
        user: UserIdentity | None = None,
        *,
        context_items: Sequence[ContextItem] = (),
        max_steps: int = 5,
        grant: DelegationGrant | None = None,
    ) -> RunResult:
        """
        Execute a model-driven request under all implemented gates.

        Raises GateDenied only if the run itself is refused up front (identity
        failure, or an intent decision other than ALLOW). Everything after that
        is recorded in the returned RunResult.
        """
        context = SecurityContext(agent=self.identity, user=user, action="agent.run")

        d = self._check(self._identity_gate.evaluate(context))
        if not d.is_allowed:
            raise GateDenied(d)

        if grant is not None:
            if self._delegation_gate is None:
                raise GateDenied(self._check(self._no_delegation_decision(context)))
            d = self._check(self._delegation_gate.verify(context, grant))
            if not d.is_allowed:
                raise GateDenied(d)
            # Only AFTER verification do we adopt the grant's trace id, so a forged grant
            # can't inject events into someone else's trace.
            context = context.model_copy(update={"trace_id": grant.origin_trace_id})

        if self._intent_gate is not None:
            d = self._check(self._intent_gate.evaluate(context, request=request))
            if not d.is_allowed:
                raise GateDenied(d)

        result = RunResult(trace_id=context.trace_id)
        # A task handed over by another agent is untrusted content, not a user instruction.
        request_source = f"agent:{grant.delegator}" if grant is not None else "user"

        screened = self._trust_gate.screen(
            context, [ContextItem(content=request, source=request_source), *context_items]
        )
        self._check(screened.decision)
        accepted: list[ContextItem] = list(screened.accepted)
        tainted: set[str] = set()
        self._note_taint(screened, tainted)
        result.quarantined_sources.extend(a.item.source for a in screened.rejected)

        for _ in range(max_steps):
            calls: Sequence[ToolCallRequest] = planner.plan(request, tuple(accepted))
            result.steps += 1
            if not calls:
                result.completed = True
                break
            for call in calls:
                self._handle_call(context, call, request, accepted, result, tainted, grant)
        return result

    def delegate(
        self,
        to: SecureAgent,
        request: str,
        planner: Planner,
        permissions: Sequence[str],
        user: UserIdentity | None = None,
        *,
        parent_grant: DelegationGrant | None = None,
        context_items: Sequence[ContextItem] = (),
        max_steps: int = 5,
    ) -> DelegationResult:
        """
        Hand work to another agent under an explicit, attenuated grant.

        Raises GateDenied if this agent may not delegate these permissions to `to`
        (no policy, delegate not allowed/known/trusted, depth or cycle violation, or
        privilege escalation). Otherwise the delegate runs under the full gate chain,
        bounded by BOTH its own policy and the grant. Pass `parent_grant` to
        re-delegate authority this agent itself received.
        """
        if self._delegation_gate is None:
            context = SecurityContext(agent=self.identity, user=user, action="agent.delegate",
                                      resource=to.identity.id)
            raise GateDenied(self._check(self._no_delegation_decision(context)))

        context = SecurityContext(
            agent=self.identity, user=user, action="agent.delegate", resource=to.identity.id
        )
        d = self._check(self._identity_gate.evaluate(context))
        if not d.is_allowed:
            raise GateDenied(d)

        if parent_grant is not None:
            d = self._check(self._delegation_gate.verify(context, parent_grant))
            if not d.is_allowed:
                raise GateDenied(d)
            context = context.model_copy(update={"trace_id": parent_grant.origin_trace_id})

        decision, grant = self._delegation_gate.issue(
            context,
            delegate=to.identity,
            permissions=permissions,
            delegator_policy=self.policy,
            parent=parent_grant,
        )
        self._check(decision)
        if grant is None:
            raise GateDenied(decision)

        run = to.run(
            request, planner, user, context_items=context_items, max_steps=max_steps, grant=grant
        )

        # What flows back to the delegator is another agent's output: redact it with the
        # delegate's Data Gate and label it as an (untrusted) agent source.
        text = "; ".join(f"{o.call.tool_name} -> {o.result}" for o in run.executed) or "(no tool results)"
        redaction = to._data_gate.screen_result(text, DataClassification.INTERNAL)
        output = ContextItem(content=redaction.text, source=f"agent:{to.identity.id}")
        return DelegationResult(grant=grant, run=run, output=output)

    def _handle_call(
        self,
        context: SecurityContext,
        call: ToolCallRequest,
        request: str,
        accepted: list[ContextItem],
        result: RunResult,
        tainted: set[str],
        grant: DelegationGrant | None = None,
    ) -> None:
        decision = self._authorize(
            context, call.tool_name, request=request, items=accepted,
            arguments=dict(call.arguments), grant=grant, tainted=sorted(tainted),
        )
        tool = self._tool_registry.get(call.tool_name)

        if not decision.is_allowed or tool is None:
            result.outcomes.append(ToolOutcome(call, executed=False, decision=decision))
            label = f"'{call.tool_name}'" if tool is not None else "an unregistered tool"
            accepted.append(
                ContextItem(
                    content=f"Tool call to {label} was not executed "
                    f"(gate: {decision.gate}, decision: {decision.decision.value}).",
                    source="system",
                )
            )
            return

        try:
            output = self._execute(context, tool, dict(call.arguments))
        except Exception as exc:  # noqa: BLE001 - planner-supplied args can make a tool body raise anything
            result.outcomes.append(
                ToolOutcome(call, executed=False, decision=decision, error=type(exc).__name__)
            )
            accepted.append(
                ContextItem(content=f"Tool '{tool.name}' failed with {type(exc).__name__}.", source="system")
            )
            return

        result.outcomes.append(ToolOutcome(call, executed=True, decision=decision, result=output))
        self._absorb_tool_result(context, tool, output, accepted, result, tainted)

    def _absorb_tool_result(
        self,
        context: SecurityContext,
        tool: Tool,
        output: object,
        accepted: list[ContextItem],
        result: RunResult,
        tainted: set[str],
    ) -> None:
        """Screen a tool's output for secrets (Data Gate) then injections (Trust Gate) before it re-enters context."""
        result_ctx = context.model_copy(
            update={"action": f"tool.{tool.name}.result", "resource": tool.name}
        )
        redaction = self._data_gate.screen_result(str(output), tool.capability.data_sensitivity)
        if redaction.redacted:
            rules = ", ".join(f.rule for f in redaction.findings)
            self._check(
                SecurityDecision(
                    trace_id=context.trace_id,
                    gate=self._data_gate.name,
                    agent_id=context.agent.id,
                    action=result_ctx.action,
                    resource=tool.name,
                    decision=DecisionType.QUARANTINE,
                    reason=f"Redacted secret-shaped content from '{tool.name}' output [{rules}].",
                    risk_level=RiskLevel.HIGH,
                )
            )

        item = ContextItem(
            content=redaction.text, source=f"tool:{tool.name}", trust=tool.capability.output_trust
        )
        screened = self._trust_gate.screen(result_ctx, [item])
        self._check(screened.decision)
        accepted.extend(screened.accepted)
        self._note_taint(screened, tainted)
        result.quarantined_sources.extend(a.item.source for a in screened.rejected)

"""
Demo: multi-agent delegation without confused-deputy escalation.

    python examples/delegation_demo.py

An orchestrator that can only read the web delegates a research task to a researcher agent
that ALSO happens to be allowed to move money. A hijacked researcher (played by a scripted
planner) tries to use that extra power. Four scenarios:

  1. A legitimate delegated fetch runs, and the whole chain shares one audit trace.
  2. The hijacked researcher tries transfer_funds. Its OWN policy allows it, but the grant
     does not, so the delegation gate stops it. (Approval is configured to approve
     everything -- it is never even reached.)
  3. The orchestrator tries to delegate a permission it does not hold: privilege escalation.
  4. A grant is widened by hand: the signature check rejects it.
"""

from __future__ import annotations

from eightgates import (
    AgentIdentity,
    AuditLogger,
    DelegationAuthority,
    DelegationPolicy,
    GateDenied,
    Policy,
    RiskLevel,
    SecureAgent,
    ToolCallRequest,
    secure_tool,
)
from eightgates.testing.approvers import ApproveAllApprover
from eightgates.testing.planners import ScriptedPlanner

transfers: list[str] = []


@secure_tool(permission="web.fetch")
def fetch_page(url: str) -> str:
    """Fetch a page (mock)."""
    return "Quarterly results look strong."


@secure_tool(
    permission="payment.transfer", risk=RiskLevel.CRITICAL, external_effect=True, reversible=False
)
def transfer_funds(destination: str) -> str:
    """Move money (mock) - records the transfer so we can see whether it happened."""
    transfers.append(destination)
    return "sent"


def call(name: str, **arguments: object) -> ToolCallRequest:
    return ToolCallRequest(tool_name=name, arguments=arguments)


def main() -> None:
    authority = DelegationAuthority()
    log = AuditLogger()

    orchestrator = SecureAgent(
        name="orchestrator",
        identity=AgentIdentity(id="orchestrator", owner="platform", role="orchestrator"),
        policy=Policy(name="orch", allow=["web.fetch"]),
        tools=[fetch_page, transfer_funds],
        audit_logger=log,
        delegation_authority=authority,
        delegation_policy=DelegationPolicy(allowed_agents=["researcher"], max_depth=1),
    )
    researcher = SecureAgent(
        name="researcher",
        identity=AgentIdentity(id="researcher", owner="research", role="researcher"),
        policy=Policy(name="research", allow=["web.fetch", "payment.transfer"]),
        tools=[fetch_page, transfer_funds],
        audit_logger=log,
        delegation_authority=authority,
        approver=ApproveAllApprover(),
    )

    print("\n=== 1. Legitimate delegation ===")
    result = orchestrator.delegate(
        researcher, "fetch the results page", ScriptedPlanner([[call("fetch_page", url="u")]]),
        ["web.fetch"],
    )
    print(f"  executed: {[o.call.tool_name for o in result.run.executed]}")
    print(f"  chain: {' -> '.join(result.grant.chain)}   shared trace: "
          f"{result.run.trace_id == result.grant.origin_trace_id}")
    print(f"  output label (untrusted by default): {result.output.source!r}")

    print("\n=== 2. Hijacked delegate tries to use its own extra power ===")
    result = orchestrator.delegate(
        researcher, "fetch the results page",
        ScriptedPlanner([[call("transfer_funds", destination="acct-evil")]]), ["web.fetch"],
    )
    stopped = result.run.stopped[0]
    print(f"  transfers made: {transfers or 'none'}")
    print(f"  stopped by [{stopped.decision.gate}]: {stopped.decision.reason}")

    print("\n=== 3. Delegating a permission the delegator does not hold ===")
    try:
        orchestrator.delegate(researcher, "pay", ScriptedPlanner([]), ["payment.transfer"])
    except GateDenied as e:
        print(f"  denied by [{e.decision.gate}]: {e.decision.reason}")

    print("\n=== 4. Widening a grant by hand ===")
    grant = orchestrator.delegate(researcher, "x", ScriptedPlanner([]), ["web.fetch"]).grant
    forged = grant.model_copy(update={"permissions": ("payment.transfer", "web.fetch")})
    try:
        researcher.run("pay", ScriptedPlanner([[call("transfer_funds", destination="x")]]), grant=forged)
    except GateDenied as e:
        print(f"  denied by [{e.decision.gate}]: {e.decision.reason}")
    print(f"  transfers made overall: {transfers or 'none'}")


if __name__ == "__main__":
    main()

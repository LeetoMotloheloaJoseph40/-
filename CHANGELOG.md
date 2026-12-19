# Changelog

## 0.4.0 — Multi-agent delegation, and two security fixes to Stage 4

**Added**
- Delegation: `SecureAgent.delegate()`, `DelegationPolicy`, `DelegationAuthority`,
  `DelegationGrant`, `DelegationGate`. Signed, scoped, attenuating, expiring, revocable
  grants; delegate authority = its own policy ∩ the grant; agent-to-agent content is
  untrusted. See ARCHITECTURE.md §2c.
- `examples/delegation_demo.py`.

**Security fixes (affect 0.3.0)**
- **Approval no longer short-circuits the gate chain.** In 0.3.0, if the Trust Gate held a
  call and the approver approved it, the Tool/Permission, Data and Risk gates were skipped:
  a tool the policy denies could run, and a secret in a tool's arguments could leave. Hard
  denials now run first and approvals last, only for otherwise-allowed calls.
- **Sticky taint restored.** In 0.3.0 a quarantined injection no longer counted as having
  tainted the run (masked for CRITICAL tools by risk scoring). Taint now persists for the
  rest of the run again.

**Changed**
- Removed `AgentIdentity.max_delegation_depth` (it was never read). Depth is now governed by
  `DelegationPolicy.max_depth`.

## 0.3.0 — Data and Risk/Approval gates
Data Gate (egress secret blocking, classification ceiling, output redaction), Risk Gate,
human-approval flow with a fail-closed default approver.

## 0.2.0 — Intent and Trust gates, `run()`
Intent Gate, Trust Gate, heuristic prompt-injection detection, model-agnostic `Planner`.

## 0.1.0 — Foundation
Domain models; Identity, Permission, Tool and Audit gates; `SecureAgent.call_tool()`.

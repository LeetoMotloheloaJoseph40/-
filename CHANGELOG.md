# Changelog

## 0.5.0 — MCP security, release automation

**Added**
- `McpGateway`: puts MCP servers behind the gates. Tools are exposed only if the operator
  allow-lists them, namespaced as `<server>__<tool>` with permission `mcp.<server>.<tool>`.
  Unreviewed tools default to external/irreversible, so the Risk Gate holds them for approval.
  Server annotations are believed only for a TRUSTED server; an explicit `McpToolPolicy` wins.
- Tool-poisoning screen over everything the model would read in a tool definition.
- Definition pinning (`export_pins` / `load_pins` / `set_pin`): a changed definition disables
  the tool, including for agents already holding it (rug-pull defense).
- Argument validation against the tool's `inputSchema` (documented subset of JSON Schema).
- Fail-closed result handling: `isError`, `input_required`, non-text content, output size cap.
- `SecureAgent.register_tool()`, `FakeMcpServer` for tests, `examples/mcp_demo.py`, `MCP_SECURITY.md`.
- `.github/workflows/release.yml`: pushing a `vX.Y.Z` tag runs all checks, builds, and publishes
  a GitHub release using the matching section of this file as its notes.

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

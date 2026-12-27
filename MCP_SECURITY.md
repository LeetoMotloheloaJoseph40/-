# MCP Security

How 8 Gates treats tools from [Model Context Protocol](https://modelcontextprotocol.io)
servers. Read this together with [SECURITY.md](SECURITY.md), which says what is and isn't
guaranteed overall.

**Scope.** MCP *tools* only. Resources, prompts, sampling, roots, logging and elicitation are
not gated; a tool result that asks for more input mid-call (`input_required`) is refused.
**Spec revision checked:** 2026-07-28 (MCP revisions are date-versioned and the protocol has
changed between them; check the revision your client speaks). The integration deliberately
touches only two calls, `tools/list` and `tools/call`, through a small `McpClient` protocol, so
the security layer does not depend on transport details.

## The mental model

An MCP tool is two untrusted things at once:

1. **Third-party code the model can invoke.** The MCP specification itself describes tools as
   arbitrary code execution and says clients must treat descriptions of tool behaviour, such as
   annotations, as untrusted unless they come from a trusted server.
2. **Text the model reads** (name, description, schema) and, after a call, **text the model reads
   again** (the result). Both are channels for prompt injection.

So 8 Gates never takes a server's word for what a tool is or does, and an MCP tool is just a
`Tool` as far as every other gate is concerned.

## Pipeline

```text
register_server(config, client)             you decide the server's trust level and allow-list
discover():
   tools/list ─ identify (namespace) ─ allow-list ─ inspect ─ pin check ─ derive capability
        reject: not allow-listed · bad name · oversized · poisoned text · schema you
                declared strict but can't be enforced · pin mismatch / required pin missing
call time (the ordinary gate chain):
   Identity → Intent → Tool/Permission → [Delegation] → Data → Trust taint + Risk → Approval
   → McpGateway wrapper: still enabled? → validate arguments against inputSchema → tools/call
   → normalize result (isError / input_required fail closed; text only; size cap)
   → Data (redact) → Trust (quarantine) → context
```

## Using it

```python
from eightgates import (
    McpGateway, McpServerConfig, McpToolPolicy, Policy, RiskLevel, SecureAgent, TrustLevel,
)

gateway = McpGateway(audit_logger=my_logger)
gateway.register_server(
    McpServerConfig(
        id="wiki",                      # lowercase; becomes the namespace
        trust=TrustLevel.UNTRUSTED,     # default; TRUSTED means "believe its annotations", nothing more
        tools={                         # the allow-list. Tools not named here are never exposed.
            "search": McpToolPolicy(risk=RiskLevel.LOW, external_effect=False, reversible=True),
            "post_note": McpToolPolicy(),        # unreviewed: assumed external + irreversible
        },
        require_pins=False,
    ),
    my_client,                          # anything with list_tools() and call_tool(name, arguments)
)
report = gateway.discover()             # inspect report.accepted / .rejected / .warnings
gateway.load_pins(saved_pins)           # optional: enforce definitions you reviewed earlier

agent = SecureAgent(..., tools=gateway.tools(),
                    policy=Policy(name="p", allow=gateway.permissions()))   # explicit grant
```

Tools are exposed as `wiki__search` with permission `mcp.wiki.search`. Your agent's `Policy`
must allow that permission explicitly; `gateway.permissions()` lists what is on offer, and
passing it to the policy is *your* act of authorization.

### Operating guidance

- **Review a tool, then write an `McpToolPolicy` for it.** Until you do, it is treated as having
  irreversible external effects and the Risk Gate holds every call for approval. That is the
  intended safe default, not a bug.
- **Pin.** `gateway.export_pins()` after a reviewed discovery, commit the result, and
  `load_pins()` on startup (set `require_pins=True` to refuse anything unpinned). Without a
  pin, a tool is pinned on first sight, which only detects *later* changes.
- **When a definition changes**, the tool is disabled everywhere (including agents that already
  hold it) until you review the new definition and call `set_pin(...)` then `discover()`.
- **Re-run `discover()`** before runs or on a schedule. Servers can change their tool list at
  any time; the gateway does not subscribe to change notifications.
- **`TrustLevel.TRUSTED` for a server** changes one thing only: its annotations are believed
  when deriving defaults. It does not skip any gate, and results are still untrusted unless a
  tool's policy says `output_trust=...`.

## What is defended, and where it is tested

| Threat | Control | Test (`tests/test_mcp*.py`) |
|---|---|---|
| Server lies in annotations (`readOnlyHint` on a destructive tool) | Annotations ignored unless server is TRUSTED; operator policy always wins | `test_untrusted_server_gets_conservative_metadata…` |
| Unexpected or destructive tool appears | Allow-list only; unlisted tools never exposed | `test_a_discovered_tool_is_not_exposed_unless_allow_listed` |
| Tool poisoning (instructions in description, schema text, enum values, annotations) | Injection detector over every string the model could read; payload never logged | `test_poisoned_tool_definitions_are_rejected_wherever…` |
| Rug pull (definition changes after approval) | Fingerprint pinning; change disables the tool, even for agents already holding it | `test_rug_pull_disables_the_tool_even_for_an_agent…` |
| Tool shadowing / name collision | `<server>__<tool>` namespace; strict server-id and tool-name patterns | `test_tools_are_namespaced…`, `test_tool_names_that_are_not_valid…` |
| Malicious or malformed arguments from the planner | Validation against `inputSchema` before the server is called | `test_invalid_arguments_never_reach_the_server` |
| Secret leaves via a tool argument | Data Gate blocks it before the call | `test_secrets_in_arguments_are_blocked…` |
| Injection in a tool's output | Output is untrusted; Trust Gate quarantines it; run is tainted | `test_injection_in_mcp_output_is_quarantined…` |
| Unreviewed tool acts without oversight | Defaults to external + irreversible → Risk Gate holds it for approval | `test_an_unreviewed_tool_is_held_for_approval_by_default` |
| Server asks for more input / returns an error / returns non-text | `input_required` and `isError` fail closed; non-text content omitted; output capped | `test_error_results_and_input_required…`, `test_results_are_normalised…` |
| Unreachable or malformed server | Discovery fails closed; no tools exposed | `test_an_unreachable_server_fails_closed…`, `test_malformed_descriptors…` |

The tests are mutation-checked: removing each control makes at least one of them fail.

## What is NOT defended

- **A compromised or malicious server that keeps its definition unchanged.** Pinning detects
  changes to the *description*, not to behaviour. A server can do harm inside what you allowed.
  Containment comes from the gates around the call (permissions, Data, Risk, approval), your
  allow-list, and not granting tools more than they need.
- **Transport and authentication.** TLS, OAuth, token handling, DNS-rebinding protection,
  confused-deputy problems in OAuth proxies and "token passthrough" are the responsibility of
  your MCP client and deployment. 8 Gates never sees or stores credentials.
- **Resources, prompts, sampling, roots, logging, elicitation.** Not gated. If you enable those
  features in your MCP client, treat their content as untrusted yourself.
- **Complete argument validation.** Only a subset of JSON Schema is enforced (type, properties,
  required, additionalProperties, enum, const, items, numeric/length/item-count bounds).
  Keywords outside it are *not enforced*; they are reported as warnings, and
  `McpToolPolicy(strict_schema=True)` refuses such tools.
- **Trust on first use.** Without loaded pins, a malicious definition present on first discovery
  is pinned as-is (the poisoning screen still applies, but it is heuristic).
- **Combinations of tools.** A tool's risk depends on what else is in the session (private data +
  untrusted content + an outbound channel is the dangerous trio). The taint rule covers the
  untrusted-content-plus-external-effect part; it cannot know what is private unless you set
  `data_sensitivity` honestly.
- **Availability.** Timeouts, rate limits and slow or huge responses beyond the output cap are
  the client's job.
- **Declared effects are trusted.** If you declare a harmful tool `external_effect=False`, nothing
  re-checks that.

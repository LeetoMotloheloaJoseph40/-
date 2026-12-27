"""
McpGateway — puts MCP servers behind the 8 Gates (Stage 5).

MCP tools are third-party code the model can invoke. This gateway turns them into ordinary
`Tool` objects, so everything else (Identity, Intent, Permission, Data, Trust taint, Risk,
Approval, Audit) applies to them unchanged, and adds the checks that are specific to MCP:

    Discover ─ Identify ─ Classify trust ─ Inspect ─ Apply policy ─ Assign risk
        ─ [Authorize / Risk / Approve / Execute / Audit: the normal gates, at call time]

What it does, and why (the MCP spec itself says tool annotations must be treated as
untrusted unless they come from a trusted server, and that tools represent arbitrary code
execution):

* Allow-list only. A discovered tool is never exposed unless the operator named it.
* Namespacing. Tools are exposed as "<server>__<tool>" with permission "mcp.<server>.<tool>",
  so servers can't shadow each other or your own tools.
* Conservative defaults. An unreviewed tool is assumed to have external, irreversible
  effects (the Risk Gate then holds it for approval). Server annotations are used to LOWER
  that only for a TRUSTED server; for any other server they are ignored, because an
  untrusted server can simply lie. An explicit `McpToolPolicy` always wins.
* Poisoning screen. Everything the model would read in a tool definition (description,
  schema text, annotations) goes through the injection detector; flagged tools are rejected.
* Pinning (anti rug-pull). A tool's definition is fingerprinted; if it later changes, the
  tool is disabled — including for agents already holding it — until you re-approve.
* Argument validation against the tool's inputSchema (a documented subset; see schema.py).
* Result handling. `isError` and `input_required` results fail closed, non-text content is
  never passed through, and output is size-capped. Output stays UNTRUSTED by default.

Not covered (see MCP_SECURITY.md): a compromised server behaving badly without changing its
definition, transport/OAuth security, and MCP resources/prompts/sampling (tools only).
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from eightgates.audit.events import AuditEvent
from eightgates.audit.logger import AuditLogger
from eightgates.core.decisions import DecisionType, SecurityDecision
from eightgates.core.models import RiskLevel, TrustLevel
from eightgates.integrations.mcp.models import (
    TOOL_NAME,
    DiscoveryReport,
    McpClient,
    McpRejection,
    McpServerConfig,
    McpToolDescriptor,
    McpToolError,
    McpToolPolicy,
)
from eightgates.integrations.mcp.schema import unsupported_keywords, validate_arguments
from eightgates.security.injection import PromptInjectionDetector
from eightgates.tools.tool import Tool, ToolCapability


def exposed_name(server_id: str, tool_name: str) -> str:
    return f"{server_id}__{tool_name}"


def permission_for(server_id: str, tool_name: str) -> str:
    return f"mcp.{server_id}.{tool_name}"


class McpGateway:
    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        detector: PromptInjectionDetector | None = None,
    ):
        self.audit_logger = audit_logger
        self.detector = detector or PromptInjectionDetector()
        self._servers: dict[str, tuple[McpServerConfig, McpClient]] = {}
        self._tools: dict[str, Tool] = {}
        self._disabled: dict[str, str] = {}
        self._pins: dict[str, str] = {}

    # ----------------------------------------------------------------- setup

    def register_server(self, config: McpServerConfig, client: McpClient) -> None:
        if config.id in self._servers:
            raise ValueError(f"MCP server '{config.id}' is already registered.")
        self._servers[config.id] = (config, client)

    def tools(self) -> list[Tool]:
        """Currently exposed (accepted and not disabled) tools."""
        return [t for name, t in self._tools.items() if name not in self._disabled]

    def permissions(self) -> list[str]:
        """The permission strings your agent's Policy must explicitly allow to use these tools."""
        return sorted(t.capability.permission for t in self.tools())

    def is_disabled(self, name: str) -> str | None:
        return self._disabled.get(name)

    # ------------------------------------------------------------------ pins

    @staticmethod
    def _pin_key(server_id: str, tool_name: str) -> str:
        return f"{server_id}/{tool_name}"

    def export_pins(self) -> dict[str, str]:
        """Fingerprints recorded so far; commit these and load them next time."""
        return dict(self._pins)

    def load_pins(self, pins: dict[str, str]) -> None:
        self._pins.update(pins)

    def set_pin(self, server_id: str, tool_name: str, fingerprint: str) -> None:
        """Operator action: approve a (reviewed) definition. Re-run discover() to re-enable."""
        self._pins[self._pin_key(server_id, tool_name)] = fingerprint

    # ----------------------------------------------------------------- audit

    def _audit(
        self, trace_id: str, server: str, tool: str | None, allowed: bool, reason: str,
        risk: RiskLevel = RiskLevel.LOW,
    ) -> None:
        if self.audit_logger is None:
            return
        decision = SecurityDecision(
            trace_id=trace_id,
            gate="mcp",
            agent_id=f"mcp:{server}",
            action="mcp.discover",
            resource=tool,
            decision=DecisionType.ALLOW if allowed else DecisionType.DENY,
            reason=reason,
            risk_level=risk,
        )
        self.audit_logger.log(AuditEvent.from_decision(decision))

    # ------------------------------------------------------------- discovery

    def discover(self, server_id: str | None = None) -> DiscoveryReport:
        """(Re-)discover tools. Safe to call repeatedly; a changed definition disables its tool."""
        report = DiscoveryReport()
        ids = [server_id] if server_id else list(self._servers)
        for sid in ids:
            if sid not in self._servers:
                raise KeyError(f"Unknown MCP server '{sid}'.")
            self._discover_one(sid, report)
        return report

    def _reject(self, report: DiscoveryReport, trace: str, server: str, tool: str | None,
                reason: str, disable: bool = True) -> None:
        report.rejected.append(McpRejection(server, tool, reason))
        self._audit(trace, server, tool, False, reason, RiskLevel.HIGH)
        if tool is not None and disable:
            name = exposed_name(server, tool)
            if name in self._tools and name not in self._disabled:
                self._disabled[name] = reason
                report.disabled.append(name)

    def _discover_one(self, sid: str, report: DiscoveryReport) -> None:
        config, client = self._servers[sid]
        trace = uuid.uuid4().hex
        try:
            raw_tools = list(client.list_tools())
        except Exception as exc:  # noqa: BLE001 - any transport failure must fail closed
            self._reject(report, trace, sid, None, f"tools/list failed: {type(exc).__name__}")
            return

        seen: set[str] = set()
        for raw in raw_tools:
            self._consider(config, client, raw, trace, report, seen)

        # A previously exposed tool that the server no longer offers is switched off.
        for name in list(self._tools):
            if name.startswith(f"{sid}__") and name not in seen and name not in self._disabled:
                reason = "tool no longer offered by the server"
                self._disabled[name] = reason
                report.disabled.append(name)
                self._audit(trace, sid, name, False, reason, RiskLevel.MEDIUM)

    def _consider(
        self, config: McpServerConfig, client: McpClient, raw: Any, trace: str,
        report: DiscoveryReport, seen: set[str],
    ) -> None:
        sid = config.id
        desc = McpToolDescriptor.parse(raw) if isinstance(raw, dict) else None
        if desc is None:
            self._reject(report, trace, sid, None, "malformed tool descriptor", disable=False)
            return
        if not TOOL_NAME.match(desc.name):
            self._reject(report, trace, sid, None, "tool name is not a valid MCP tool name")
            return

        name = desc.name
        seen.add(exposed_name(sid, name))
        policy = config.tools.get(name)
        if policy is None:
            self._reject(report, trace, sid, name, "not on the operator's allow-list")
            return
        if len(desc.description) > config.max_description_chars:
            self._reject(report, trace, sid, name, "description exceeds the allowed length")
            return

        findings = self.detector.scan(desc.text_for_scanning())
        if findings:
            rules = ", ".join(f.rule for f in findings)
            self._reject(report, trace, sid, name, f"possible tool poisoning (matched: {rules})")
            return

        unsupported = unsupported_keywords(desc.input_schema)
        if unsupported:
            if policy.strict_schema:
                self._reject(report, trace, sid, name,
                             f"schema uses constraints that cannot be enforced: {', '.join(unsupported)}")
                return
            report.warnings.append(
                f"{sid}__{name}: arguments are only partly validated "
                f"(unenforced schema keywords: {', '.join(unsupported)})"
            )

        fingerprint = desc.fingerprint()
        key = self._pin_key(sid, name)
        pin = policy.pinned_hash or self._pins.get(key)
        if pin is not None and pin != fingerprint:
            self._reject(report, trace, sid, name,
                         "definition does not match its pin (changed since it was approved)")
            return
        if pin is None:
            if config.require_pins:
                self._reject(report, trace, sid, name, "no pin recorded and pins are required")
                return
            self._pins[key] = fingerprint  # trust on first use, then detect change

        tool = self._build_tool(config, client, desc, policy)
        exposed = exposed_name(sid, name)
        self._tools[exposed] = tool
        self._disabled.pop(exposed, None)
        report.accepted.append(exposed)
        self._audit(trace, sid, exposed, True,
                    f"exposed as '{exposed}' (permission {tool.capability.permission}, "
                    f"declared risk {tool.capability.risk_level.value})")

    # ------------------------------------------------------ capability / tool

    @staticmethod
    def _capability(config: McpServerConfig, policy: McpToolPolicy, desc: McpToolDescriptor) -> ToolCapability:
        # Secure defaults for an unreviewed third-party tool: external, irreversible, MEDIUM.
        risk, external, reversible = RiskLevel.MEDIUM, True, False

        # Annotations are hints from the server. Believe them only if the server is TRUSTED;
        # an untrusted server can claim "read-only" and delete your files anyway.
        if config.trust == TrustLevel.TRUSTED:
            ann = desc.annotations
            if ann.get("readOnlyHint") is True:
                risk, external, reversible = RiskLevel.LOW, False, True
            elif ann.get("destructiveHint") is False:
                reversible = True

        # The operator's explicit decisions always win.
        if policy.risk is not None:
            risk = policy.risk
        if policy.external_effect is not None:
            external = policy.external_effect
        if policy.reversible is not None:
            reversible = policy.reversible

        kwargs: dict[str, Any] = {}
        if policy.data_sensitivity is not None:
            kwargs["data_sensitivity"] = policy.data_sensitivity
        return ToolCapability(
            permission=permission_for(config.id, desc.name),
            risk_level=risk,
            external_effect=external,
            reversible=reversible,
            network_access=True,
            output_trust=policy.output_trust,
            **kwargs,
        )

    def _build_tool(
        self, config: McpServerConfig, client: McpClient, desc: McpToolDescriptor,
        policy: McpToolPolicy,
    ) -> Tool:
        exposed = exposed_name(config.id, desc.name)
        schema = desc.input_schema
        max_chars = config.max_output_chars
        remote_name = desc.name

        def call(**arguments: Any) -> str:
            reason = self._disabled.get(exposed)
            if reason is not None:
                raise McpToolError(f"MCP tool '{exposed}' is disabled: {reason}")
            errors = validate_arguments(schema, arguments)
            if errors:
                raise McpToolError(
                    f"Invalid arguments for '{exposed}': " + "; ".join(errors[:5])
                )
            return self._normalize(client.call_tool(remote_name, arguments), max_chars)

        return Tool(
            name=exposed,
            description=desc.description,
            capability=self._capability(config, policy, desc),
        ).bind(call)

    # ---------------------------------------------------------------- results

    @staticmethod
    def _normalize(raw: Any, max_chars: int) -> str:
        """Turn an MCP result into plain text, failing closed on anything unexpected."""
        text: str
        if isinstance(raw, dict):
            if raw.get("resultType") == "input_required":
                raise McpToolError(
                    "The server asked for additional input mid-call; this is not supported."
                )
            blocks = raw.get("content")
            pieces: list[str] = []
            if isinstance(blocks, list):
                for block in blocks:
                    if isinstance(block, dict) and block.get("type") == "text":
                        pieces.append(str(block.get("text", "")))
                    elif isinstance(block, dict):
                        # images, audio, embedded resources: never passed through to the model
                        pieces.append(f"[{str(block.get('type', 'unknown'))[:20]} content omitted]")
            if raw.get("isError") is True:
                raise McpToolError("MCP tool reported an error: " + " ".join(pieces)[:200])
            if pieces:
                text = "\n".join(pieces)
            elif "structuredContent" in raw:
                text = json.dumps(raw["structuredContent"], default=str)
            else:
                text = ""
        else:
            text = str(raw)
        if len(text) > max_chars:
            text = text[:max_chars] + "…[truncated]"
        return text


__all__ = ["McpGateway", "exposed_name", "permission_for"]


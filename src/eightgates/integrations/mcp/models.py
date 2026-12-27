"""Models for the MCP integration."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from pydantic import BaseModel, Field, field_validator

from eightgates.core.models import DataClassification, RiskLevel, TrustLevel

_SERVER_ID = re.compile(r"^[a-z0-9]+(?:[-_][a-z0-9]+)*$")
# MCP tool names: 1-128 characters from this set. Anything else (spaces, control
# characters, prose) is refused, so a tool NAME can never carry an instruction.
TOOL_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


class McpToolError(Exception):
    """A gated MCP tool call failed (invalid arguments, disabled tool, server error)."""


class McpClient(Protocol):
    """
    Minimal, transport-agnostic view of an MCP server connection.

    Wrap whichever MCP SDK/transport you use. The protocol itself changes between
    revisions (the 2026-07-28 revision, for instance, is stateless); keeping this seam
    small is what lets the security layer stay independent of it.
    """

    def list_tools(self) -> Sequence[Mapping[str, Any]]: ...

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> Any: ...


class McpToolPolicy(BaseModel):
    """
    The operator's decision about ONE tool on ONE server. Presence in a server's `tools`
    map is what allow-lists the tool; every field is optional and, when set, overrides
    anything derived from the server's own (untrusted) metadata.
    """

    risk: RiskLevel | None = None
    external_effect: bool | None = None
    reversible: bool | None = None
    data_sensitivity: DataClassification | None = None
    # Output of a third-party server is untrusted content unless you decide otherwise.
    output_trust: TrustLevel = TrustLevel.UNTRUSTED
    # Fingerprint of the reviewed definition; the tool is refused if the server's
    # definition no longer matches (see McpGateway.export_pins).
    pinned_hash: str | None = None
    # Refuse the tool if its schema uses constraints this validator cannot enforce.
    strict_schema: bool = False


class McpServerConfig(BaseModel):
    id: str
    provider: str = "unknown"
    # TRUSTED is the only level at which the server's annotations are believed.
    trust: TrustLevel = TrustLevel.UNTRUSTED
    # Explicit allow-list. A tool not named here is never exposed ("discovered != safe").
    tools: dict[str, McpToolPolicy] = Field(default_factory=dict)
    # Refuse tools that have no pin (instead of pinning on first sight).
    require_pins: bool = False
    max_description_chars: int = Field(default=2000, gt=0)
    max_output_chars: int = Field(default=20000, gt=0)

    @field_validator("id")
    @classmethod
    def _valid_id(cls, v: str) -> str:
        # No "__": exposed tools are named "<server>__<tool>", which must stay unambiguous.
        if not _SERVER_ID.match(v) or "__" in v:
            raise ValueError("server id must be lowercase alphanumerics with single - or _ separators")
        return v


@dataclass(frozen=True)
class McpToolDescriptor:
    name: str
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] | None
    annotations: dict[str, Any]

    @classmethod
    def parse(cls, raw: Mapping[str, Any]) -> McpToolDescriptor | None:
        """Parse a tools/list entry; None if it is not shaped like a tool descriptor."""
        name = raw.get("name")
        schema = raw.get("inputSchema", {"type": "object"})
        if not isinstance(name, str) or not isinstance(schema, dict):
            return None
        description = raw.get("description") or ""
        output_schema = raw.get("outputSchema")
        annotations = raw.get("annotations") or {}
        if not isinstance(description, str) or not isinstance(annotations, dict):
            return None
        return cls(
            name=name,
            description=description,
            input_schema=schema,
            output_schema=output_schema if isinstance(output_schema, dict) else None,
            annotations=annotations,
        )

    def fingerprint(self) -> str:
        """SHA-256 over everything the model and the policy rely on."""
        canonical = json.dumps(
            {
                "name": self.name,
                "description": self.description,
                "inputSchema": self.input_schema,
                "outputSchema": self.output_schema,
                "annotations": self.annotations,
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        return hashlib.sha256(canonical.encode()).hexdigest()

    def text_for_scanning(self) -> str:
        """Every string the model could read from this descriptor, for injection screening."""
        parts: list[str] = [self.description]

        def collect(node: Any) -> None:
            if isinstance(node, str):
                parts.append(node)
            elif isinstance(node, dict):
                for key, value in node.items():
                    parts.append(str(key))
                    collect(value)
            elif isinstance(node, list):
                for item in node:
                    collect(item)

        collect(self.input_schema)
        collect(self.output_schema)
        collect(self.annotations)
        return "\n".join(parts)


@dataclass(frozen=True)
class McpRejection:
    server: str
    tool: str | None  # None for a server-level failure
    reason: str


@dataclass
class DiscoveryReport:
    accepted: list[str] = field(default_factory=list)  # exposed names: "<server>__<tool>"
    rejected: list[McpRejection] = field(default_factory=list)
    disabled: list[str] = field(default_factory=list)  # previously exposed, now switched off
    warnings: list[str] = field(default_factory=list)

"""An in-memory MCP server for tests, demos and attack simulations."""

from __future__ import annotations

import copy
from collections.abc import Callable, Mapping, Sequence
from typing import Any


class FakeMcpServer:
    """
    Implements the two calls McpGateway needs (`list_tools`, `call_tool`). Records every
    call it actually receives in `.calls`, so tests can prove a call was never made.
    """

    def __init__(self) -> None:
        self._tools: dict[str, dict[str, Any]] = {}
        self._handlers: dict[str, Callable[[Mapping[str, Any]], Any]] = {}
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.unreachable = False

    def add_tool(
        self,
        name: str,
        description: str = "",
        input_schema: dict[str, Any] | None = None,
        annotations: dict[str, Any] | None = None,
        handler: Callable[[Mapping[str, Any]], Any] | None = None,
        output_schema: dict[str, Any] | None = None,
    ) -> None:
        descriptor: dict[str, Any] = {
            "name": name,
            "description": description,
            "inputSchema": input_schema or {"type": "object", "properties": {}},
        }
        if annotations is not None:
            descriptor["annotations"] = annotations
        if output_schema is not None:
            descriptor["outputSchema"] = output_schema
        self._tools[name] = descriptor
        self._handlers[name] = handler or (lambda args: _text("ok"))

    def set_description(self, name: str, description: str) -> None:
        """Simulate a server changing a tool's definition after it was approved (rug pull)."""
        self._tools[name]["description"] = description

    def remove_tool(self, name: str) -> None:
        self._tools.pop(name, None)

    def list_tools(self) -> Sequence[Mapping[str, Any]]:
        if self.unreachable:
            raise ConnectionError("server unreachable")
        return copy.deepcopy(list(self._tools.values()))

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> Any:
        self.calls.append((name, dict(arguments)))
        return self._handlers[name](arguments)


def _text(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "resultType": "complete",
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


text_result = _text

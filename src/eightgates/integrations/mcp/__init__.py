"""MCP (Model Context Protocol) security: tools from MCP servers, behind the 8 Gates."""

from eightgates.integrations.mcp.gateway import McpGateway, exposed_name, permission_for
from eightgates.integrations.mcp.models import (
    DiscoveryReport,
    McpClient,
    McpRejection,
    McpServerConfig,
    McpToolDescriptor,
    McpToolError,
    McpToolPolicy,
)
from eightgates.integrations.mcp.schema import unsupported_keywords, validate_arguments

__all__ = [
    "DiscoveryReport",
    "McpClient",
    "McpGateway",
    "McpRejection",
    "McpServerConfig",
    "McpToolDescriptor",
    "McpToolError",
    "McpToolPolicy",
    "exposed_name",
    "permission_for",
    "unsupported_keywords",
    "validate_arguments",
]

"""Production infrastructure connectors and governance proxies for UAG."""

from uag.connectors.argocd import ArgoCdConnector
from uag.connectors.kubernetes import EphemeralNamespaceShadowConnector, KubernetesConnector
from uag.connectors.mcp_proxy import (
    DEFAULT_MCP_TOOL_RULES,
    CallableMcpUpstream,
    HttpMcpUpstream,
    McpGovernanceProxy,
    McpToolConnector,
    McpToolPolicyRule,
    McpUpstreamTransport,
    StdioMcpUpstream,
)
from uag.connectors.otel import OtelTelemetryCollector, create_otlp_receiver_app
from uag.connectors.terraform import TerraformConnector

__all__ = [
    "ArgoCdConnector",
    "CallableMcpUpstream",
    "DEFAULT_MCP_TOOL_RULES",
    "EphemeralNamespaceShadowConnector",
    "HttpMcpUpstream",
    "KubernetesConnector",
    "McpGovernanceProxy",
    "McpToolConnector",
    "McpToolPolicyRule",
    "McpUpstreamTransport",
    "OtelTelemetryCollector",
    "StdioMcpUpstream",
    "TerraformConnector",
    "create_otlp_receiver_app",
]

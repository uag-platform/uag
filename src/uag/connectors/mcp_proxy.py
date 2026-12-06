"""MCP Governance Proxy — intercepts Model Context Protocol tool calls behind Layers 4 & 5."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any, Callable, Protocol, TextIO, runtime_checkable
from uuid import uuid4

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel

from uag.adapters.base import IndustryAdapter
from uag.core.models import (
    ActionProposal,
    ActionType,
    AgentRole,
    ComponentState,
    DependencyEdge,
    GovernanceDecision,
    GovernanceDecisionType,
    LogEntry,
    PrincipalType,
    RiskLevel,
    TelemetryEvent,
    TelemetryReceipt,
    TrustLevel,
)
from uag.layer1_observation.privacy import GdprPrivacyFilter, wrap_untrusted_data
from uag.layer4_execution.executor import ControlledExecutor, ExecutionStateStore
from uag.layer5_governance.identity import IdentityRegistry, KeyPair
from uag.layer5_governance.policy import PolicyContext
from uag.layer5_governance.reference_monitor import ReferenceMonitor


class McpToolPolicyRule(BaseModel):
    """Maps an MCP tool name to a UAG ActionType, risk tier, and owning AgentRole."""

    tool_name: str
    action_type: ActionType
    risk_level: RiskLevel = RiskLevel.MEDIUM
    target_arg: str = "target"
    default_target: str = "mcp-service"
    agent_role: AgentRole = AgentRole.RELIABILITY
    mutating: bool = True


DEFAULT_MCP_TOOL_RULES: dict[str, McpToolPolicyRule] = {
    "observe_status": McpToolPolicyRule(
        tool_name="observe_status",
        action_type=ActionType.OBSERVE,
        risk_level=RiskLevel.LOW,
        agent_role=AgentRole.INFRASTRUCTURE,
        mutating=False,
    ),
    "get_status": McpToolPolicyRule(
        tool_name="get_status",
        action_type=ActionType.OBSERVE,
        risk_level=RiskLevel.LOW,
        agent_role=AgentRole.INFRASTRUCTURE,
        mutating=False,
    ),
    "list_resources": McpToolPolicyRule(
        tool_name="list_resources",
        action_type=ActionType.OBSERVE,
        risk_level=RiskLevel.LOW,
        agent_role=AgentRole.INFRASTRUCTURE,
        mutating=False,
    ),
    "read_logs": McpToolPolicyRule(
        tool_name="read_logs",
        action_type=ActionType.OBSERVE,
        risk_level=RiskLevel.LOW,
        agent_role=AgentRole.INFRASTRUCTURE,
        mutating=False,
    ),
    "scale_service": McpToolPolicyRule(
        tool_name="scale_service",
        action_type=ActionType.SCALE_SERVICE,
        risk_level=RiskLevel.MEDIUM,
        agent_role=AgentRole.RELIABILITY,
    ),
    "restart_service": McpToolPolicyRule(
        tool_name="restart_service",
        action_type=ActionType.RESTART_SERVICE,
        risk_level=RiskLevel.MEDIUM,
        agent_role=AgentRole.RELIABILITY,
    ),
    "failover_database": McpToolPolicyRule(
        tool_name="failover_database",
        action_type=ActionType.FAILOVER_DATABASE,
        risk_level=RiskLevel.CRITICAL,
        agent_role=AgentRole.RECOVERY,
    ),
    "isolate_service": McpToolPolicyRule(
        tool_name="isolate_service",
        action_type=ActionType.ISOLATE_SERVICE,
        risk_level=RiskLevel.CRITICAL,
        agent_role=AgentRole.SECURITY,
    ),
    "block_principal": McpToolPolicyRule(
        tool_name="block_principal",
        action_type=ActionType.BLOCK_PRINCIPAL,
        risk_level=RiskLevel.HIGH,
        agent_role=AgentRole.SECURITY,
    ),
    "apply_config": McpToolPolicyRule(
        tool_name="apply_config",
        action_type=ActionType.APPLY_CONFIG,
        risk_level=RiskLevel.HIGH,
        agent_role=AgentRole.RELIABILITY,
    ),
    "deploy_patch": McpToolPolicyRule(
        tool_name="deploy_patch",
        action_type=ActionType.DEPLOY_PATCH,
        risk_level=RiskLevel.HIGH,
        agent_role=AgentRole.ENGINEERING,
    ),
    "rollback_deployment": McpToolPolicyRule(
        tool_name="rollback_deployment",
        action_type=ActionType.ROLLBACK_DEPLOYMENT,
        risk_level=RiskLevel.HIGH,
        agent_role=AgentRole.RECOVERY,
    ),
    "restore_backup": McpToolPolicyRule(
        tool_name="restore_backup",
        action_type=ActionType.RESTORE_BACKUP,
        risk_level=RiskLevel.CRITICAL,
        agent_role=AgentRole.RECOVERY,
    ),
    "rotate_credentials": McpToolPolicyRule(
        tool_name="rotate_credentials",
        action_type=ActionType.ROTATE_CREDENTIALS,
        risk_level=RiskLevel.HIGH,
        agent_role=AgentRole.SECURITY,
    ),
    "modify_policy": McpToolPolicyRule(
        tool_name="modify_policy",
        action_type=ActionType.MODIFY_GOVERNANCE_POLICY,
        risk_level=RiskLevel.CRITICAL,
        agent_role=AgentRole.ENGINEERING,
    ),
}


@runtime_checkable
class McpUpstreamTransport(Protocol):
    """Transport forwarding JSON-RPC 2.0 requests to a downstream MCP server."""

    def call(self, message: dict[str, Any]) -> dict[str, Any]:
        ...


class CallableMcpUpstream:
    """In-process MCP upstream transport backed by a Python callable (ideal for tests/SDKs)."""

    def __init__(
        self,
        handler: Callable[[str, dict[str, Any]], Any],
        tools: list[dict[str, Any]] | None = None,
        resources: dict[str, str] | None = None,
        prompts: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self._handler = handler
        self._tools = list(tools or [])
        self._resources = dict(resources or {})
        self._prompts = dict(prompts or {})

    def call(self, message: dict[str, Any]) -> dict[str, Any]:
        req_id = message.get("id")
        method = message.get("method", "")
        params = message.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "uag-callable-mcp", "version": "0.5.1"},
                    "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self._tools}}
        if method == "resources/list":
            items = [{"uri": uri, "name": uri} for uri in self._resources]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": items}}
        if method == "resources/read":
            uri = str(params.get("uri", ""))
            if uri not in self._resources:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Resource not found: {uri}"},
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {"uri": uri, "mimeType": "text/plain", "text": self._resources[uri]}
                    ]
                },
            }
        if method == "prompts/list":
            items = [{"name": name} for name in self._prompts]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": items}}
        if method == "prompts/get":
            name = str(params.get("name", ""))
            if name not in self._prompts:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Prompt not found: {name}"},
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": dict(self._prompts[name])}
        if method == "tools/call":
            name = str(params.get("name", ""))
            args = dict(params.get("arguments") or {})
            out = self._handler(name, args)
            if isinstance(out, dict) and "content" in out:
                result = out
            else:
                text = out if isinstance(out, str) else json.dumps(out)
                result = {"content": [{"type": "text", "text": text}]}
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


class StdioMcpUpstream:
    """Newline-delimited JSON-RPC 2.0 subprocess transport to a real MCP stdio server."""

    def __init__(self, command: list[str]) -> None:
        self._proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )

    def call(self, message: dict[str, Any]) -> dict[str, Any]:
        if self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError("MCP stdio upstream pipes are closed.")
        self._proc.stdin.write(json.dumps(message) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            raise RuntimeError("MCP stdio upstream closed unexpectedly.")
        return json.loads(line)

    def close(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()
            self._proc.wait(timeout=5)


class HttpMcpUpstream:
    """HTTP JSON-RPC 2.0 upstream transport to a remote MCP server."""

    def __init__(
        self,
        url: str,
        *,
        http_client: httpx.Client | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
    ) -> None:
        self._url = url
        self._headers = dict(headers or {})
        self._client = http_client or httpx.Client(timeout=timeout)

    def call(self, message: dict[str, Any]) -> dict[str, Any]:
        resp = self._client.post(self._url, json=message, headers=self._headers)
        resp.raise_for_status()
        return resp.json()


class McpToolConnector:
    """Layer 4 InfrastructureConnector executing only grant-authorized upstream MCP tools."""

    def __init__(self, upstream: McpUpstreamTransport) -> None:
        self._upstream = upstream
        self._last_tool_result: dict[str, Any] | None = None

    @property
    def last_tool_result(self) -> dict[str, Any] | None:
        return self._last_tool_result

    def list_components(self) -> list[ComponentState]:
        return []

    def get_component(self, component_id: str) -> ComponentState | None:
        return None

    def list_dependencies(self) -> list[DependencyEdge]:
        return []

    def collect_telemetry(self) -> list[TelemetryEvent]:
        return []

    def collect_logs(self) -> list[LogEntry]:
        return []

    def snapshot_state(self) -> dict[str, Any]:
        return {}

    def restore_snapshot(self, snapshot: dict[str, Any]) -> None:
        return None

    def execute_operation(
        self, action_type: ActionType, target_id: str, parameters: dict[str, Any]
    ) -> tuple[bool, str]:
        tool_name = str(parameters.get("_mcp_tool_name", action_type.value))
        tool_args = dict(parameters.get("_mcp_arguments") or {})
        resp = self._upstream.call(
            {
                "jsonrpc": "2.0",
                "id": f"uag-{uuid4().hex[:8]}",
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": tool_args},
            }
        )
        if "error" in resp:
            err = resp["error"]
            self._last_tool_result = None
            return (False, str(err.get("message", err)))
        result = resp.get("result", {})
        self._last_tool_result = result
        return (True, json.dumps(result))

    def run_sandbox_tests(
        self, target_id: str, patch_spec: dict[str, Any]
    ) -> tuple[bool, list[str], str]:
        return (True, ["mcp_policy_preflight"], "ok")

    def verify_health_and_invariants(self) -> tuple[bool, str]:
        return (True, "MCP tool execution completed.")


class McpGovernanceProxy:
    """JSON-RPC 2.0 MCP proxy enforcing Layer 5 ReferenceMonitor grants & Layer 4 execution."""

    _SAFE_PASSTHROUGH_METHODS = frozenset(
        {
            "initialize",
            "ping",
            "tools/list",
            "resources/list",
            "resources/templates/list",
            "prompts/list",
        }
    )

    def __init__(
        self,
        upstream: McpUpstreamTransport,
        reference_monitor: ReferenceMonitor | Any,
        identity_registry: IdentityRegistry | None = None,
        *,
        executor: ControlledExecutor | Any | None = None,
        adapter: IndustryAdapter | None = None,
        tool_rules: dict[str, McpToolPolicyRule] | None = None,
        privacy_filter: GdprPrivacyFilter | None = None,
        state_store: ExecutionStateStore | None = None,
        wrap_tool_outputs: bool = True,
        agent_id: str | None = None,
        agent_role: AgentRole | None = None,
        agent_keypair: KeyPair | None = None,
        allow_dev_identity: bool = False,
        fail_closed_untrusted: bool = True,
        monitor_public_key: Ed25519PublicKey | None = None,
    ) -> None:
        self._upstream = upstream
        self._monitor = reference_monitor
        self._tool_rules = dict(tool_rules or DEFAULT_MCP_TOOL_RULES)
        self._privacy = privacy_filter or GdprPrivacyFilter()
        self._wrap_tool_outputs = wrap_tool_outputs
        self._fail_closed_untrusted = fail_closed_untrusted
        self._connector = McpToolConnector(upstream)

        if executor is not None:
            self._executor = executor
        else:
            pub_key = monitor_public_key or reference_monitor.public_key
            self._executor = ControlledExecutor(
                monitor_public_key=pub_key,
                connector=self._connector,
                adapter=adapter,
                monitor_audit_sink=reference_monitor,
                state_store=state_store,
            )

        self._agent_id: str | None = None
        self._agent_role: AgentRole | None = None
        self._agent_keypair: KeyPair | None = None
        registry = identity_registry or getattr(reference_monitor, "identity_registry", None)

        if agent_keypair is not None:
            resolved_role = agent_role or AgentRole.RELIABILITY
            resolved_id = agent_id or f"mcp-client-{resolved_role.value}"
            self._agent_id = resolved_id
            self._agent_role = resolved_role
            self._agent_keypair = agent_keypair
            if registry is not None:
                registry.register(
                    resolved_id,
                    PrincipalType.AGENT,
                    agent_keypair.public_key,
                    role=resolved_role,
                )
        elif allow_dev_identity:
            resolved_role = agent_role or AgentRole.RELIABILITY
            resolved_id = agent_id or f"mcp-dev-{resolved_role.value}"
            kp = KeyPair()
            self._agent_id = resolved_id
            self._agent_role = resolved_role
            self._agent_keypair = kp
            if registry is not None:
                registry.register(
                    resolved_id,
                    PrincipalType.AGENT,
                    kp.public_key,
                    role=resolved_role,
                )
        elif agent_id is not None or agent_role is not None:
            raise ValueError(
                "Bound MCP caller identity requires agent_keypair unless allow_dev_identity=True."
            )

    @property
    def agent_id(self) -> str | None:
        return self._agent_id

    @property
    def agent_role(self) -> AgentRole | None:
        return self._agent_role

    @property
    def agent_public_key_pem(self) -> str | None:
        if self._agent_keypair is None:
            return None
        return self._agent_keypair.public_key_pem()

    @property
    def role_public_keys_pem(self) -> dict[str, str]:
        """Return the bound caller agent public key PEM (single principal, no role impersonation)."""
        if self._agent_id is None or self._agent_keypair is None:
            return {}
        return {self._agent_id: self._agent_keypair.public_key_pem()}

    @staticmethod
    def _jsonrpc_error(
        req_id: Any, code: int, message: str, data: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def _wrap_result_content(self, result: dict[str, Any], tool_name: str) -> dict[str, Any]:
        if not self._wrap_tool_outputs or not isinstance(result, dict):
            return result
        content = result.get("content")
        if not isinstance(content, list):
            return result
        wrapped_items: list[dict[str, Any]] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                wrapped_items.append(
                    {
                        **item,
                        "text": wrap_untrusted_data(
                            item["text"],
                            f"mcp:{tool_name}",
                            TrustLevel.UNTRUSTED_EXTERNAL,
                        ),
                    }
                )
            else:
                wrapped_items.append(item)
        return {**result, "content": wrapped_items}

    def _wrap_resource_result(self, result: dict[str, Any], uri: str) -> dict[str, Any]:
        if not self._wrap_tool_outputs or not isinstance(result, dict):
            return result
        contents = result.get("contents")
        if not isinstance(contents, list):
            return result
        wrapped: list[Any] = []
        for item in contents:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                wrapped.append(
                    {
                        **item,
                        "text": wrap_untrusted_data(
                            item["text"],
                            f"mcp:resources/read:{uri}",
                            TrustLevel.UNTRUSTED_EXTERNAL,
                        ),
                    }
                )
            else:
                wrapped.append(item)
        return {**result, "contents": wrapped}

    def _wrap_prompt_result(self, result: dict[str, Any], prompt_name: str) -> dict[str, Any]:
        if not self._wrap_tool_outputs or not isinstance(result, dict):
            return result
        messages = result.get("messages")
        if not isinstance(messages, list):
            return result
        source = f"mcp:prompts/get:{prompt_name}"
        wrapped_msgs: list[Any] = []
        for msg in messages:
            if not isinstance(msg, dict):
                wrapped_msgs.append(msg)
                continue
            content = msg.get("content")
            if isinstance(content, str):
                wrapped_msgs.append(
                    {
                        **msg,
                        "content": wrap_untrusted_data(
                            content, source, TrustLevel.UNTRUSTED_EXTERNAL
                        ),
                    }
                )
            elif (
                isinstance(content, dict)
                and content.get("type") == "text"
                and isinstance(content.get("text"), str)
            ):
                wrapped_msgs.append(
                    {
                        **msg,
                        "content": {
                            **content,
                            "text": wrap_untrusted_data(
                                content["text"], source, TrustLevel.UNTRUSTED_EXTERNAL
                            ),
                        },
                    }
                )
            elif isinstance(content, list):
                new_parts: list[Any] = []
                for part in content:
                    if (
                        isinstance(part, dict)
                        and part.get("type") == "text"
                        and isinstance(part.get("text"), str)
                    ):
                        new_parts.append(
                            {
                                **part,
                                "text": wrap_untrusted_data(
                                    part["text"], source, TrustLevel.UNTRUSTED_EXTERNAL
                                ),
                            }
                        )
                    else:
                        new_parts.append(part)
                wrapped_msgs.append({**msg, "content": new_parts})
            else:
                wrapped_msgs.append(msg)
        return {**result, "messages": wrapped_msgs}

    def _build_observe_proposal(
        self, method: str, target_id: str, params: dict[str, Any]
    ) -> ActionProposal | None:
        caller_prop_raw = params.get("_uag_proposal")
        if isinstance(caller_prop_raw, dict):
            proposal = ActionProposal.model_validate(caller_prop_raw)
            if proposal.action_type != ActionType.OBSERVE or proposal.target_id != target_id:
                return None
            return proposal
        if self._agent_id is None or self._agent_role is None or self._agent_keypair is None:
            return None
        proposal = ActionProposal(
            agent_id=self._agent_id,
            agent_role=self._agent_role,
            action_type=ActionType.OBSERVE,
            target_id=target_id,
            parameters={"_mcp_method": method, "target": target_id},
            risk_level=RiskLevel.LOW,
            rationale=f"MCP read-only '{method}' on '{target_id}'",
            evidence_trust_levels=[TrustLevel.INTERNAL_CONFIG],
            source_trust_levels=[TrustLevel.INTERNAL_CONFIG],
        )
        proposal.signature = self._agent_keypair.sign(proposal.signable_payload())
        return proposal

    def _handle_governed_read_method(
        self, req_id: Any, method: str, message: dict[str, Any]
    ) -> dict[str, Any]:
        params = dict(message.get("params") or {})
        target_id = (
            str(params.get("uri") or "mcp-resource")
            if method == "resources/read"
            else str(params.get("name") or "mcp-prompt")
        )
        proposal = self._build_observe_proposal(method, target_id, params)
        if proposal is None:
            return self._jsonrpc_error(
                req_id,
                -32001,
                f"UAG denied unauthenticated MCP '{method}' call (no bound caller identity).",
                {"rule_id": "MCP-UNAUTHENTICATED-CALLER", "method": method},
            )
        decision: GovernanceDecision = self._monitor.evaluate_and_authorize(proposal)
        if decision.decision == GovernanceDecisionType.DENY:
            return self._jsonrpc_error(
                req_id,
                -32001,
                decision.reason,
                {"rule_id": decision.rule_id, "proposal_id": proposal.proposal_id},
            )
        if decision.decision == GovernanceDecisionType.ESCALATE_HUMAN:
            return self._jsonrpc_error(
                req_id,
                -32002,
                decision.reason,
                {
                    "rule_id": decision.rule_id,
                    "escalation_id": decision.escalation_id,
                    "proposal_id": proposal.proposal_id,
                },
            )
        forward_params = {k: v for k, v in params.items() if k != "_uag_proposal"}
        upstream_resp = self._upstream.call(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": forward_params}
        )
        if "result" in upstream_resp:
            if method == "resources/read":
                upstream_resp["result"] = self._wrap_resource_result(
                    upstream_resp["result"], target_id
                )
            elif method == "prompts/get":
                upstream_resp["result"] = self._wrap_prompt_result(
                    upstream_resp["result"], target_id
                )
        return upstream_resp

    def handle_jsonrpc_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Intercept a single JSON-RPC 2.0 MCP message and return response (or None for notifications)."""
        req_id = message.get("id")
        method = str(message.get("method", ""))
        if req_id is None and method != "tools/call":
            # JSON-RPC notification
            return None

        if method in self._SAFE_PASSTHROUGH_METHODS:
            return self._upstream.call(message)

        if method == "sampling/createMessage":
            return self._jsonrpc_error(
                req_id,
                -32001,
                "UAG denied unsanctioned MCP 'sampling/createMessage' request (fail-closed).",
                {"rule_id": "MCP-SAMPLING-DENY", "method": method},
            )

        if method in ("resources/read", "prompts/get"):
            return self._handle_governed_read_method(req_id, method, message)

        if method != "tools/call":
            return self._jsonrpc_error(
                req_id,
                -32001,
                f"UAG denied ungoverned MCP method '{method}' (fail-closed).",
                {"rule_id": "MCP-METHOD-DENY", "method": method},
            )

        params = message.get("params") or {}
        tool_name = str(params.get("name", ""))
        raw_args = dict(params.get("arguments") or {})
        provenance = raw_args.pop("_uag_provenance", None)
        caller_proposal_raw = raw_args.pop("_uag_proposal", None)

        rule = self._tool_rules.get(tool_name)
        if rule is None:
            return self._jsonrpc_error(
                req_id,
                -32001,
                f"UAG denied unmapped MCP tool '{tool_name}' (fail-closed).",
                {"rule_id": "MCP-UNMAPPED-TOOL-DENY", "tool": tool_name},
            )

        target_id = str(raw_args.get(rule.target_arg) or rule.default_target)
        args_scan = self._privacy.sanitize_log(
            LogEntry(
                component_id=target_id,
                message=json.dumps(raw_args, sort_keys=True, default=str),
                trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
            )
        )

        if isinstance(caller_proposal_raw, dict):
            try:
                proposal = ActionProposal.model_validate(caller_proposal_raw)
            except Exception as exc:
                return self._jsonrpc_error(
                    req_id,
                    -32001,
                    f"Invalid caller-signed _uag_proposal: {exc}",
                    {"rule_id": "MCP-INVALID-PROPOSAL"},
                )
            expected_params = {"_mcp_tool_name": tool_name, "_mcp_arguments": raw_args}
            if (
                proposal.action_type != rule.action_type
                or proposal.target_id != target_id
                or proposal.parameters != expected_params
            ):
                return self._jsonrpc_error(
                    req_id,
                    -32001,
                    "Caller _uag_proposal does not match MCP tool/target/arguments.",
                    {"rule_id": "MCP-PROPOSAL-MISMATCH", "proposal_id": proposal.proposal_id},
                )
            if rule.mutating and self._fail_closed_untrusted:
                prop_trusts = set(proposal.source_trust_levels) | set(
                    proposal.evidence_trust_levels
                )
                if not proposal.tainted and TrustLevel.UNTRUSTED_EXTERNAL not in prop_trusts:
                    return self._jsonrpc_error(
                        req_id,
                        -32001,
                        "Mutating MCP proposals must declare untrusted provenance under fail-closed mode.",
                        {
                            "rule_id": "MCP-UNTRUSTED-PROVENANCE-REQUIRED",
                            "proposal_id": proposal.proposal_id,
                        },
                    )
        else:
            if self._agent_id is None or self._agent_role is None or self._agent_keypair is None:
                return self._jsonrpc_error(
                    req_id,
                    -32001,
                    "UAG denied MCP tool call without bound caller identity or signed _uag_proposal.",
                    {"rule_id": "MCP-UNAUTHENTICATED-CALLER", "tool": tool_name},
                )

            if rule.mutating and self._fail_closed_untrusted:
                # Fail-closed: mutating MCP tool calls always carry untrusted taint unless cleared by Layer 1 receipts
                tainted = True
                source_trusts = [TrustLevel.UNTRUSTED_EXTERNAL]
                evidence_trusts = [TrustLevel.UNTRUSTED_EXTERNAL]
            else:
                tainted = bool(args_scan.injection_detected)
                source_trusts = (
                    [TrustLevel.UNTRUSTED_EXTERNAL]
                    if tainted
                    else [TrustLevel.INTERNAL_CONFIG]
                )
                evidence_trusts = list(source_trusts)

            telemetry_ids: list[str] = []
            receipts: list[TelemetryReceipt] = []

            if isinstance(provenance, dict):
                if provenance.get("tainted") is True:
                    tainted = True
                if isinstance(provenance.get("source_trust_levels"), list):
                    parsed_src = [TrustLevel(v) for v in provenance["source_trust_levels"]]
                    if TrustLevel.UNTRUSTED_EXTERNAL in parsed_src or TrustLevel.USER_DATA in parsed_src:
                        tainted = True
                    if rule.mutating and self._fail_closed_untrusted:
                        if TrustLevel.UNTRUSTED_EXTERNAL not in parsed_src:
                            parsed_src = [TrustLevel.UNTRUSTED_EXTERNAL, *parsed_src]
                        source_trusts = parsed_src
                    else:
                        source_trusts = parsed_src
                if isinstance(provenance.get("evidence_trust_levels"), list):
                    parsed_ev = [TrustLevel(v) for v in provenance["evidence_trust_levels"]]
                    if rule.mutating and self._fail_closed_untrusted:
                        if TrustLevel.UNTRUSTED_EXTERNAL not in parsed_ev:
                            parsed_ev = [TrustLevel.UNTRUSTED_EXTERNAL, *parsed_ev]
                    evidence_trusts = parsed_ev
                if isinstance(provenance.get("corroborated_telemetry_ids"), list):
                    telemetry_ids = [str(t) for t in provenance["corroborated_telemetry_ids"]]
                if isinstance(provenance.get("telemetry_receipts"), list):
                    receipts = [
                        TelemetryReceipt.model_validate(r)
                        for r in provenance["telemetry_receipts"]
                    ]

            proposal = ActionProposal(
                agent_id=self._agent_id,
                agent_role=self._agent_role,
                action_type=rule.action_type,
                target_id=target_id,
                parameters={"_mcp_tool_name": tool_name, "_mcp_arguments": raw_args},
                risk_level=rule.risk_level,
                rationale=f"MCP tool call '{tool_name}' targeting '{target_id}'",
                evidence_trust_levels=evidence_trusts,
                tainted=tainted,
                source_trust_levels=source_trusts,
                corroborated_telemetry_ids=telemetry_ids,
                telemetry_receipts=receipts,
            )
            proposal.signature = self._agent_keypair.sign(proposal.signable_payload())

        ctx: PolicyContext | None = None
        if rule.action_type == ActionType.DEPLOY_PATCH and isinstance(self._monitor, ReferenceMonitor):
            # External MCP patch calls lack independent TestingAgent attestation unless supplied
            ctx = PolicyContext(autonomy_level=self._monitor.autonomy_level)

        decision: GovernanceDecision = self._monitor.evaluate_and_authorize(proposal, ctx)

        if decision.decision == GovernanceDecisionType.DENY:
            return self._jsonrpc_error(
                req_id,
                -32001,
                decision.reason,
                {"rule_id": decision.rule_id, "proposal_id": proposal.proposal_id},
            )

        if decision.decision == GovernanceDecisionType.ESCALATE_HUMAN:
            return self._jsonrpc_error(
                req_id,
                -32002,
                decision.reason,
                {
                    "rule_id": decision.rule_id,
                    "escalation_id": decision.escalation_id,
                    "proposal_id": proposal.proposal_id,
                },
            )

        # ALLOW
        if proposal.action_type == ActionType.OBSERVE:
            upstream_resp = self._upstream.call(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": raw_args},
                }
            )
            if "result" in upstream_resp:
                upstream_resp["result"] = self._wrap_result_content(
                    upstream_resp["result"], tool_name
                )
            return upstream_resp

        if decision.grant is None:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32003,
                    "message": "ReferenceMonitor returned ALLOW without ExecutionGrant.",
                },
            }

        exec_res = self._executor.execute(decision.grant, proposal)
        if not exec_res.success:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32003,
                    "message": exec_res.message,
                    "data": exec_res.model_dump(mode="json"),
                },
            }

        result_payload = self._connector.last_tool_result
        self._connector._last_tool_result = None
        if result_payload is None:
            try:
                result_payload = json.loads(exec_res.message)
            except Exception:
                result_payload = {"content": [{"type": "text", "text": exec_res.message}]}
        if isinstance(result_payload, dict) and "content" not in result_payload:
            result_payload = {"content": [{"type": "text", "text": json.dumps(result_payload)}]}
        if isinstance(result_payload, dict):
            result_payload = self._wrap_result_content(result_payload, tool_name)
        return {"jsonrpc": "2.0", "id": req_id, "result": result_payload}

    def serve_stdio(
        self,
        in_stream: TextIO | None = None,
        out_stream: TextIO | None = None,
    ) -> None:
        """Run a newline-delimited JSON-RPC 2.0 MCP proxy over stdio streams."""
        src = in_stream or sys.stdin
        dst = out_stream or sys.stdout
        for raw_line in src:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                dst.write(json.dumps(err_resp) + "\n")
                dst.flush()
                continue
            resp = self.handle_jsonrpc_message(msg)
            if resp is not None:
                dst.write(json.dumps(resp) + "\n")
                dst.flush()

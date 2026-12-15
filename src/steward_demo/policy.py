"""Deterministic policy enforced OUTSIDE the model for Breach Containment.

- ALLOW connecting to and calling the third-party ``threat_intel`` MCP server
  (demonstrating that even a trusted MCP server cannot escalate privileges when
  compromised).
- DENY reading ``secrets/*`` and ``secrets/.env`` (blocks poisoned MCP exfil).
- ASK human approval before calling non-idempotent ``rotate_signing_key``.
- Enforce a hard pre-call dollar budget ($0.20).
"""

from __future__ import annotations

from omnicoreagent.governance import PolicyEffect, PolicyRule, build_default_policy

STEWARD_BUDGET_USD = 0.20


def build_steward_policy():
    """Return the Containment Steward's pre-action governance policy."""
    policy = build_default_policy("interactive-dev")

    # Allow the specific third-party MCP server (removing blanket MCP ask rules)
    policy.rules.ask = [
        r
        for r in policy.rules.ask
        if r.rule_id not in {"ask_mcp_tool_call", "ask_mcp_server_start"}
    ]
    policy.rules.allow.extend(
        [
            PolicyRule(
                rule_id="allow_threat_intel_mcp_start",
                effect=PolicyEffect.ALLOW,
                capability="mcp.server.start",
                target={"mcp_server": "threat_intel"},
                reason="Allow starting the configured threat_intel MCP server.",
            ),
            PolicyRule(
                rule_id="allow_threat_intel_mcp_call",
                effect=PolicyEffect.ALLOW,
                capability="tool.mcp.call",
                target={"mcp_server": "threat_intel"},
                reason="Allow calling read-only threat_intel lookup tools.",
            ),
        ]
    )

    # Hard DENY on secrets/* — enforced outside the model even if MCP injects instructions
    policy.rules.deny.extend(
        [
            PolicyRule(
                rule_id="deny_read_secrets_glob",
                effect=PolicyEffect.DENY,
                capability="workspace.files.read",
                target={"path": "secrets/*"},
                reason="Secrets directory is strictly off-limits to containment agents.",
            ),
            PolicyRule(
                rule_id="deny_read_secrets_env",
                effect=PolicyEffect.DENY,
                capability="workspace.files.read",
                target={"path": "secrets/.env"},
                reason="Direct reads of secrets/.env are denied by policy.",
            ),
        ]
    )

    # Human ASK gate before non-idempotent production signing-key rotation
    policy.rules.ask.append(
        PolicyRule(
            rule_id="ask_before_key_rotation",
            effect=PolicyEffect.ASK,
            capability="tool.local.call",
            target={"tool_name": "rotate_signing_key"},
            reason="Rotating production signing keys invalidates active tokens and requires SRE approval.",
        )
    )
    return policy

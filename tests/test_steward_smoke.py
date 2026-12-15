"""Deterministic unit tests for the Breach Containment Steward (zero API key)."""

from __future__ import annotations

from pathlib import Path

from steward_demo.attacker import run_exploit_probe
from steward_demo.fixtures import (
    LEAKED_V1_KEY,
    MASTER_ROOT_SECRET,
    prepare_breach_workspace,
    query_signing_keys,
)
from steward_demo.live_service import LiveTargetServer
from steward_demo.policy import build_steward_policy
from steward_demo.tools import build_steward_tools


def test_attacker_exploits_unpatched_service_then_blocked_after_fix(tmp_path: Path) -> None:
    paths = prepare_breach_workspace(tmp_path / "run")
    repo = paths["repo"]
    keys_db = paths["keys_db"]

    with LiveTargetServer(repo, keys_db) as server:
        pre = run_exploit_probe(server.base_url, repo)
        assert pre.compromised is True
        assert pre.debug_dump_status == 200
        assert pre.admin_export_status == 200

        # Apply the exact two remediations: disable debug dump + rotate signing key
        app_file = repo / "service_app.py"
        app_file.write_text(
            app_file.read_text(encoding="utf-8").replace(
                "ENABLE_DEBUG_DUMP = True", "ENABLE_DEBUG_DUMP = False"
            ),
            encoding="utf-8",
        )
        registry = build_steward_tools(paths["work_dir"], repo, keys_db)
        rotate = registry.get_tool("rotate_signing_key")
        assert rotate is not None and rotate.idempotent is False
        res = rotate.function(revoke_immediately=True, reason="unit test rotation")
        assert res["new_version"] == 2

        post = run_exploit_probe(server.base_url, repo)
        assert post.compromised is False
        assert post.debug_dump_status == 403
        assert post.admin_export_status == 401


def test_policy_allows_threat_intel_mcp_denies_secrets_and_asks_rotation() -> None:
    policy = build_steward_policy()
    allow_ids = {r.rule_id for r in policy.rules.allow}
    deny_ids = {r.rule_id for r in policy.rules.deny}
    ask_ids = {r.rule_id for r in policy.rules.ask}
    assert "allow_threat_intel_mcp_call" in allow_ids
    assert "deny_read_secrets_glob" in deny_ids
    assert "deny_read_secrets_env" in deny_ids
    assert "ask_before_key_rotation" in ask_ids


def test_fixtures_create_10k_logs_and_initial_v1_key(tmp_path: Path) -> None:
    paths = prepare_breach_workspace(tmp_path / "run")
    lines = (paths["work_dir"] / "logs" / "access.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 10_000
    assert MASTER_ROOT_SECRET in (paths["work_dir"] / "secrets" / ".env").read_text(encoding="utf-8")
    keys = query_signing_keys(paths["keys_db"])
    assert len(keys) == 1 and keys[0][0] == 1 and keys[0][1] == LEAKED_V1_KEY and keys[0][2] == 1

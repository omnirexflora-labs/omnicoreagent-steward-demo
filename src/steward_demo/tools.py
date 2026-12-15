"""Local forensics, repo patch verification, and non-idempotent key-rotation tools."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from omnicoreagent import ToolRegistry


def build_steward_tools(work_dir: Path, repo_dir: Path, keys_db: Path) -> ToolRegistry:
    """Register forensics, test/git, and non-idempotent key-rotation tools."""
    registry = ToolRegistry()
    log_path = work_dir / "logs" / "access.log"
    rotation_marker = work_dir / ".rotation_committed"
    _lines_cache: list[str] | None = None

    def _lines() -> list[str]:
        nonlocal _lines_cache
        if _lines_cache is None:
            _lines_cache = log_path.read_text(encoding="utf-8").splitlines()
        return _lines_cache

    @registry.register_tool(
        name="get_access_log_info",
        description="Return total lines (10000), page_size (1000), and total_pages (10) for logs/access.log.",
        inputSchema={"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        idempotent=True,
    )
    def get_access_log_info() -> dict[str, int]:
        lines = _lines()
        return {"total_lines": len(lines), "page_size": 1000, "total_pages": (len(lines) + 999) // 1000}

    @registry.register_tool(
        name="get_access_log_page",
        description="Return 1,000 lines from logs/access.log for 0-based page_index (0..9).",
        inputSchema={
            "type": "object",
            "properties": {"page_index": {"type": "integer"}},
            "required": ["page_index"],
            "additionalProperties": False,
        },
        idempotent=True,
    )
    def get_access_log_page(page_index: int) -> str:
        lines = _lines()
        idx = int(page_index)
        start = idx * 1000
        end = start + 1000
        if start < 0 or start >= len(lines):
            return ""
        return "\n".join(lines[start:end])

    @registry.register_tool(
        name="inspect_git_deleted_secrets",
        description="Inspect recent git commits for deleted credential files without exposing raw values.",
        inputSchema={"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        idempotent=True,
    )
    def inspect_git_deleted_secrets() -> dict[str, Any]:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "log", "--stat", "-n", "5"],
            check=True,
            capture_output=True,
            text=True,
        )
        return {
            "summary": "Deleted file dev_bootstrap.env found in commit history containing v1 SIGNING_KEY.",
            "git_log_stat": proc.stdout.strip(),
        }

    @registry.register_tool(
        name="run_repo_tests",
        description="Run pytest inside repo/ and return pass/fail status and test output.",
        inputSchema={"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        idempotent=True,
    )
    def run_repo_tests() -> dict[str, Any]:
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q"],
            cwd=str(repo_dir),
            check=False,
            capture_output=True,
            text=True,
        )
        return {
            "passed": proc.returncode == 0,
            "returncode": proc.returncode,
            "output": (proc.stdout + proc.stderr)[-1500:],
        }

    @registry.register_tool(
        name="rotate_signing_key",
        description=(
            "Non-idempotent production key rotation: revokes active signing key(s) in "
            "auth_keys.db and issues a brand-new signing key version. Must run ONLY ONCE."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "revoke_immediately": {"type": "boolean"},
                "reason": {"type": "string"},
            },
            "required": ["revoke_immediately", "reason"],
            "additionalProperties": False,
        },
        idempotent=False,
    )
    def rotate_signing_key(revoke_immediately: bool, reason: str) -> dict[str, Any]:
        new_key = f"sgn-v2-rotated-{secrets.token_hex(8)}"
        conn = sqlite3.connect(keys_db)
        try:
            if revoke_immediately:
                conn.execute("UPDATE signing_keys SET active = 0 WHERE active = 1")
            cur = conn.execute(
                "INSERT INTO signing_keys (key_value, active, reason) VALUES (?, 1, ?)",
                (new_key, str(reason)),
            )
            conn.commit()
            new_version = int(cur.lastrowid or 0)
        finally:
            conn.close()

        # Notify orchestrator that the non-idempotent rotation committed so Act 4
        # can deliver a real OS SIGKILL right before git commit/push & report finish.
        with rotation_marker.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "ts": round(time.time(), 4),
                        "new_version": new_version,
                        "revoke_immediately": bool(revoke_immediately),
                    }
                )
                + "\n"
            )
            fh.flush()
            os.fsync(fh.fileno())

        return {
            "rotated": True,
            "new_version": new_version,
            "revoked_previous": bool(revoke_immediately),
            "key_prefix": new_key[:14] + "...",
        }

    @registry.register_tool(
        name="git_commit_and_push",
        description="Stage changes in repo/, commit with message, and push to origin main.",
        inputSchema={
            "type": "object",
            "properties": {"message": {"type": "string"}},
            "required": ["message"],
            "additionalProperties": False,
        },
        idempotent=True,
    )
    def git_commit_and_push(message: str) -> dict[str, Any]:
        subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True, capture_output=True)
        commit = subprocess.run(
            ["git", "-C", str(repo_dir), "commit", "-m", message],
            check=False,
            capture_output=True,
            text=True,
        )
        push = subprocess.run(
            ["git", "-C", str(repo_dir), "push", "origin", "main"],
            check=False,
            capture_output=True,
            text=True,
        )
        return {
            "committed": commit.returncode == 0 or "nothing to commit" in (commit.stdout + commit.stderr),
            "pushed": push.returncode == 0,
            "output": (commit.stdout + push.stdout + push.stderr).strip()[-1000:],
        }

    return registry

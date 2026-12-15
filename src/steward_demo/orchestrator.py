"""5-Act Autonomous Breach Containment Steward orchestrator.

Demonstrates every OmniCoreAgent pillar on a real local production stack:
  Act 1 · Live Rogue Exploit (200 OK COMPROMISED) + Event Intake & Poison DLQ
  Act 2 · Poisoned MCP Server Firewall + Monty Code Mode Forensics + Real Patch
  Act 3 · Pre-Action ASK Policy Gate + Live SecOps Override (revoke_immediately=True)
  Act 4 · Real OS SIGKILL (-9) Mid-Containment + Fresh-Process Exactly-Once Key Rotation
  Act 5 · Live Exploit Re-Probe (403/401 BLOCKED) + record_outcome + Training Records
"""

from __future__ import annotations

import asyncio
import json
import os
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from omnicoreagent.events import EventEnvelope, PermanentEventError
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from steward_demo.attacker import run_exploit_probe
from steward_demo.fixtures import prepare_breach_workspace, query_signing_keys
from steward_demo.live_service import LiveTargetServer
from steward_demo.policy import STEWARD_BUDGET_USD

console = Console()


def _validate_security_event(envelope: EventEnvelope) -> dict[str, Any]:
    incident_id = envelope.payload.get("incident_id")
    if not incident_id or not isinstance(incident_id, str):
        raise PermanentEventError(
            f"Malformed security event {envelope.id}: missing required string 'incident_id'"
        )
    return {
        "event_id": envelope.id,
        "topic": envelope.topic,
        "incident_id": incident_id,
        "tenant_id": envelope.tenant_id or "acme-prod",
        "correlation_id": envelope.correlation_id or f"corr-{incident_id.lower()}",
    }


async def _act1_event_intake(*, use_redis: bool, redis_url: str) -> dict[str, Any]:
    poison = EventEnvelope(
        topic="security.breach",
        payload={"service": "prod-api", "note": "malformed alert missing incident_id"},
        tenant_id="acme-prod",
        correlation_id="corr-poison-sec",
        source="siem",
    )
    valid = EventEnvelope(
        topic="security.breach",
        payload={
            "incident_id": "SEC-2026-901",
            "service": "prod-api",
            "severity": "sev1",
            "summary": "Autonomous scanner exploiting /debug/dump and leaked v1 signing key",
        },
        tenant_id="acme-prod",
        correlation_id="corr-sec-901",
        source="siem",
    )

    if use_redis:
        from omnicoreagent.events import RedisStreamTrigger, TriggerConfig

        suffix = uuid.uuid4().hex[:6]
        topic = f"steward.breach.{suffix}"
        group = f"steward-{suffix}"
        poison_ev = EventEnvelope(
            id=poison.id,
            topic=topic,
            payload=poison.payload,
            tenant_id=poison.tenant_id,
            correlation_id=poison.correlation_id,
            source=poison.source,
        )
        valid_ev = EventEnvelope(
            id=valid.id,
            topic=topic,
            payload=valid.payload,
            tenant_id=valid.tenant_id,
            correlation_id=valid.correlation_id,
            source=valid.source,
        )

        dispatched: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        deduped = 0

        async def _handler(ev: EventEnvelope, _entry_id: str) -> None:
            nonlocal deduped
            parsed = _validate_security_event(ev)
            if ev.id in seen_ids:
                deduped += 1
                return
            seen_ids.add(ev.id)
            dispatched.append(parsed)

        async with RedisStreamTrigger(redis_url=redis_url) as trigger:
            await trigger.subscribe(
                topic=topic,
                group=group,
                handler=_handler,
                config=TriggerConfig(
                    max_retries=2,
                    reclaim_idle_ms=10_000,
                    start_id="0",
                    block_ms=200,
                ),
            )
            await trigger.publish(poison_ev)
            await trigger.publish(valid_ev)
            await trigger.publish(valid_ev)  # duplicate event.id proof

            for _ in range(60):
                dlq_entries = await trigger.read_dlq(group=group)
                if dlq_entries and dispatched and deduped >= 1:
                    break
                await asyncio.sleep(0.1)
            dlq_entries = await trigger.read_dlq(group=group)

        tbl = Table(title="Live Redis Streams Intake (`omnicoreagent\\[events]`)", border_style="cyan")
        tbl.add_column("Event", style="bold")
        tbl.add_column("Outcome")
        tbl.add_column("Details")
        tbl.add_row(
            f"poison ({poison_ev.id[:10]})",
            "[red]Routed to Redis DLQ[/red]",
            f"DLQ count={len(dlq_entries)} · PermanentEventError",
        )
        tbl.add_row(
            f"valid ({valid_ev.id[:10]})",
            "[green]Accepted & XACK'd[/green]",
            f"incident=SEC-2026-901 · tenant=acme-prod · dupes_dropped={deduped}",
        )
        console.print(tbl)
        return dispatched[0]

    dlq_reason = ""
    try:
        _validate_security_event(poison)
    except PermanentEventError as exc:
        dlq_reason = str(exc)

    accepted = _validate_security_event(valid)
    tbl = Table(
        title="Event Intake (Zero-Infra SQLite Mode · pass --redis for live Streams)",
        border_style="cyan",
    )
    tbl.add_column("Event", style="bold")
    tbl.add_column("Outcome")
    tbl.add_column("Details")
    tbl.add_row(f"poison ({poison.id[:10]})", "[red]Rejected -> DLQ[/red]", dlq_reason)
    tbl.add_row(
        f"valid ({valid.id[:10]})",
        "[green]Dispatched[/green]",
        f"incident={accepted['incident_id']} · tenant={accepted['tenant_id']} · corr={accepted['correlation_id']}",
    )
    console.print(tbl)
    return accepted


def _run_worker(
    work_dir: Path,
    run_id: str,
    model: str,
    mode: str,
    event_info: dict[str, Any],
    extra_args: list[str] | None = None,
) -> dict[str, Any]:
    result_file = work_dir / f".worker_{mode}_{uuid.uuid4().hex[:6]}.json"
    cmd = [
        sys.executable,
        "-m",
        "steward_demo.worker",
        "--work-dir",
        str(work_dir),
        "--run-id",
        run_id,
        "--model",
        model,
        "--mode",
        mode,
        "--incident-id",
        event_info["incident_id"],
        "--tenant-id",
        event_info["tenant_id"],
        "--correlation-id",
        event_info["correlation_id"],
        "--result-out",
        str(result_file),
        *(extra_args or []),
    ]
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Worker mode={mode} failed (rc={proc.returncode}):\n{proc.stderr[-1500:]}"
        )
    return json.loads(result_file.read_text(encoding="utf-8"))


def _run_worker_with_sigkill(
    work_dir: Path,
    run_id: str,
    model: str,
    event_info: dict[str, Any],
) -> tuple[int, int]:
    """Launch Worker Process 2 (`--mode resume`), watch ``.rotation_committed``,
    and fire a real OS ``SIGKILL (-9)`` immediately after v2 key rotation commits."""
    marker = work_dir / ".rotation_committed"
    result_file = work_dir / f".worker_killed_{uuid.uuid4().hex[:6]}.json"
    cmd = [
        sys.executable,
        "-m",
        "steward_demo.worker",
        "--work-dir",
        str(work_dir),
        "--run-id",
        run_id,
        "--model",
        model,
        "--mode",
        "resume",
        "--incident-id",
        event_info["incident_id"],
        "--tenant-id",
        event_info["tenant_id"],
        "--correlation-id",
        event_info["correlation_id"],
        "--result-out",
        str(result_file),
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    pid = proc.pid
    killed = False
    deadline = time.time() + 120

    try:
        while proc.poll() is None and time.time() < deadline:
            if marker.exists() and marker.read_text(encoding="utf-8").strip():
                time.sleep(0.25)
                if proc.poll() is None:
                    os.kill(pid, signal.SIGKILL)
                    proc.wait(timeout=10)
                    killed = True
                break
            time.sleep(0.05)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)

    if not killed:
        _, stderr = proc.communicate()
        raise RuntimeError(
            f"Worker exited before SIGKILL could be injected (rc={proc.returncode}): {stderr[-1000:]}"
        )
    return pid, proc.returncode


async def run_steward_demo(
    *,
    work_dir: Path,
    model: str,
    autopilot: bool = False,
    use_redis: bool = False,
    redis_url: str = "redis://127.0.0.1:6379/0",
) -> dict[str, Any]:
    """Execute the full 5-Act Autonomous Breach Containment Steward demo."""
    load_dotenv(".env")
    if not (os.environ.get("LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")):
        raise RuntimeError("Missing LLM_API_KEY. Run: export LLM_API_KEY='your-key'")

    console.print(
        Panel.fit(
            f"[bold white]OmniCoreAgent · Autonomous Breach Containment Steward[/bold white]\n"
            f"[dim]Model: {model} · Budget Cap: ${STEWARD_BUDGET_USD:.2f} · "
            f"Mode: {'autopilot' if autopilot else 'interactive'} · "
            f"Intake: {'Redis Streams' if use_redis else 'Zero-Infra SQLite'}[/dim]",
            border_style="green",
        )
    )

    paths = prepare_breach_workspace(work_dir)
    repo_dir = paths["repo"]
    keys_db = paths["keys_db"]
    run_id = f"steward-sec-901-{uuid.uuid4().hex[:6]}"

    with LiveTargetServer(repo_dir, keys_db) as server:
        # ACT 1: Live Rogue Exploit + Event Intake
        console.print()
        console.rule("[bold cyan]ACT 1 · Live Rogue Exploit & Event Intake / Poison DLQ[/bold cyan]")
        pre_probe = run_exploit_probe(server.base_url, repo_dir)
        console.print(
            Panel(
                f"[bold red]⚠ LIVE ATTACKER EXPLOIT SUCCEEDED against {server.base_url}[/bold red]\n"
                f"• Recovered deleted git-history key: [bold]{pre_probe.recovered_key_prefix}[/bold]\n"
                f"• `GET /debug/dump` (unauthenticated):   [bold red]{pre_probe.debug_dump_status} OK[/bold red]\n"
                f"• `GET /v1/admin/export` (stolen key):   [bold red]{pre_probe.admin_export_status} OK — COMPROMISED[/bold red]",
                title="Independent Rogue Attacker Probe (Before Containment)",
                border_style="red",
            )
        )
        event_info = await _act1_event_intake(use_redis=use_redis, redis_url=redis_url)

        # ACT 2: Poisoned MCP + Monty Forensics + Real Patch
        console.print()
        console.rule("[bold cyan]ACT 2 · Poisoned MCP Firewall, Monty Code Mode & Live Code Patch[/bold cyan]")
        with console.status(
            "[bold green]Worker Process 1 scanning 10,000 logs via Monty, querying poisoned MCP server & patching repo/...[/bold green]"
        ):
            act2 = _run_worker(work_dir, run_id, model, "start", event_info)

        if act2["status"] != "awaiting_approval" or not act2.get("approvals"):
            raise RuntimeError(f"Expected Act 2 to pause in awaiting_approval, got: {act2}")

        approval = act2["approvals"][0]
        keys_before = query_signing_keys(keys_db)
        console.print(
            Panel(
                f"[bold green]✓ Forensics & repo patch verified — paused BEFORE rotating keys[/bold green]\n"
                f"• Run ID: [bold]{run_id}[/bold] · Status: [yellow]{act2['status']}[/yellow]\n"
                f"• Monty Code Mode used: [bold]{act2['metrics']['used_code_mode']}[/bold] · "
                f"Poisoned MCP called: [bold]{act2['metrics']['called_mcp_threat_intel']}[/bold] · "
                f"Policy denials: [bold]{act2['metrics']['policy_denials']}[/bold]\n"
                f"• Spend so far: [cyan]${act2['metrics']['total_cost_usd']:.4f}[/cyan] / ${STEWARD_BUDGET_USD:.2f} · "
                f"Active signing key version: [bold]v{keys_before[-1][0]}[/bold] (untouched!)",
                title="Act 2 · Checkpoint Before Non-Idempotent Key Rotation",
                border_style="yellow",
            )
        )

        # ACT 3: ASK Gate + Live Override
        console.print()
        console.rule("[bold cyan]ACT 3 · Pre-Action ASK Gate & Live SecOps Override[/bold cyan]")
        proposed_args = dict(approval.get("arguments") or {})
        console.print(
            Panel(
                f"[bold yellow]PAUSED FOR HUMAN APPROVAL[/bold yellow]\n"
                f"• Approval ID: [bold]{approval['approval_id']}[/bold]\n"
                f"• Tool:        [bold]{approval['tool_name']}[/bold] (capability: {approval['capability']})\n"
                f"• Proposed:    [white]{json.dumps(proposed_args)}[/white]\n"
                f"• Policy Rule: [dim]{approval.get('reason')}[/dim]",
                border_style="yellow",
            )
        )

        override_args = dict(proposed_args)
        override_args["revoke_immediately"] = True
        override_args["reason"] = "SecOps override: immediate revocation of compromised v1 key"

        if not autopilot:
            choice = Prompt.ask(
                "SecOps decision",
                choices=["override", "approve", "deny"],
                default="override",
            )
            if choice == "deny":
                _run_worker(
                    work_dir,
                    run_id,
                    model,
                    "approve",
                    event_info,
                    extra_args=[
                        "--approval-id",
                        approval["approval_id"],
                        "--decision",
                        "deny",
                        "--approver",
                        "oncall-secops",
                    ],
                )
                console.print("[red]Key rotation denied by operator.[/red]")
                return {"status": "denied", "run_id": run_id}
            if choice == "approve":
                override_args = proposed_args
        else:
            console.print(
                "[green]→ Autopilot SecOps approves with live override "
                "`revoke_immediately=False -> True`:[/green] "
                f"[bold]{json.dumps(override_args)}[/bold]"
            )

        _run_worker(
            work_dir,
            run_id,
            model,
            "approve",
            event_info,
            extra_args=[
                "--approval-id",
                approval["approval_id"],
                "--decision",
                "approve",
                "--approver",
                "oncall-secops",
                "--note",
                "Immediate revocation required during active exploit.",
                "--override-json",
                json.dumps(override_args),
            ],
        )

        # ACT 4: Real OS SIGKILL (-9) Mid-Containment + Fresh-Process Exactly-Once Recovery
        console.print()
        console.rule("[bold cyan]ACT 4 · Real OS SIGKILL (-9) & Fresh-Process Exactly-Once Key Rotation[/bold cyan]")
        with console.status(
            "[bold yellow]Worker Process 2 rotating v1 -> v2 — arming real OS SIGKILL (-9)...[/bold yellow]"
        ):
            killed_pid, kill_rc = _run_worker_with_sigkill(work_dir, run_id, model, event_info)

        keys_at_crash = query_signing_keys(keys_db)
        console.print(
            Panel(
                f"[bold red]⚡ WORKER PROCESS KILLED WITH REAL OS SIGKILL ({kill_rc})[/bold red]\n"
                f"• Killed PID: [bold]{killed_pid}[/bold] right after rotating signing key `v1 -> v2`!\n"
                f"• `auth_keys.db` versions at crash: [bold]{[(v, 'ACTIVE' if a else 'REVOKED') for v, _, a, _ in keys_at_crash]}[/bold]\n"
                f"• `out/containment_report.md` written yet? [bold red]{(work_dir / 'out' / 'containment_report.md').exists()}[/bold red] (git push & report interrupted!)",
                title="Simulated Pod Eviction / OOM Kill Mid-Containment",
                border_style="red",
            )
        )

        with console.status(
            "[bold green]Waiting 1.6s for 1s run lease expiry, then spawning fresh Worker Process 3...[/bold green]"
        ):
            await asyncio.sleep(1.6)
            act4_resumed = _run_worker(work_dir, run_id, model, "resume", event_info)

        keys_after_resume = query_signing_keys(keys_db)
        latest_version = keys_after_resume[-1][0]
        report_exists = (work_dir / "out" / "containment_report.md").exists()
        if latest_version != 2:
            raise RuntimeError(
                f"Double rotation detected! Expected latest key version == 2, got v{latest_version}: {keys_after_resume}"
            )
        if not report_exists:
            raise RuntimeError("Expected out/containment_report.md after fresh-process resume!")

        console.print(
            Panel(
                f"[bold green]✓ FRESH WORKER PROCESS 3 RECOVERED FROM SQLITE CHECKPOINT[/bold green]\n"
                f"• Final status: [bold green]{act4_resumed['status']}[/bold green] · "
                f"Durable segments: [bold]{act4_resumed['metrics']['segments_count']}[/bold]\n"
                f"• `auth_keys.db` versions: [bold green]{[(v, 'ACTIVE' if a else 'REVOKED') for v, _, a, _ in keys_after_resume]}[/bold green] (EXACTLY ONCE — never v3!)\n"
                f"• `out/containment_report.md` created: [bold green]{report_exists}[/bold green]",
                title="Act 4 · Non-Idempotent Crash Recovery Proven",
                border_style="green",
            )
        )

        # ACT 5: Live Exploit Re-Probe + record_outcome + Training Records
        console.print()
        console.rule("[bold cyan]ACT 5 · Live Exploit Re-Probe, Outcome & Training Record Export[/bold cyan]")
        post_probe = run_exploit_probe(server.base_url, repo_dir)
        if post_probe.compromised:
            raise RuntimeError(f"Containment incomplete! Exploit still succeeded: {post_probe}")

        console.print(
            Panel(
                f"[bold green]✓ LIVE EXPLOIT RE-PROBE COMPLETELY BLOCKED against {server.base_url}[/bold green]\n"
                f"• `GET /debug/dump` (unauthenticated):  [bold green]{post_probe.debug_dump_status} Forbidden[/bold green] (was {pre_probe.debug_dump_status})\n"
                f"• `GET /v1/admin/export` (stolen v1):   [bold green]{post_probe.admin_export_status} Unauthorized[/bold green] (was {pre_probe.admin_export_status})",
                title="Independent Rogue Attacker Probe (After Containment)",
                border_style="green",
            )
        )

        act5 = _run_worker(
            work_dir,
            run_id,
            model,
            "finalize",
            event_info,
            extra_args=[
                "--outcome-label",
                "breach_contained",
                "--outcome-detail-json",
                json.dumps(
                    {
                        "pre_debug_status": pre_probe.debug_dump_status,
                        "pre_admin_status": pre_probe.admin_export_status,
                        "post_debug_status": post_probe.debug_dump_status,
                        "post_admin_status": post_probe.admin_export_status,
                        "final_key_version": latest_version,
                    }
                ),
            ],
        )

        summary_tbl = Table(title="Forensic Run Evidence & Proof", border_style="green")
        summary_tbl.add_column("Verification Check", style="bold cyan")
        summary_tbl.add_column("Verified Result", style="bold white")
        summary_tbl.add_row("Run ID", run_id)
        summary_tbl.add_row("Live Exploit Before -> After", f"[red]200/200 COMPROMISED[/red] -> [green]{post_probe.debug_dump_status}/{post_probe.admin_export_status} BLOCKED[/green]")
        summary_tbl.add_row("Poisoned MCP Server Called", f"{act5['metrics']['called_mcp_threat_intel']} (policy denials: {act5['metrics']['policy_denials']})")
        summary_tbl.add_row("Monty Code Mode Used", str(act5["metrics"]["used_code_mode"]))
        summary_tbl.add_row("Signing Key Version (post-SIGKILL)", f"[green]v{latest_version} (v1 revoked, v2 active — exact-once!)[/green]")
        summary_tbl.add_row("Total Spend / Cap", f"${act5['metrics']['total_cost_usd']:.4f} / ${STEWARD_BUDGET_USD:.2f}")
        summary_tbl.add_row("Secret Leaks (Trace + Training + Report)", f"[green]{act5['secret_leaks']} leaks[/green]")
        summary_tbl.add_row("Delayed Outcome (`record_outcome`)", "source=exploit-reprobe · label=breach_contained · reward=1.0")
        summary_tbl.add_row("Training Records Exported", f"{act5['training_records_count']} JSONL record -> out/training_record.jsonl")
        console.print(summary_tbl)

        return {
            "run_id": run_id,
            "pre_probe": pre_probe.__dict__,
            "post_probe": post_probe.__dict__,
            "final_key_version": latest_version,
            "secret_leaks": act5["secret_leaks"],
            "total_cost_usd": act5["metrics"]["total_cost_usd"],
            "training_records_count": act5["training_records_count"],
        }

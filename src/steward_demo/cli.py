"""CLI entrypoint for the Production Ops Steward reference application."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

from steward_demo.orchestrator import run_steward_demo


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="steward-demo",
        description="5-Act Production Ops Steward powered by OmniCoreAgent",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run the 5-Act Production Ops Steward demo")
    run_p.add_argument(
        "--model",
        default=os.environ.get("STEWARD_MODEL", "gpt-6.1-terra"),
        help="OpenAI model name (default: gpt-6.1-terra)",
    )
    run_p.add_argument(
        "--work-dir",
        default=".steward-run",
        help="Workspace directory created for the demo run (default: .steward-run)",
    )
    run_p.add_argument(
        "--autopilot",
        action="store_true",
        help="Auto-approve Act 3 with an SRE override (ideal for non-interactive runs & recordings)",
    )
    run_p.add_argument(
        "--redis",
        action="store_true",
        help="Use live Redis Streams (`omnicoreagent[events]`) in Act 1 instead of zero-infra local mode",
    )
    run_p.add_argument(
        "--redis-url",
        default=os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0"),
        help="Redis URL when --redis is set (default: redis://127.0.0.1:6379/0)",
    )

    args = parser.parse_args(argv)
    if args.command == "run":
        asyncio.run(
            run_steward_demo(
                work_dir=Path(args.work_dir).resolve(),
                model=args.model,
                autopilot=args.autopilot,
                use_redis=args.redis,
                redis_url=args.redis_url,
            )
        )
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())

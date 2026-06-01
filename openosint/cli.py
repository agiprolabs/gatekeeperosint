# openosint/cli.py
"""CLI parser and router for consolidated OpenOSINT commands."""

import argparse
import asyncio
import sys
from typing import Any, List

import aiohttp

from openosint.exceptions import OpenOSINTError
from openosint.orchestrator import OSINTOrchestrator


async def run_lookup(action: str, target: str, **kwargs: Any) -> None:
    """Execute target lookup via the orchestrator and display the formatted output."""
    orchestrator = OSINTOrchestrator()
    async with aiohttp.ClientSession() as session:
        try:
            if action == "identity":
                deep_research = kwargs.get("deep_research", False)
                report = await orchestrator.lookup_identity(target, session, deep_research=deep_research)
            elif action == "infrastructure":
                report = await orchestrator.lookup_infrastructure(target, session)
            elif action == "exposure":
                report = await orchestrator.lookup_exposure(target, session)
            elif action == "reputation":
                report = await orchestrator.lookup_reputation(target, session)
            else:
                print(f"Error: unsupported action '{action}'", file=sys.stderr)
                sys.exit(1)

            print(report.raw_output)
        except OpenOSINTError as exc:
            print(f"Scan error: {exc}", file=sys.stderr)
            sys.exit(1)
        except Exception as exc:
            print(f"Unexpected error: {exc}", file=sys.stderr)
            sys.exit(1)

def main(args: List[str] | None = None) -> None:
    """CLI Main Entrypoint."""
    parser = argparse.ArgumentParser(
        description="Unified OSINT framework using consolidated API backends."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # identity
    identity_cmd = subparsers.add_parser("identity", help="Perform reverse identity profiling.")
    identity_cmd.add_argument("target", help="Email, phone, name, or username to search.")
    identity_cmd.add_argument(
        "--deep-research", action="store_true", help="Enable deep digital identity expansion."
    )

    # infrastructure
    infra_cmd = subparsers.add_parser("infrastructure", help="Inspect DNS, email spoofing, and port status.")
    infra_cmd.add_argument("target", help="IP address or Domain name.")

    # exposure
    exposure_cmd = subparsers.add_parser("exposure", help="Search data breach leak details.")
    exposure_cmd.add_argument("target", help="Target email address.")

    # reputation
    reputation_cmd = subparsers.add_parser("reputation", help="Verify IP or domain trust levels.")
    reputation_cmd.add_argument("target", help="IP, Domain, File Hash, or URL to evaluate.")

    # mcp
    subparsers.add_parser("mcp", help="Start the Model Context Protocol (MCP) server.")

    # repl
    subparsers.add_parser("repl", help="Start the interactive natural-language REPL shell.")

    # web
    web_cmd = subparsers.add_parser("web", help="Launch the local web dashboard.")
    web_cmd.add_argument("--host", default="127.0.0.1", help="Binding host (default: 127.0.0.1)")
    web_cmd.add_argument("--port", type=int, default=8080, help="Port to listen on (default: 8080)")
    web_cmd.add_argument("--no-browser", action="store_true", help="Do not open a browser window.")

    parsed = parser.parse_args(args)

    if parsed.command in ("identity", "infrastructure", "exposure", "reputation"):
        kwargs = {}
        if parsed.command == "identity":
            kwargs["deep_research"] = parsed.deep_research
        asyncio.run(run_lookup(parsed.command, parsed.target, **kwargs))

    elif parsed.command == "mcp":
        from openosint.mcp_server import main as run_mcp
        run_mcp()

    elif parsed.command == "repl":
        from openosint.repl import main as run_repl
        run_repl()

    elif parsed.command == "web":
        from openosint.web_server import serve_async
        asyncio.run(serve_async(host=parsed.host, port=parsed.port, no_browser=parsed.no_browser))

if __name__ == "__main__":
    main()

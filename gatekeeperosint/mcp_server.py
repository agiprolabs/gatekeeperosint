# gatekeeperosint/mcp_server.py
"""OpenOSINT MCP Server exposing the consolidated 4-tool control plane."""

import asyncio
import logging
from typing import Any, Dict, List

import aiohttp
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, TextContent, Tool

from gatekeeperosint.exceptions import OpenOSINTError
from gatekeeperosint.orchestrator import OSINTOrchestrator

logging.basicConfig(level=logging.INFO, format="[MCP] %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

app = Server("gatekeeperosint")
orchestrator = OSINTOrchestrator()

@app.list_tools()
async def list_tools() -> List[Tool]:
    """Expose the 4 core entity-based tools to the client."""
    return [
        Tool(
            name="lookup_identity",
            description=(
                "Reverse lookup target identity across social profiles and search engines. "
                "Inputs can be email, phone number, name, or username."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Email, phone number, name, or username"},
                    "deep_research": {"type": "boolean", "description": "Enable full digital account profiling"},
                    "json_output": {"type": "boolean", "description": "Return structured Pydantic JSON instead of formatted text"},
                },
                "required": ["target"],
            },
        ),
        Tool(
            name="lookup_infrastructure",
            description="Inspect DNS structure, SPF/DMARC spoofing metrics, certificates, and port states for IPs or Domains.",
            inputSchema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "IP Address or Domain name"},
                    "json_output": {"type": "boolean", "description": "Return structured Pydantic JSON instead of formatted text"},
                },
                "required": ["target"],
            },
        ),
        Tool(
            name="lookup_exposure",
            description="Query public breach logs, leak databases, and paste archives for emails.",
            inputSchema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target email address"},
                    "json_output": {"type": "boolean", "description": "Return structured Pydantic JSON instead of formatted text"},
                },
                "required": ["target"],
            },
        ),
        Tool(
            name="lookup_reputation",
            description="Verify the reputation threat score and malware votes for an IP, Domain, Hash, or URL.",
            inputSchema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "IP, Domain, File Hash, or URL"},
                    "json_output": {"type": "boolean", "description": "Return structured Pydantic JSON instead of formatted text"},
                },
                "required": ["target"],
            },
        ),
        Tool(
            name="build_dossier",
            description="Recursively query and correlation-pivot to generate a complete fused target dossier graph.",
            inputSchema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Email, phone number, name, username, IP, domain, hash, or URL to seed the dossier"},
                    "max_depth": {"type": "integer", "description": "Maximum recursion depth (default: 2)", "minimum": 1, "maximum": 5},
                    "bypass_cache": {"type": "boolean", "description": "Set True to ignore cached results and query external APIs directly"},
                    "generate_markdown": {"type": "boolean", "description": "Set True to also generate a Markdown report in reports/ alongside the PDF"},
                    "allowed_scopes": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Compliance scopes: general, political_only, fcra_regulated, internal_only"
                    }
                },
                "required": ["target"],
            },
        ),
    ]

@app.call_tool()
async def call_tool(name: str, arguments: Dict[str, Any]) -> CallToolResult:
    """Orchestrate and call the correct OSINT lookup tool."""
    logger.info("MCP Tool Executing: %s | args: %s", name, arguments)
    target = arguments.get("target", "").strip()
    should_use_json = bool(arguments.get("json_output", False))

    if not target:
        return CallToolResult(
            content=[TextContent(type="text", text="Error: target parameter is required.")],
            isError=True,
        )

    scopes = arguments.get("allowed_scopes")
    if scopes is None:
        # Default to full access for local MCP control plane
        scopes = ["general", "internal_only", "fcra_regulated", "political_only"]

    async with aiohttp.ClientSession() as session:
        try:
            if name == "lookup_identity":
                deep_res = bool(arguments.get("deep_research", False))
                report = await orchestrator.lookup_identity(
                    target, session, deep_research=deep_res, allowed_scopes=scopes
                )
            elif name == "lookup_infrastructure":
                report = await orchestrator.lookup_infrastructure(
                    target, session, allowed_scopes=scopes
                )
            elif name == "lookup_exposure":
                report = await orchestrator.lookup_exposure(
                    target, session, allowed_scopes=scopes
                )
            elif name == "lookup_reputation":
                report = await orchestrator.lookup_reputation(
                    target, session, allowed_scopes=scopes
                )
            elif name == "build_dossier":
                max_depth = int(arguments.get("max_depth", 2))
                bypass_cache = bool(arguments.get("bypass_cache", False))
                gen_markdown = bool(arguments.get("generate_markdown", False))
                ttl_hours = 0 if bypass_cache else 168
                import json
                res_dossier = await orchestrator.build_dossier(
                    target, session, max_depth=max_depth, ttl_hours=ttl_hours, allowed_scopes=scopes, generate_markdown=gen_markdown
                )
                return CallToolResult(content=[TextContent(type="text", text=json.dumps(res_dossier, indent=2))], isError=False)
            else:
                raise ValueError(f"Unknown tool name: {name}")

            text = report.model_dump_json() if should_use_json else report.raw_output
            return CallToolResult(content=[TextContent(type="text", text=text)], isError=False)

        except OpenOSINTError as exc:
            logger.error("Domain logic error in tool %s: %s", name, exc)
            return CallToolResult(content=[TextContent(type="text", text=f"Scan error: {exc}")], isError=True)
        except Exception as exc:
            logger.exception("Unexpected system error executing %s.", name)
            return CallToolResult(content=[TextContent(type="text", text=f"System error: {exc}")], isError=True)

async def _serve() -> None:
    async with stdio_server() as (r, w):
        await app.run(r, w, app.create_initialization_options())

def main() -> None:
    """Main execution point for standard I/O server."""
    asyncio.run(_serve())

if __name__ == "__main__":
    main()

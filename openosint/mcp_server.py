# openosint/mcp_server.py
"""OpenOSINT MCP Server exposing the consolidated 4-tool control plane."""

import asyncio
import logging
from typing import Any, Dict, List

import aiohttp
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, TextContent, Tool

from openosint.exceptions import OpenOSINTError
from openosint.orchestrator import OSINTOrchestrator

logging.basicConfig(level=logging.INFO, format="[MCP] %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

app = Server("openosint")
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

    async with aiohttp.ClientSession() as session:
        try:
            if name == "lookup_identity":
                deep_res = bool(arguments.get("deep_research", False))
                report = await orchestrator.lookup_identity(target, session, deep_research=deep_res)
            elif name == "lookup_infrastructure":
                report = await orchestrator.lookup_infrastructure(target, session)
            elif name == "lookup_exposure":
                report = await orchestrator.lookup_exposure(target, session)
            elif name == "lookup_reputation":
                report = await orchestrator.lookup_reputation(target, session)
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

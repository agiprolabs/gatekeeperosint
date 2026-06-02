# tests/test_mcp_server_integration.py
"""Integration test ensuring the stdio MCP server is fully discoverable and executable."""

import os
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

@pytest.mark.asyncio
async def test_mcp_server_stdio_communication():
    """Verify tool discovery, schema matching, and execution under Stdio pipes."""
    server_params = StdioServerParameters(
        command="uv",
        args=["run", "gatekeeperosint-mcp"],
        env=os.environ.copy() # Inherit active environment configuration
    )
    
    async with stdio_client(server_params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            # 1. Initialize the session protocol
            await session.initialize()
            
            # 2. Assert tools are correctly defined and match schemas
            tools_result = await session.list_tools()
            assert len(tools_result.tools) == 5
            
            tool_names = {tool.name for tool in tools_result.tools}
            assert "lookup_identity" in tool_names
            assert "lookup_infrastructure" in tool_names
            assert "lookup_exposure" in tool_names
            assert "lookup_reputation" in tool_names
            assert "build_dossier" in tool_names

            # 3. Call lookup_infrastructure for local loopback verification
            tool_call = await session.call_tool(
                "lookup_infrastructure",
                arguments={"target": "8.8.8.8"}
            )
            
            assert tool_call.isError is False
            assert len(tool_call.content) > 0
            assert "IP: 8.8.8.8" in tool_call.content[0].text

            # 4. Call build_dossier tool verification
            dossier_call = await session.call_tool(
                "build_dossier",
                arguments={"target": "8.8.8.8", "max_depth": 1}
            )
            assert dossier_call.isError is False
            assert len(dossier_call.content) > 0
            import json
            res = json.loads(dossier_call.content[0].text)
            assert res["seed"] == "8.8.8.8"
            assert "graph" in res


# tests/test_mcp_sse_integration.py
"""Test client executing MCP protocol queries over live HTTP/SSE connections."""

import asyncio
import sys
from mcp import ClientSession
from mcp.client.sse import sse_client

async def run_sse_test():
    url = "http://localhost:8080/sse"
    print(f"Connecting to live SSE stream at {url}...")
    
    try:
        async with sse_client(url) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                print("Establishing JSON-RPC session context...")
                await session.initialize()
                
                print("Querying MCP tool index...")
                tools_res = await session.list_tools()
                print(f"\n[Success] Exposing {len(tools_res.tools)} tools over SSE:")
                for tool in tools_res.tools:
                    print(f"  • {tool.name}: {tool.description[:60]}...")
                
                print("\nInvoking 'lookup_infrastructure' for IP '8.8.8.8' over SSE transport...")
                tool_call = await session.call_tool(
                    "lookup_infrastructure",
                    arguments={"target": "8.8.8.8"}
                )
                
                print(f"\n[Result] isError={tool_call.isError}")
                for content in tool_call.content:
                    print("-" * 50)
                    print(content.text)
                    print("-" * 50)
                    
    except Exception as exc:
        print(f"[Error] SSE connection failed: {exc}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    asyncio.run(run_sse_test())

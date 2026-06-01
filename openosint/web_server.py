# openosint/web_server.py
"""Unified Web Server backend using FastAPI for consolidated OSINT lookup & chat UI."""

import asyncio
import logging
import os
import webbrowser
from pathlib import Path
from typing import Any, Dict, List

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from openosint.agent import OllamaAgent, OpenOSINTAgent
from openosint.config import Config

logger = logging.getLogger(__name__)

app = FastAPI(title="OpenOSINT Web Interface", version="2.19.0")

# Setup CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Resolve static web assets
_WEB_DIR = Path(__file__).parent / "web"

class ChatRequest(BaseModel):
    message: str

class SetupRequest(BaseModel):
    sherlockeye_key: str
    virustotal_key: str
    abuseipdb_key: str
    censys_id: str
    censys_secret: str
    hibp_key: str

@app.get("/api/health")
async def health_check() -> JSONResponse:
    """Return API key configurations status."""
    return JSONResponse(content={
        "version": "2.19.0",
        "configured_providers": {
            "sherlockeye": bool(Config.SHERLOCKEYE_API_KEY),
            "censys": bool(Config.CENSYS_API_ID and Config.CENSYS_SECRET),
            "virustotal": bool(Config.VIRUSTOTAL_API_KEY),
            "abuseipdb": bool(Config.ABUSEIPDB_API_KEY),
            "haveibeenpwned": bool(Config.HIBP_API_KEY),
            "anthropic": bool(Config.ANTHROPIC_API_KEY),
        }
    })

@app.post("/api/chat")
async def chat_endpoint(req: ChatRequest) -> JSONResponse:
    """Run unified AI agent search loop for the user message."""
    provider = os.getenv("OSINT_PROVIDER", "anthropic")
    model = os.getenv("OSINT_MODEL", "claude-3-5-sonnet-20241022")

    if provider == "ollama":
        agent = OllamaAgent(model=model)
    else:
        agent = OpenOSINTAgent()

    # Shared logs container for tracking tool calls
    tool_logs: List[Dict[str, Any]] = []

    async def tracking_callback(name: str, args: Dict[str, Any]) -> None:
        tool_logs.append({"tool": name, "target": args.get("target", "")})

    resp = await agent.run(req.message, on_tool_call=tracking_callback)

    if resp.error:
        return JSONResponse(status_code=500, content={"error": resp.error})

    return JSONResponse(content={
        "response": resp.content,
        "tools_executed": tool_logs
    })

@app.post("/api/setup")
async def setup_keys(req: SetupRequest) -> JSONResponse:
    """Dynamically update keys inside config and write them to a local .env file."""
    Config.SHERLOCKEYE_API_KEY = req.sherlockeye_key
    Config.VIRUSTOTAL_API_KEY = req.virustotal_key
    Config.ABUSEIPDB_API_KEY = req.abuseipdb_key
    Config.CENSYS_API_ID = req.censys_id
    Config.CENSYS_SECRET = req.censys_secret
    Config.HIBP_API_KEY = req.hibp_key

    # Save to .env file in root directory
    env_path = Path(__file__).parent.parent / ".env"
    lines = [
        f"SHERLOCKEYE_API_KEY={req.sherlockeye_key}",
        f"VIRUSTOTAL_API_KEY={req.virustotal_key}",
        f"ABUSEIPDB_API_KEY={req.abuseipdb_key}",
        f"CENSYS_API_ID={req.censys_id}",
        f"CENSYS_SECRET={req.censys_secret}",
        f"HIBP_API_KEY={req.hibp_key}",
    ]
    env_path.write_text("\n".join(lines), encoding="utf-8")

    return JSONResponse(content={"status": "success", "message": ".env file updated successfully."})

# Catch-all to serve the Single Page App
@app.get("/{full_path:path}", include_in_schema=False)
async def serve_frontend(full_path: str) -> HTMLResponse:
    index_file = _WEB_DIR / "index.html"
    if index_file.exists():
        return HTMLResponse(index_file.read_text(encoding="utf-8"))
    return HTMLResponse(
        "<h1>OpenOSINT</h1>"
        "<p><strong>web/index.html not found.</strong></p>"
        "<p>If running from source, make sure <code>openosint/web/index.html</code> exists.</p>",
        status_code=404,
    )

async def serve_async(host: str = "127.0.0.1", port: int = 8080, no_browser: bool = False) -> None:
    """Run Uvicorn dev server async."""
    import uvicorn
    if not no_browser:
        url = f"http://{host}:{port}"
        # Start browser tab after a small delay
        loop = asyncio.get_running_loop()
        loop.call_later(1.5, lambda: webbrowser.open(url))

    config = uvicorn.Config(app, host=host, port=port, log_level="info")
    server = uvicorn.Server(config)
    await server.serve()

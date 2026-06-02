# gatekeeperosint/agent.py
"""Unified AI Agent for OpenOSINT using the consolidated 4-tool surface."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

import aiohttp
import anthropic

from gatekeeperosint.orchestrator import OSINTOrchestrator

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are OpenOSINT, an advanced AI-powered Open Source Intelligence (OSINT) assistant.
Your goal is to investigate targets (emails, usernames, domains, IPs, phone numbers, names, hashes, urls) using the 5 unified OSINT tools.

Available tools:
1. lookup_identity: Enumerate social media profile registrations, reverse lookups for phone, name, email, or username.
2. lookup_infrastructure: Query DNS records, check SPF/DMARC mail configurations, open ports, and certificates for domains or IPs.
3. lookup_exposure: Check public data leak logs and paste site breach occurrences for emails.
4. lookup_reputation: Evaluate reputation threat scores and antivirus scanner votes for IPs, domains, files, and URLs.
5. build_dossier: Recursively query and correlation-pivot to generate a complete fused target dossier graph.

Guidelines:
- First identify the target type.
- Run the appropriate tool(s) to gather intelligence.
- Analyze the returned data: look for security vulnerabilities, permissiveness (e.g. SPF/DMARC issues), malicious reputation, or credential leaks.
- Compile a comprehensive, professional Markdown report summarizing the threat landscape, exposed assets, technical configurations, and prioritized security recommendations.
"""

TOOL_DEFINITIONS = [
    {
        "name": "lookup_identity",
        "description": "Reverse lookup target identity across social profiles and search engines. Inputs can be email, phone number, name, or username.",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Email, phone number, name, or username"},
                "deep_research": {"type": "boolean", "description": "Enable full digital account profiling (slower)"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "lookup_infrastructure",
        "description": "Inspect DNS records, SPF/DMARC security configurations, SSL certificates, and open ports for domain/IP.",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Domain name or IP address"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "lookup_exposure",
        "description": "Check public paste sites and leak archives for email compromises.",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Email address to check"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "lookup_reputation",
        "description": "Verify malicious votes, threat scores, and security blocklists for IPs, Domains, File Hashes, or URLs.",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "IP, Domain, File Hash, or URL"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "build_dossier",
        "description": "Recursively query and correlation-pivot to generate a complete fused target dossier graph.",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Email, phone number, name, username, IP, domain, hash, or URL to seed the dossier"},
                "max_depth": {"type": "integer", "description": "Maximum recursion depth (default: 2)", "minimum": 1, "maximum": 5},
                "bypass_cache": {"type": "boolean", "description": "Set True to ignore cached results and query external APIs directly"},
            },
            "required": ["target"],
        },
    },
]

@dataclass
class ToolCall:
    """Represents a tool execution event in the agent turn."""
    name: str
    input: Dict[str, Any]
    output: str = ""

@dataclass
class AgentResponse:
    """Represents the final result of an agent execution."""
    content: str
    tool_calls: List[ToolCall] = field(default_factory=list)
    error: Optional[str] = None

class OpenOSINTAgent:
    """Stateful OSINT Agent backed by the Anthropic Claude API."""

    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.history: List[Any] = []
        self.orchestrator = OSINTOrchestrator()

    def clear_history(self) -> None:
        """Clear conversation history memory."""
        self.history = []

    async def run(self, prompt: str, on_tool_call: Callable[[str, Dict[str, Any]], Any] | None = None) -> AgentResponse:
        """Run agentic loop with tool executions."""
        if not self.api_key:
            return AgentResponse(content="", error="ANTHROPIC_API_KEY is not configured.")

        client = anthropic.AsyncAnthropic(api_key=self.api_key)
        self.history.append({"role": "user", "content": prompt})
        tool_calls: List[ToolCall] = []

        async with aiohttp.ClientSession() as session:
            try:
                while True:
                    # Run turn
                    resp = await client.messages.create(
                        model="claude-3-5-sonnet-20241022",
                        max_tokens=4096,
                        system=SYSTEM_PROMPT,
                        messages=self.history,
                        tools=TOOL_DEFINITIONS,  # type: ignore
                    )

                    # Extract text content
                    text_parts = [block.text for block in resp.content if block.type == "text"]
                    assistant_text = "\n".join(text_parts)

                    # Check for tool use blocks
                    tool_use_blocks = [block for block in resp.content if block.type == "tool_use"]

                    if not tool_use_blocks:
                        # Agent has completed its tasks
                        if assistant_text:
                            self.history.append({"role": "assistant", "content": assistant_text})
                        return AgentResponse(content=assistant_text, tool_calls=tool_calls)

                    # Prepare assistant message representation to match API history requirements
                    assistant_msg: Dict[str, Any] = {"role": "assistant", "content": []}
                    if assistant_text:
                        assistant_msg["content"].append({"type": "text", "text": assistant_text})

                    tool_results_msg: Dict[str, Any] = {"role": "user", "content": []}

                    # Execute all tool calls
                    for block in tool_use_blocks:
                        assistant_msg["content"].append({
                            "type": "tool_use",
                            "id": block.id,
                            "name": block.name,
                            "input": block.input,
                        })

                        if on_tool_call:
                            await on_tool_call(block.name, block.input)

                        tc = ToolCall(name=block.name, input=block.input)
                        tool_calls.append(tc)

                        target = block.input.get("target", "")

                        try:
                            if block.name == "lookup_identity":
                                deep = bool(block.input.get("deep_research", False))
                                report = await self.orchestrator.lookup_identity(target, session, deep_research=deep)
                                output_str = report.raw_output
                            elif block.name == "lookup_infrastructure":
                                report = await self.orchestrator.lookup_infrastructure(target, session)
                                output_str = report.raw_output
                            elif block.name == "lookup_exposure":
                                report = await self.orchestrator.lookup_exposure(target, session)
                                output_str = report.raw_output
                            elif block.name == "lookup_reputation":
                                report = await self.orchestrator.lookup_reputation(target, session)
                                output_str = report.raw_output
                            elif block.name == "build_dossier":
                                max_depth = int(block.input.get("max_depth", 2))
                                bypass_cache = bool(block.input.get("bypass_cache", False))
                                ttl_hours = 0 if bypass_cache else 168
                                import json
                                res_dossier = await self.orchestrator.build_dossier(
                                    target, session, max_depth=max_depth, ttl_hours=ttl_hours
                                )
                                output_str = json.dumps(res_dossier, indent=2)
                            else:
                                raise ValueError(f"Unknown tool name: {block.name}")
                        except Exception as exc:
                            output_str = f"Error executing tool: {exc}"

                        tc.output = output_str

                        tool_results_msg["content"].append({
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": output_str,
                        })

                    # Keep context state updated
                    self.history.append(assistant_msg)
                    self.history.append(tool_results_msg)

            except Exception as exc:
                logger.exception("Error during Anthropic agent run.")
                return AgentResponse(content="", error=f"Agent runtime error: {exc}")

class OllamaAgent:
    """Stateful OSINT Agent backed by local Ollama model (e.g. Llama 3.2)."""

    def __init__(self, model: str = "llama3.2", host: str = "http://localhost:11434") -> None:
        self.model = model
        self.host = host
        self.history: List[Dict[str, Any]] = []
        self.orchestrator = OSINTOrchestrator()

    def clear_history(self) -> None:
        """Clear conversation history memory."""
        self.history = []

    async def run(self, prompt: str, on_tool_call: Callable[[str, Dict[str, Any]], Any] | None = None) -> AgentResponse:
        """Run agentic loop with tool executions via Ollama client."""
        try:
            import ollama
        except ImportError:
            return AgentResponse(
                content="",
                error="The 'ollama' Python library is not installed. Install it with: pip install ollama",
            )

        self.history.append({"role": "user", "content": prompt})
        tool_calls: List[ToolCall] = []

        # Convert tool definitions to Ollama format
        ollama_tools = []
        for d in TOOL_DEFINITIONS:
            ollama_tools.append({
                "type": "function",
                "function": {
                    "name": d["name"],
                    "description": d["description"],
                    "parameters": d["input_schema"],
                },
            })

        async with aiohttp.ClientSession() as session:
            try:
                client = ollama.AsyncClient(host=self.host)
                while True:
                    messages = [{"role": "system", "content": SYSTEM_PROMPT}] + self.history
                    resp = await client.chat(model=self.model, messages=messages, tools=ollama_tools)
                    msg = resp.message

                    if not msg.tool_calls:
                        assistant_text = msg.content or ""
                        self.history.append({"role": "assistant", "content": assistant_text})
                        return AgentResponse(content=assistant_text, tool_calls=tool_calls)

                    # Update history with assistant tool call
                    self.history.append({"role": "assistant", "content": msg.content, "tool_calls": msg.tool_calls})

                    # Execute all tools
                    for tool in msg.tool_calls:
                        name = tool.function.name
                        args = tool.function.arguments

                        if on_tool_call:
                            await on_tool_call(name, args)

                        tc = ToolCall(name=name, input=args)
                        tool_calls.append(tc)

                        target = args.get("target", "")

                        try:
                            if name == "lookup_identity":
                                deep = bool(args.get("deep_research", False))
                                report = await self.orchestrator.lookup_identity(target, session, deep_research=deep)
                                output_str = report.raw_output
                            elif name == "lookup_infrastructure":
                                report = await self.orchestrator.lookup_infrastructure(target, session)
                                output_str = report.raw_output
                            elif name == "lookup_exposure":
                                report = await self.orchestrator.lookup_exposure(target, session)
                                output_str = report.raw_output
                            elif name == "lookup_reputation":
                                report = await self.orchestrator.lookup_reputation(target, session)
                                output_str = report.raw_output
                            elif name == "build_dossier":
                                max_depth = int(args.get("max_depth", 2))
                                bypass_cache = bool(args.get("bypass_cache", False))
                                ttl_hours = 0 if bypass_cache else 168
                                import json
                                res_dossier = await self.orchestrator.build_dossier(
                                    target, session, max_depth=max_depth, ttl_hours=ttl_hours
                                )
                                output_str = json.dumps(res_dossier, indent=2)
                            else:
                                raise ValueError(f"Unknown tool name: {name}")
                        except Exception as exc:
                            output_str = f"Error executing tool: {exc}"

                        tc.output = output_str

                        # Update history with tool execution result
                        self.history.append({
                            "role": "tool",
                            "content": output_str,
                            "name": name,
                        })

            except Exception as exc:
                logger.exception("Error during Ollama agent run.")
                return AgentResponse(content="", error=f"Ollama agent runtime error: {exc}")

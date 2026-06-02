# gatekeeperosint/repl.py
"""Interactive natural language REPL console for OpenOSINT."""

import asyncio
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from prompt_toolkit import PromptSession
from prompt_toolkit.formatted_text import HTML
from prompt_toolkit.history import FileHistory
from prompt_toolkit.styles import Style
from rich.console import Console
from rich.panel import Panel

from gatekeeperosint.agent import OllamaAgent, OpenOSINTAgent
from gatekeeperosint.config import Config

logger = logging.getLogger(__name__)
console = Console()

PROMPT_STYLE = Style.from_dict({
    "prompt": "bold #3b82f6",
    "prompt-text": "#64748b",
})

def _print_banner(provider: str, model: str) -> None:
    console.clear()
    banner = (
        "[bold #3b82f6]██████╗ ██████╗ ███████╗███╗   ██╗ ██████╗ ███████╗██╗███╗   ██╗████████╗\n"
        "██╔═══██╗██╔══██╗██╔════╝████╗  ██║██╔══██╗██╔════╝██║████╗  ██║╚══██╔══╝\n"
        "██║   ██║██████╔╝█████╗  ██╔██╗ ██║██║  ██║███████╗██║██╔██╗ ██║   ██║   \n"
        "██║   ██║██╔═══╝ ██╔══╝  ██║╚██╗██║██║  ██║╚════██║██║██║╚██╗██║   ██║   \n"
        "╚██████╔╝██║     ███████╗██║ ╚████║██████╔╝███████║██║██║ ╚████║   ██║   \n"
        " ╚═════╝ ╚═╝     ╚══════╝╚═╝  ╚═══╝╚═════╝ ╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝   [/]"
    )
    console.print(banner)
    console.print("  [bold #1e293b]Unified OSINT AI Agent Shell — Consolidation Architecture[/]")
    console.print(f"  [dim]Active Engine: {provider} ({model}) | Base: {Config.SHERLOCKEYE_API_KEY and 'Sherlockeye' or 'Local DNS'}[/]\n")
    console.print("  Type [bold]help[/] for a list of shell commands, or enter a prompt to begin.")
    console.print("  Press [bold]Ctrl+D[/] or type [bold]exit[/] to quit.\n")

def _print_help() -> None:
    console.print(
        Panel(
            "[bold]Interactive CLI Commands:[/]\n"
            "  [bold]help[/]    - Display this assistance message\n"
            "  [bold]config[/]  - Show active environment configurations and API keys\n"
            "  [bold]clear[/]   - Clear the current agent prompt/conversation memory\n"
            "  [bold]exit[/]    - Terminate this session\n\n"
            "[bold]OSINT Target Guide:[/]\n"
            "  Enter targets directly (e.g. `domain.com`, `user@domain.com`, `+1234567890`)\n"
            "  or ask complex queries (e.g. `Check reputational threat scores for 8.8.8.8`).",
            title="Help Menu",
            border_style="#3b82f6",
        )
    )

def _print_config() -> None:
    def mask(val: str) -> str:
        return f"{val[:6]}...{val[-4:]}" if len(val) > 10 else "not set"

    rows = [
        f"[bold]Sherlockeye API Key:[/]  {mask(Config.SHERLOCKEYE_API_KEY)}",
        f"[bold]Censys API ID:[/]       {mask(Config.CENSYS_API_ID)}",
        f"[bold]VirusTotal Key:[/]      {mask(Config.VIRUSTOTAL_API_KEY)}",
        f"[bold]AbuseIPDB Key:[/]       {mask(Config.ABUSEIPDB_API_KEY)}",
        f"[bold]HaveIBeenPwned Key:[/]  {mask(Config.HIBP_API_KEY)}",
        f"[bold]Anthropic API Key:[/]   {mask(Config.ANTHROPIC_API_KEY)}",
    ]
    console.print(Panel("\n".join(rows), title="Config Environment Status", border_style="#64748b"))

def _save_report(content: str) -> Path:
    reports_dir = Path("reports")
    reports_dir.mkdir(exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    path = reports_dir / f"{timestamp}_report.md"
    path.write_text(content, encoding="utf-8")
    return path

class OpenOSINTRepl:
    """Session loop handling interactive shell queries."""

    def __init__(self, provider: str = "anthropic", model: str = "claude-3-5-sonnet-20241022") -> None:
        self.provider = provider
        self.model = model
        if provider == "ollama":
            self.agent = OllamaAgent(model=model)
        else:
            self.agent = OpenOSINTAgent()

        self.session = PromptSession(
            history=FileHistory(str(Path.home() / ".openosint_history")),
            style=PROMPT_STYLE,
        )

    async def _handle_tool_call(self, name: str, args: Dict[str, Any]) -> None:
        console.print(f"  [bold #3b82f6]→ Running tool: [italic]{name}[/] with target: [bold]{args.get('target', '')}[/][/]")

    async def run(self) -> None:
        """Start PromptSession loop."""
        _print_banner(self.provider, self.model)

        while True:
            try:
                raw = await self.session.prompt_async(
                    HTML("<prompt>gatekeeperosint</prompt> <prompt-text>❯</prompt-text> ")
                )
            except (EOFError, KeyboardInterrupt):
                console.print("\n[dim]Goodbye.[/]\n")
                break

            user_input = raw.strip()
            if not user_input:
                continue

            if user_input.lower() in ("exit", "quit", "q"):
                console.print("\n[dim]Goodbye.[/]\n")
                break

            if user_input.lower() == "help":
                _print_help()
                continue

            if user_input.lower() == "config":
                _print_config()
                continue

            if user_input.lower() == "clear":
                self.agent.clear_history()
                console.print("  [dim]Conversation context cleared.[/]\n")
                continue

            console.print("  [dim]Agent is thinking...[/]")
            resp = await self.agent.run(user_input, on_tool_call=self._handle_tool_call)

            if resp.error:
                console.print(f"\n[bold red]Error: {resp.error}[/]\n")
                continue

            console.print()
            console.print(Panel(resp.content, title="Investigation Findings", border_style="#10b981"))
            console.print()

            # Auto-save report if markdown looks structured
            if "##" in resp.content and len(resp.content) > 100:
                try:
                    path = _save_report(resp.content)
                    console.print(f"  [dim]✓ Structured report saved to: {path}[/]\n")
                except Exception as exc:
                    logger.debug("Failed saving report: %s", exc)

def main() -> None:
    """Standard startup entry point."""
    provider = os.getenv("OSINT_PROVIDER", "anthropic")
    model = os.getenv("OSINT_MODEL", "claude-3-5-sonnet-20241022")
    repl = OpenOSINTRepl(provider=provider, model=model)
    asyncio.run(repl.run())

if __name__ == "__main__":
    main()

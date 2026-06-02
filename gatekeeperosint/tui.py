# gatekeeperosint/tui.py
"""Modern Terminal User Interface (TUI) for OpenOSINT using Textual."""

import os
from pathlib import Path
from typing import Any, Dict

import aiohttp
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.reactive import reactive
from textual.widgets import (
    Button,
    Checkbox,
    Footer,
    Header,
    Input,
    Label,
    RichLog,
    Static,
    TabbedContent,
    TabPane,
)

from gatekeeperosint.agent import OllamaAgent, OpenOSINTAgent
from gatekeeperosint.config import Config
from gatekeeperosint.orchestrator import OSINTOrchestrator

# Premium Dark Cyberpunk Theme CSS for Textual
TUI_CSS = """
Screen {
    background: #030712;
}

Header {
    background: #1e293b;
    color: #3b82f6;
    text-align: center;
    text-style: bold;
}

Footer {
    background: #1e293b;
    color: #9ca3af;
}

TabbedContent {
    background: transparent;
}

TabPane {
    padding: 1 2;
}

/* Sidebar & Inputs */
.panel {
    background: rgba(17, 24, 39, 0.6);
    border: solid rgba(255, 255, 255, 0.08);
    padding: 1 2;
    margin: 1;
}

.title-label {
    color: #3b82f6;
    text-style: bold;
    margin-bottom: 1;
}

.status-label {
    background: rgba(255, 255, 255, 0.03);
    border: solid rgba(255, 255, 255, 0.05);
    padding: 0 1;
    margin-bottom: 1;
}

Input {
    background: rgba(0, 0, 0, 0.3);
    border: solid rgba(255, 255, 255, 0.1);
    color: #f3f4f6;
    margin-bottom: 1;
}

Input:focus {
    border: solid #3b82f6;
}

Button {
    background: #2563eb;
    color: white;
    text-style: bold;
    border: none;
    margin-top: 1;
}

Button:hover {
    background: #3b82f6;
}

Button:focus {
    background: #1d4ed8;
    border: tall #60a5fa;
}

Checkbox:focus {
    color: #3b82f6;
    background: rgba(255, 255, 255, 0.05);
}

/* Scrollable Log Output */
RichLog {
    background: #000000;
    border: solid rgba(255, 255, 255, 0.08);
    color: #f3f4f6;
    padding: 1 2;
}
"""

class OpenOSINTTui(App):
    """Textual Terminal application for OpenOSINT."""

    TITLE = "OpenOSINT — Consolidated Threat Intelligence"
    SUB_TITLE = "Terminal UI Console"
    CSS = TUI_CSS

    BINDINGS = [
        ("down", "focus_next", "Focus Next"),
        ("up", "focus_previous", "Focus Previous"),
    ]

    # Setup core states
    is_loading = reactive(False)
    orchestrator = OSINTOrchestrator()

    def compose(self) -> ComposeResult:
        """Create TUI child widgets layout."""
        yield Header(show_clock=True)

        with TabbedContent(initial="recon"):
            # Tab 1: Recon Workspace
            with TabPane("Recon Workspace", id="recon"):
                with Horizontal():
                    # Sidebar
                    with Vertical(classes="panel", id="sidebar-recon"):
                        yield Label("Manual Entity Lookup", classes="title-label")
                        yield Label("Select Target Search Action:", id="tool-select-title")

                        # Active tool selection indicators
                        yield Button("Identity Lookup", id="btn-tool-identity", variant="primary")
                        yield Button("Infrastructure Lookup", id="btn-tool-infra", variant="default")
                        yield Button("Exposure Lookup", id="btn-tool-exposure", variant="default")
                        yield Button("Reputation Lookup", id="btn-tool-reputation", variant="default")

                        yield Label("Target Value:", classes="title-label")
                        yield Input(placeholder="user@domain.com, domain.net, etc.", id="recon-target-input")

                        yield Checkbox("Deep Digital Footprint Lookup", id="deep-research-chk", value=False)
                        yield Button("Scan Target", id="btn-run-scan", variant="success")

                    # Output Console
                    with Vertical(classes="panel"):
                        yield Label("Investigation Findings Output Log", classes="title-label")
                        yield RichLog(id="recon-output-log", max_lines=1000, highlight=True)

            # Tab 2: AI Assistant Agent
            with TabPane("AI Chat Assistant", id="ai-chat"):
                with Horizontal():
                    # Sidebar details
                    with Vertical(classes="panel", id="sidebar-ai"):
                        yield Label("AI Threat Analyst", classes="title-label")
                        yield Static(
                            "Type natural language instructions in the workspace prompt at the bottom.\n\n"
                            "The stateful agent (Claude/Ollama) evaluates target details and runs the "
                            "4 unified tools automatically."
                        )
                        yield Label("\nActive Config Checklist:")
                        self.config_status = Static("", id="ai-config-checklist")
                        yield self.config_status

                    # Chat Console & Input
                    with Vertical(classes="panel"):
                        yield Label("Agent Interaction Log", classes="title-label")
                        yield RichLog(id="chat-output-log", max_lines=1000, highlight=True)
                        with Horizontal(id="chat-input-row"):
                            yield Input(placeholder="Ask a question or request target search...", id="chat-input-field")
                            yield Button("Submit", id="btn-send-chat", variant="primary")

            # Tab 3: API Setup
            with TabPane("API Key Settings", id="api-setup"):
                with Vertical(classes="panel"):
                    yield Label("Consolidated API Configurations Manager", classes="title-label")
                    yield Static(
                        "Input your keys below to authorize lookup modules. "
                        "Saving will update your configurations and write them to a local .env file."
                    )

                    yield Label("\nSherlockeye API Key (Identity):")
                    yield Input(placeholder="SHERLOCKEYE_API_KEY", id="key-sherlockeye", password=True)

                    yield Label("Censys API ID & Secret (Infrastructure):")
                    yield Input(placeholder="CENSYS_API_ID", id="key-censys-id", password=True)
                    yield Input(placeholder="CENSYS_SECRET", id="key-censys-secret", password=True)

                    yield Label("VirusTotal API Key (Reputation & Malware):")
                    yield Input(placeholder="VIRUSTOTAL_API_KEY", id="key-virustotal", password=True)

                    yield Label("AbuseIPDB API Key (IP Reputation):")
                    yield Input(placeholder="ABUSEIPDB_API_KEY", id="key-abuseipdb", password=True)

                    yield Label("HaveIBeenPwned API Key (Exposure logs):")
                    yield Input(placeholder="HIBP_API_KEY", id="key-hibp", password=True)

                    yield Button("Save Key Configurations", id="btn-save-keys", variant="success")

        yield Footer()

    async def on_mount(self) -> None:
        """Hydrate UI inputs and logs status on startup."""
        self.active_tool = "identity"
        self._update_tool_buttons()
        self._hydrate_api_keys()
        self._update_ai_checklist()

        # Initial logs Welcome notes
        recon_log = self.query_one("#recon-output-log", RichLog)
        recon_log.write("Select a lookup action, enter a target, and click 'Scan Target' to gather intelligence.")

        chat_log = self.query_one("#chat-output-log", RichLog)
        chat_log.write("Welcome to OpenOSINT AI interactive console. Enter natural language instructions below.")

    def _update_tool_buttons(self) -> None:
        """Highlight active direct lookup tool button."""
        for tool in ("identity", "infra", "exposure", "reputation"):
            btn = self.query_one(f"#btn-tool-{tool}", Button)
            if self.active_tool == tool:
                btn.variant = "primary"
            else:
                btn.variant = "default"

    def _hydrate_api_keys(self) -> None:
        """Load keys from Config class into TUI form inputs."""
        self.query_one("#key-sherlockeye", Input).value = Config.SHERLOCKEYE_API_KEY
        self.query_one("#key-censys-id", Input).value = Config.CENSYS_API_ID
        self.query_one("#key-censys-secret", Input).value = Config.CENSYS_SECRET
        self.query_one("#key-virustotal", Input).value = Config.VIRUSTOTAL_API_KEY
        self.query_one("#key-abuseipdb", Input).value = Config.ABUSEIPDB_API_KEY
        self.query_one("#key-hibp", Input).value = Config.HIBP_API_KEY

    def _update_ai_checklist(self) -> None:
        """Update checklist text showing which keys are set."""
        status_lines = [
            f"[Sherlockeye]  {'✓ SET' if Config.SHERLOCKEYE_API_KEY else '✗ MISSING'}",
            f"[Censys Search] {'✓ SET' if (Config.CENSYS_API_ID and Config.CENSYS_SECRET) else '✗ MISSING'}",
            f"[VirusTotal]   {'✓ SET' if Config.VIRUSTOTAL_API_KEY else '✗ MISSING'}",
            f"[AbuseIPDB]    {'✓ SET' if Config.ABUSEIPDB_API_KEY else '✗ MISSING'}",
            f"[HaveIBeenPwned] {'✓ SET' if Config.HIBP_API_KEY else '✗ MISSING'}",
            f"[Anthropic LLM] {'✓ SET' if Config.ANTHROPIC_API_KEY else '✗ MISSING'}",
        ]
        self.config_status.update("\n".join(status_lines))

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button press callbacks."""
        btn_id = event.button.id

        # Tool selector buttons
        if btn_id in ("btn-tool-identity", "btn-tool-infra", "btn-tool-exposure", "btn-tool-reputation"):
            self.active_tool = btn_id.replace("btn-tool-", "")
            self._update_tool_buttons()

        # Run Scan Target
        elif btn_id == "btn-run-scan":
            await self._run_direct_scan()

        # Submit Chat Message
        elif btn_id == "btn-send-chat":
            await self._submit_agent_chat()

        # Save API Keys
        elif btn_id == "btn-save-keys":
            await self._save_key_configurations()

    async def _run_direct_scan(self) -> None:
        """Perform manual orchestrator lookup on target."""
        target_val = self.query_one("#recon-target-input", Input).value.strip()
        log = self.query_one("#recon-output-log", RichLog)

        if not target_val:
            log.write("[bold red]Error: please specify a target value.[/]")
            return

        log.clear()
        log.write(f"[bold #3b82f6]→ Starting {self.active_tool.upper()} scan on target: {target_val}...[/]")

        async with aiohttp.ClientSession() as session:
            try:
                if self.active_tool == "identity":
                    deep_chk = self.query_one("#deep-research-chk", Checkbox).value
                    report = await self.orchestrator.lookup_identity(target_val, session, deep_research=deep_chk)
                elif self.active_tool == "infra":
                    report = await self.orchestrator.lookup_infrastructure(target_val, session)
                elif self.active_tool == "exposure":
                    report = await self.orchestrator.lookup_exposure(target_val, session)
                elif self.active_tool == "reputation":
                    report = await self.orchestrator.lookup_reputation(target_val, session)
                else:
                    log.write("[bold red]Error: unrecognized action.[/]")
                    return

                log.write(report.raw_output)
            except Exception as exc:
                log.write(f"[bold red]Scan error: {exc}[/]")

    async def _submit_agent_chat(self) -> None:
        """Pass user prompt to the stateful AI agent and log results."""
        prompt_input = self.query_one("#chat-input-field", Input)
        user_text = prompt_input.value.strip()
        log = self.query_one("#chat-output-log", RichLog)

        if not user_text:
            return

        prompt_input.value = ""
        log.write(f"\n[bold #3b82f6]User❯ {user_text}[/]")

        provider = os.getenv("OSINT_PROVIDER", "anthropic")
        model = os.getenv("OSINT_MODEL", "claude-3-5-sonnet-20241022")

        if provider == "ollama":
            agent = OllamaAgent(model=model)
        else:
            agent = OpenOSINTAgent()

        log.write("  [dim]Agent is thinking and orchestrating tool lookup turns...[/]")

        async def _tool_call_callback(name: str, args: Dict[str, Any]) -> None:
            log.write(f"  [bold #10b981][Tool Use] Running {name} with target: {args.get('target', '')}[/]")

        try:
            resp = await agent.run(user_text, on_tool_call=_tool_call_callback)
            if resp.error:
                log.write(f"[bold red]Agent Error: {resp.error}[/]")
            else:
                log.write(f"[bold green]Agent Response❯[/]\n{resp.content}")
        except Exception as exc:
            log.write(f"[bold red]System Error: {exc}[/]")

    async def _save_key_configurations(self) -> None:
        """Write keys from inputs to Config and store them inside local .env."""
        sherlockeye = self.query_one("#key-sherlockeye", Input).value.strip()
        censys_id = self.query_one("#key-censys-id", Input).value.strip()
        censys_secret = self.query_one("#key-censys-secret", Input).value.strip()
        vt = self.query_one("#key-virustotal", Input).value.strip()
        abuse = self.query_one("#key-abuseipdb", Input).value.strip()
        hibp = self.query_one("#key-hibp", Input).value.strip()

        # Write to Config class
        Config.SHERLOCKEYE_API_KEY = sherlockeye
        Config.CENSYS_API_ID = censys_id
        Config.CENSYS_SECRET = censys_secret
        Config.VIRUSTOTAL_API_KEY = vt
        Config.ABUSEIPDB_API_KEY = abuse
        Config.HIBP_API_KEY = hibp

        # Commit to .env file at root
        env_path = Path(__file__).parent.parent / ".env"
        lines = [
            f"SHERLOCKEYE_API_KEY={sherlockeye}",
            f"CENSYS_API_ID={censys_id}",
            f"CENSYS_SECRET={censys_secret}",
            f"VIRUSTOTAL_API_KEY={vt}",
            f"ABUSEIPDB_API_KEY={abuse}",
            f"HIBP_API_KEY={hibp}",
        ]
        try:
            env_path.write_text("\n".join(lines), encoding="utf-8")
            self._update_ai_checklist()
            self.notify("Configurations saved and written to .env file.")
        except Exception as exc:
            self.notify(f"Error saving configurations: {exc}", severity="error")

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        """Route Enter submit callbacks on fields."""
        input_id = event.input.id
        if input_id == "recon-target-input":
            await self._run_direct_scan()
        elif input_id == "chat-input-field":
            await self._submit_agent_chat()

def main() -> None:
    """Entry point to launch TUI."""
    app = OpenOSINTTui()
    app.run()

if __name__ == "__main__":
    main()

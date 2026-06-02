# tests/test_tui.py
"""Unit tests for the Textual TUI interface."""

import pytest

from gatekeeperosint.tui import OpenOSINTTui


@pytest.mark.asyncio
async def test_tui_rendering() -> None:
    """Test that the Textual TUI loads successfully without crashing and binds components."""
    app = OpenOSINTTui()
    async with app.run_test() as pilot:
        # Validate title and basic configuration state
        assert app.title == "OpenOSINT — Consolidated Threat Intelligence"
        assert app.is_loading is False

        # Test key bindings for focus navigation
        await pilot.press("down")
        await pilot.press("up")

        # Validate that the main screen and tab pane panels exist
        assert app.query_one("#recon-target-input") is not None
        assert app.query_one("#recon-output-log") is not None
        assert app.query_one("#deep-research-chk") is not None

        # Validate default active tool buttons
        btn_identity = app.query_one("#btn-tool-identity")
        assert btn_identity.variant == "primary"

        # Validate setup input fields exist
        assert app.query_one("#key-sherlockeye") is not None
        assert app.query_one("#key-virustotal") is not None

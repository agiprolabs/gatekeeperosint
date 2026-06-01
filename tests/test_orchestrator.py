# tests/test_orchestrator.py
"""Tests for OSINTOrchestrator target type auto-detection and query routing."""

from unittest.mock import AsyncMock, patch

import aiohttp
import pytest

from openosint.exceptions import TargetParseError
from openosint.models import (
    IdentityReport,
    ReputationReport,
)
from openosint.orchestrator import OSINTOrchestrator


def test_detect_target_type() -> None:
    """Test that all OSINT targets are correctly classified by format."""
    orchestrator = OSINTOrchestrator()

    assert orchestrator.detect_target_type("test@example.com") == "email"
    assert orchestrator.detect_target_type("8.8.8.8") == "ip"
    assert orchestrator.detect_target_type("2001:db8::1") == "ip"
    assert orchestrator.detect_target_type("example.com") == "domain"
    assert orchestrator.detect_target_type("+1234567890") == "phone"
    assert orchestrator.detect_target_type("0123456789abcdef0123456789abcdef") == "hash"
    assert orchestrator.detect_target_type("https://example.com/path") == "url"
    assert orchestrator.detect_target_type("John Doe") == "name"
    assert orchestrator.detect_target_type("john_doe") == "username"

    with pytest.raises(TargetParseError):
        orchestrator.detect_target_type("  ")

@pytest.mark.asyncio
async def test_lookup_identity() -> None:
    """Test identity routing calls the Sherlockeye provider."""
    orchestrator = OSINTOrchestrator()
    mock_session = AsyncMock(spec=aiohttp.ClientSession)

    mock_resp = {
        "status": "complete",
        "type": "email",
        "value": "test@example.com",
        "results": [{"source": "Spotify", "attributes": {"registered": "true"}}]
    }

    with patch.object(orchestrator.sherlockeye, "is_configured", return_value=True), \
         patch.object(orchestrator.sherlockeye, "query", new_callable=AsyncMock, return_value=mock_resp):

        report = await orchestrator.lookup_identity("test@example.com", mock_session)
        assert isinstance(report, IdentityReport)
        assert report.target == "test@example.com"
        assert report.target_type == "email"
        assert report.status == "complete"
        assert len(report.results) == 1
        assert report.results[0]["source"] == "Spotify"

@pytest.mark.asyncio
async def test_lookup_reputation() -> None:
    """Test reputation routing integrates VirusTotal and AbuseIPDB."""
    orchestrator = OSINTOrchestrator()
    mock_session = AsyncMock(spec=aiohttp.ClientSession)

    mock_vt_res = {
        "attributes": {
            "last_analysis_stats": {
                "malicious": 2,
                "suspicious": 0,
                "harmless": 68,
                "undetected": 0
            }
        }
    }
    mock_abuse_res = {
        "abuseConfidenceScore": 85,
        "totalReports": 12
    }

    with patch.object(orchestrator.virustotal, "is_configured", return_value=True), \
         patch.object(orchestrator.virustotal, "query", new_callable=AsyncMock, return_value={"type": "ip", "results": mock_vt_res}), \
         patch.object(orchestrator.abuseipdb, "is_configured", return_value=True), \
         patch.object(orchestrator.abuseipdb, "query", new_callable=AsyncMock, return_value=mock_abuse_res):

        report = await orchestrator.lookup_reputation("8.8.8.8", mock_session)
        assert isinstance(report, ReputationReport)
        assert report.target == "8.8.8.8"
        assert report.target_type == "ip"
        assert report.abuse_score == 85
        assert report.is_malicious is True
        assert report.malicious_votes == 2

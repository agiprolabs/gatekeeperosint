# tests/test_providers.py
"""Tests for all OpenOSINT consolidated API and DNS providers."""

from unittest.mock import AsyncMock, patch

import aiohttp
import pytest

from openosint.providers import (
    SherlockeyeProvider,
    SystemDNSProvider,
    VirusTotalProvider,
)


@pytest.mark.asyncio
async def test_system_dns_provider() -> None:
    """Test SystemDNSProvider record query and formatting."""
    provider = SystemDNSProvider()
    mock_session = AsyncMock(spec=aiohttp.ClientSession)

    mock_records = {
        "a": ["1.1.1.1"],
        "aaaa": [],
        "mx": ["10 mail.example.com"],
        "ns": ["ns1.example.com"],
        "txt": ["v=spf1 include:_spf.google.com ~all"],
        "cname": [],
        "soa": ["ns1.example.com admin.example.com 2026060101"],
        "dmarc": ["v=DMARC1; p=none;"],
        "dkim_found": [],
    }

    with patch.object(provider, "query", new_callable=AsyncMock, return_value=mock_records):
        data = await provider.query("example.com", mock_session)
        assert data["a"] == ["1.1.1.1"]
        assert "v=spf1" in data["txt"][0]

        text = provider.format_text(data, "example.com")
        assert "[DNS] A: 1.1.1.1" in text
        assert "[DNS] SPF: v=spf1 include:_spf.google.com ~all" in text
        assert "SPF uses ~all" in text  # Weak SPF warning

@pytest.mark.asyncio
async def test_sherlockeye_provider() -> None:
    """Test Sherlockeye query parsing and format text."""
    provider = SherlockeyeProvider()

    assert provider.parse_query("email:test@example.com") == ("email", "test@example.com")
    assert provider.parse_query("test@example.com") == ("email", "test@example.com")
    assert provider.parse_query("phone:+1234567890") == ("phone", "+1234567890")

    # Format text
    mock_data = {
        "status": "complete",
        "type": "email",
        "value": "test@example.com",
        "results": [{"source": "GitHub", "attributes": {"username": "testuser"}}]
    }
    text = provider.format_text(mock_data, "test@example.com")
    assert "[Sherlockeye] Status: complete" in text
    assert "Source: GitHub" in text
    assert "username: testuser" in text

@pytest.mark.asyncio
async def test_virustotal_provider() -> None:
    """Test VirusTotal target detection and format text."""
    provider = VirusTotalProvider()

    assert provider._detect_input_type("8.8.8.8") == "ip"
    assert provider._detect_input_type("google.com") == "domain"
    assert provider._detect_input_type("https://google.com") == "url"
    assert provider._detect_input_type("a" * 32) == "hash"

    mock_data = {
        "type": "ip",
        "results": {
            "attributes": {
                "country": "US",
                "asn": 15169,
                "as_owner": "Google LLC",
                "last_analysis_stats": {
                    "malicious": 1,
                    "suspicious": 0,
                    "harmless": 70,
                    "undetected": 0
                }
            }
        }
    }
    text = provider.format_text(mock_data, "8.8.8.8")
    assert "[VirusTotal] Type: ip" in text
    assert "Country: US" in text
    assert "ASN: AS15169 Google LLC" in text
    assert "FLAGGED AS MALICIOUS" in text

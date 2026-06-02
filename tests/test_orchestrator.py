# tests/test_orchestrator.py
"""Tests for OSINTOrchestrator target type auto-detection, query routing, caching, and persistence."""

from unittest.mock import AsyncMock, patch
import aiohttp
import pytest
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker

from gatekeeperosint import db
from gatekeeperosint import orchestrator as orch_module
from gatekeeperosint.exceptions import TargetParseError
from gatekeeperosint.models import (
    IdentityReport,
    ReputationReport,
)
from gatekeeperosint.orchestrator import OSINTOrchestrator

@pytest.fixture(autouse=True)
async def setup_test_db(monkeypatch):
    """Isolates the database configuration to a clean in-memory SQLite instance for testing."""
    test_engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    test_sessionmaker = async_sessionmaker(test_engine, expire_on_commit=False)
    
    async with test_engine.begin() as conn:
        await conn.run_sync(db.Base.metadata.create_all)
        
    monkeypatch.setattr(db, "async_engine", test_engine)
    monkeypatch.setattr(db, "AsyncSessionLocal", test_sessionmaker)
    monkeypatch.setattr(orch_module, "_db_initialized", True)
    
    yield
    
    await test_engine.dispose()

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

@pytest.mark.asyncio
async def test_caching_and_persistence() -> None:
    """Test that caching is query-scoped: cache hits occur within the same job_id, but are isolated across different job_ids."""
    orchestrator = OSINTOrchestrator()
    mock_session = AsyncMock(spec=aiohttp.ClientSession)

    mock_resp = {
        "status": "complete",
        "type": "email",
        "value": "cachetest@example.com",
        "results": [{"source": "GitHub", "attributes": {"registered": "true"}}]
    }

    query_mock = AsyncMock(return_value=mock_resp)

    from gatekeeperosint.db import AsyncSessionLocal
    from gatekeeperosint.compliance import PRINCIPAL_REGISTRY, Purpose
    await orchestrator._ensure_db_initialized()

    with patch.object(orchestrator.sherlockeye, "is_configured", return_value=True), \
         patch.object(orchestrator.sherlockeye, "query", query_mock):

        async with AsyncSessionLocal() as session:
            # 1. First query with job_id_1 -> Cache miss, calls query
            await orchestrator._get_cached_or_query_provider(
                db_session=session,
                job_id="job_id_1",
                provider_name="sherlockeye",
                provider_instance=orchestrator.sherlockeye,
                target="cachetest@example.com",
                http_session=mock_session,
                principal=PRINCIPAL_REGISTRY["gatekeeper_dev_key_99"],
                purpose=Purpose.FRAUD_INVESTIGATION
            )
            assert query_mock.call_count == 1

            # 2. Second query with the same job_id_1 -> Cache hit, call_count remains 1
            await orchestrator._get_cached_or_query_provider(
                db_session=session,
                job_id="job_id_1",
                provider_name="sherlockeye",
                provider_instance=orchestrator.sherlockeye,
                target="cachetest@example.com",
                http_session=mock_session,
                principal=PRINCIPAL_REGISTRY["gatekeeper_dev_key_99"],
                purpose=Purpose.FRAUD_INVESTIGATION
            )
            assert query_mock.call_count == 1

            # 3. Third query with a different job_id_2 -> Cache miss, call_count becomes 2
            await orchestrator._get_cached_or_query_provider(
                db_session=session,
                job_id="job_id_2",
                provider_name="sherlockeye",
                provider_instance=orchestrator.sherlockeye,
                target="cachetest@example.com",
                http_session=mock_session,
                principal=PRINCIPAL_REGISTRY["gatekeeper_dev_key_99"],
                purpose=Purpose.FRAUD_INVESTIGATION
            )
            assert query_mock.call_count == 2


@pytest.mark.asyncio
async def test_lookup_identity_juneau_assessor() -> None:
    """Test that name and address-formatted domain inputs correctly route to the Juneau Assessor provider."""
    orchestrator = OSINTOrchestrator()
    mock_session = AsyncMock(spec=aiohttp.ClientSession)

    mock_resp = {
        "status": "success",
        "results": [
            {
                "parcel_id": "1C060K080010",
                "address": "120 4th St, Juneau, AK 99801",
                "owner": "State of Alaska",
                "acres": 1.2,
                "land_use": "State Capitol Building",
                "zoning": "MU"
            }
        ]
    }

    providers_to_disable = [
        "courtlistener", "opencorporates", "nppes", "regrid", "attom",
        "loudoun_assessor", "bernco_assessor",
        "lake_il_assessor", "lake_oh_assessor", "miami_assessor",
        "wikidata", "epa_frs", "edgar", "sherlockeye", "fec",
        "abuseipdb", "censys", "hibp", "virustotal",
        "dns", "crtsh", "gleif"
    ]
    
    patches = []
    for p in providers_to_disable:
        inst = getattr(orchestrator, p)
        patches.append(patch.object(inst, "is_configured", return_value=False))
        
    for pt in patches:
        pt.start()
        
    try:
        # Since we require the "fcra_regulated" scope for juneau_assessor, we pass that scope
        # (By default web_server passes it, or orchestrator defaults to full scopes)
        allowed_scopes = ["general", "fcra_regulated"]

        with patch.object(orchestrator.juneau_assessor, "is_configured", return_value=True), \
             patch.object(orchestrator.juneau_assessor, "query", new_callable=AsyncMock, return_value=mock_resp) as mock_query:

            # Case 1: Target is a Name
            report = await orchestrator.lookup_identity("State of Alaska", mock_session, allowed_scopes=allowed_scopes)
            assert isinstance(report, IdentityReport)
            mock_query.assert_called_with("State of Alaska", mock_session)

            mock_query.reset_mock()

            # Case 2: Target is a Domain but formatted like an Address
            report2 = await orchestrator.lookup_identity("120 4th St. Juneau", mock_session, allowed_scopes=allowed_scopes)
            assert isinstance(report2, IdentityReport)
            mock_query.assert_called_with("120 4th St. Juneau", mock_session)
    finally:
        for pt in patches:
            pt.stop()


@pytest.mark.asyncio
async def test_build_dossier_recursive() -> None:
    """Test that build_dossier recursively executes child lookups through Wikidata extraction."""
    from typing import Any
    orchestrator = OSINTOrchestrator()
    mock_session = AsyncMock(spec=aiohttp.ClientSession)

    providers_to_disable = [
        "courtlistener", "opencorporates", "nppes", "regrid", "attom",
        "juneau_assessor", "loudoun_assessor", "bernco_assessor",
        "lake_il_assessor", "lake_oh_assessor", "miami_assessor",
        "epa_frs", "edgar", "sherlockeye", "fec",
        "abuseipdb", "censys", "hibp", "virustotal",
        "dns", "crtsh", "gleif"
    ]

    patches = []
    for p in providers_to_disable:
        inst = getattr(orchestrator, p)
        patches.append(patch.object(inst, "is_configured", return_value=False))

    # Enable and mock wikidata
    patches.append(patch.object(orchestrator.wikidata, "is_configured", return_value=True))

    # Depth 0: Seed = "Arthur Blank" -> Wikidata returns founder/ceo/etc.
    # Depth 1: Pivot on "Arthur Blank Foundation"
    async def mock_wikidata_query(target: str, session: Any) -> dict:
        if target.lower() == "arthur blank":
            return {
                "status": "success",
                "records": [
                    {
                        "company_name": "Arthur Blank Foundation",
                        "wikidata_id": "Q12345",
                        "description": "Mock foundation",
                        "founders": ["Arthur Blank"],
                        "ceos": ["Arthur Blank"],
                        "parents": [],
                        "headquarters": ["Atlanta, GA"],
                        "website": "https://example.com"
                    }
                ]
            }
        else:
            return {
                "status": "success",
                "records": [
                    {
                        "company_name": target,
                        "wikidata_id": "Q67890",
                        "description": "Mock target",
                        "founders": [],
                        "ceos": [],
                        "parents": [],
                        "headquarters": ["Atlanta, GA"],
                        "website": None
                    }
                ]
            }

    patches.append(patch.object(orchestrator.wikidata, "query", new_callable=AsyncMock, side_effect=mock_wikidata_query))

    for p in patches:
        p.start()

    try:
        # Build dossier with max_depth=1
        res = await orchestrator.build_dossier("Arthur Blank", mock_session, max_depth=1)

        # Assert correct seed information
        assert res["seed"] == "Arthur Blank"
        assert res["seed_type"] == "name"
        assert res["max_depth"] == 1

        # Check jobs run (normalized to lowercase)
        targets_run = [job["target"].lower() for job in res["jobs_run"]]
        assert "arthur blank" in targets_run
        assert "arthur blank foundation" in targets_run

        # Check graph nodes and links are present
        entities = {e["value"]: e for e in res["graph"]["entities"]}
        assert "arthur blank" in entities
        assert "arthur blank foundation" in entities

        links = res["graph"]["links"]
        assert len(links) > 0

    finally:
        for p in patches:
            p.stop()




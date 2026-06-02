# tests/test_web_server.py
"""Unit tests for the FastAPI web server gateway endpoints."""

from unittest.mock import AsyncMock, patch
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker

from gatekeeperosint import db
from gatekeeperosint.config import Config
from gatekeeperosint.web_server import app, get_db, orchestrator
from gatekeeperosint import orchestrator as orch_module

# Set test API key
TEST_KEY = "dossier_test_secret_99"
Config.DOSSIER_API_KEY = TEST_KEY

@pytest.fixture
async def test_db_session(monkeypatch):
    """Provides an isolated test database session for web requests."""
    test_engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    session_factory = async_sessionmaker(test_engine, expire_on_commit=False)

    monkeypatch.setattr(db, "async_engine", test_engine)
    monkeypatch.setattr(db, "AsyncSessionLocal", session_factory)
    monkeypatch.setattr(orch_module, "_db_initialized", True)

    async with test_engine.begin() as conn:
        await conn.run_sync(db.Base.metadata.create_all)

    # Seed default compliance data
    from gatekeeperosint.compliance import seed_compliance_data
    async with session_factory() as session:
        await seed_compliance_data(session)

    async with session_factory() as session:
        yield session
    
    await test_engine.dispose()

@pytest.fixture
def client(test_db_session):
    """Provides a TestClient with overridden get_db dependency to point to the memory DB."""
    async def override_get_db():
        yield test_db_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()

def test_auth_unauthorized(client) -> None:
    """Test that requests with missing or invalid keys return 401 Unauthorized."""
    resp = client.get("/api/v1/jobs")
    assert resp.status_code == 401
    
    resp_bad = client.get("/api/v1/jobs", headers={"X-API-Key": "wrong_key"})
    assert resp_bad.status_code == 401

def test_list_jobs_empty(client) -> None:
    """Test retrieving job history works when database is empty."""
    resp = client.get("/api/v1/jobs", headers={"X-API-Key": TEST_KEY})
    assert resp.status_code == 200
    assert resp.json() == []

@pytest.mark.asyncio
async def test_investigate_route(client) -> None:
    """Test initiating an investigation triggers lookup and saves results in database."""
    mock_resp = {
        "status": "complete",
        "type": "email",
        "value": "webtest@example.com",
        "results": [{"source": "TestProvider", "attributes": {"registered": "true"}}],
    }

    with patch.object(orchestrator.sherlockeye, "is_configured", return_value=True), \
         patch.object(orchestrator.sherlockeye, "query", new_callable=AsyncMock, return_value=mock_resp):
        
        resp = client.post(
            "/api/v1/investigate",
            headers={"X-API-Key": TEST_KEY},
            json={
                "target": "webtest@example.com",
                "action": "identity",
                "deep_research": False,
                "bypass_cache": False
            }
        )

        assert resp.status_code == 200
        json_data = resp.json()
        assert json_data["target"] == "webtest@example.com"
        assert json_data["target_type"] == "email"
        assert len(json_data["results"]) == 1

        # Check that job has been persisted in DB
        resp_jobs = client.get("/api/v1/jobs", headers={"X-API-Key": TEST_KEY})
        assert resp_jobs.status_code == 200
        jobs = resp_jobs.json()
        assert len(jobs) == 1
        assert jobs[0]["target"] == "webtest@example.com"

def test_get_portal(client) -> None:
    """Test that retrieving the main portal page returns 200 OK and serves documentation html."""
    resp = client.get("/")
    assert resp.status_code == 200
    assert "GatekeeperOSINT" in resp.text

@pytest.mark.asyncio
async def test_dossier_route(client) -> None:
    """Test initiating a dossier recursive search triggers build_dossier and returns fused graph."""
    mock_dossier = {
        "seed": "dossiertest@example.com",
        "seed_type": "email",
        "max_depth": 2,
        "jobs_run": [{"target": "dossiertest@example.com", "type": "email", "depth": 0}],
        "graph": {
            "entities": [
                {
                    "id": "1",
                    "value": "dossiertest@example.com",
                    "type": "email",
                    "permitted_use": "general"
                }
            ],
            "links": []
        }
    }

    with patch.object(orchestrator, "build_dossier", new_callable=AsyncMock, return_value=mock_dossier):
        resp = client.post(
            "/api/v1/dossier",
            headers={"X-API-Key": TEST_KEY},
            json={
                "target": "dossiertest@example.com",
                "max_depth": 2,
                "bypass_cache": False
            }
        )

        assert resp.status_code == 200
        json_data = resp.json()
        assert json_data["seed"] == "dossiertest@example.com"
        assert json_data["max_depth"] == 2
        assert len(json_data["graph"]["entities"]) == 1


@pytest.mark.asyncio
async def test_subscription_tier_scopes(client) -> None:
    """Test that different API keys ungate only their authorized compliance scopes."""
    providers_to_disable = [
        "courtlistener", "opencorporates", "nppes", "regrid", "attom",
        "juneau_assessor", "loudoun_assessor", "bernco_assessor",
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
        # 1. key_public_basic key requests general scope -> Allowed
        resp = client.post(
            "/api/v1/investigate",
            headers={"X-API-Key": "key_public_basic"},
            json={
                "target": "8.8.8.8",
                "action": "reputation",
                "allowed_scopes": ["general"]
            }
        )
        # The reputation lookup on 8.8.8.8 is allowed for general
        assert resp.status_code == 200

        # 2. key_public_basic key requests fcra_regulated scope -> Forbidden 403
        resp = client.post(
            "/api/v1/investigate",
            headers={"X-API-Key": "key_public_basic"},
            json={
                "target": "1705 Evergreen Ave, Juneau, AK",
                "action": "identity",
                "allowed_scopes": ["fcra_regulated"]
            }
        )
        assert resp.status_code == 403
        assert "not authorized for compliance scopes" in resp.json()["detail"]

        # 3. key_investigator_pro key requests fcra_regulated scope -> Allowed
        # (Mock the actual lookup so it doesn't fail on external APIs)
        mock_resp = {
            "status": "complete",
            "type": "name",
            "value": "1705 Evergreen Ave, Juneau, AK",
            "results": []
        }
        with patch.object(orchestrator.juneau_assessor, "is_configured", return_value=True), \
             patch.object(orchestrator.juneau_assessor, "query", new_callable=AsyncMock, return_value=mock_resp):
            resp = client.post(
                "/api/v1/investigate",
                headers={"X-API-Key": "key_investigator_pro"},
                json={
                    "target": "1705 Evergreen Ave, Juneau, AK",
                    "action": "identity",
                    "allowed_scopes": ["fcra_regulated"]
                }
            )
            assert resp.status_code == 200

        # 4. key_investigator_pro requests political_only -> Forbidden 403
        resp = client.post(
            "/api/v1/investigate",
            headers={"X-API-Key": "key_investigator_pro"},
            json={
                "target": "Some Target",
                "action": "identity",
                "allowed_scopes": ["political_only"]
            }
        )
        assert resp.status_code == 403

        # 5. key_environmental_compliance requests rcra_regulated -> Allowed
        mock_epa_resp = [
            {"primary_name": "TEST CHEMICALS INC", "registry_id": "123456", "location_address": "100 Test St"}
        ]
        with patch.object(orchestrator.epa_frs, "is_configured", return_value=True), \
             patch.object(orchestrator.epa_frs, "query", new_callable=AsyncMock, return_value=mock_epa_resp):
            resp = client.post(
                "/api/v1/investigate",
                headers={"X-API-Key": "key_environmental_compliance"},
                json={
                    "target": "TEST CHEMICALS INC",
                    "action": "identity",
                    "allowed_scopes": ["rcra_regulated"]
                }
            )
            assert resp.status_code == 200

        # 6. key_environmental_compliance requests fcra_regulated -> Forbidden 403
        resp = client.post(
            "/api/v1/investigate",
            headers={"X-API-Key": "key_environmental_compliance"},
            json={
                "target": "1705 Evergreen Ave, Juneau, AK",
                "action": "identity",
                "allowed_scopes": ["fcra_regulated"]
            }
        )
        assert resp.status_code == 403
    finally:
        for pt in patches:
            pt.stop()



@pytest.mark.asyncio
async def test_subject_disambiguation_lifecycle(client) -> None:
    """Test that querying an ambiguous name returns DISAMBIGUATION_REQUIRED, resubmitting works, and writes secure audit log."""
    mock_fec_data = {
        "results": [
            {"name": "John Doe", "state": "AK", "employer": "State of Alaska"},
            {"name": "John Doe", "state": "WA", "employer": "Boeing"}
        ]
    }
    
    # Disable all providers except FEC to run offline
    providers_to_disable = [
        "courtlistener", "opencorporates", "nppes", "regrid", "attom",
        "juneau_assessor", "loudoun_assessor", "bernco_assessor",
        "lake_il_assessor", "lake_oh_assessor", "miami_assessor",
        "wikidata", "epa_frs", "edgar", "sherlockeye"
    ]
    
    patches = []
    for p in providers_to_disable:
        inst = getattr(orchestrator, p)
        patches.append(patch.object(inst, "is_configured", return_value=False))
        
    patches.append(patch.object(orchestrator.fec, "is_configured", return_value=True))
    patches.append(patch.object(orchestrator.fec, "query", new_callable=AsyncMock, return_value=mock_fec_data))
    
    for pt in patches:
        pt.start()
        
    try:
        # 1. Initial request with name that is ambiguous
        resp = client.post(
            "/api/v1/dossier",
            headers={"X-API-Key": TEST_KEY},
            json={
                "target": "John Doe",
                "max_depth": 1,
                "bypass_cache": True
            }
        )
        
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "DISAMBIGUATION_REQUIRED"
        assert data["candidate_count"] == 2
        
        candidates = data["candidates"]
        assert len(candidates) == 2
        token0 = candidates[0]["candidate_token"]
        assert "AK" in token0
        
        # 2. Resubmit with candidate_token select
        resp2 = client.post(
            "/api/v1/dossier",
            headers={"X-API-Key": TEST_KEY},
            json={
                "target": "John Doe",
                "max_depth": 1,
                "bypass_cache": True,
                "candidate_token": token0
            }
        )
        
        assert resp2.status_code == 200
        data2 = resp2.json()
        assert data2["seed"] == "John Doe"
        assert "graph" in data2
        
        # 3. Validate JSONL audit file appends and permission
        import os
        reports_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "reports"))
        audit_file = os.path.join(reports_dir, "audit.jsonl")
        assert os.path.exists(audit_file)
        
        # Verify file is not world-readable (permission 0600 on unix systems)
        if os.name != 'nt':  # Unix/macOS
            mode = os.stat(audit_file).st_mode
            assert (mode & 0o077) == 0
            
    finally:
        for pt in patches:
            pt.stop()






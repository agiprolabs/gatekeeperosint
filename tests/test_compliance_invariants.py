# tests/test_compliance_invariants.py
"""Automated tests for statutory compliance invariants INV-1 through INV-7."""

import pytest
import hashlib
import json
from unittest.mock import AsyncMock, patch
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker

from gatekeeperosint import db
from gatekeeperosint.config import Config
from gatekeeperosint.web_server import app, get_db, orchestrator
from gatekeeperosint import orchestrator as orch_module
from gatekeeperosint.compliance import (
    Purpose, Principal, SOURCE_REGISTRY, authorize,
    minimize_fields, minimize_report, PRINCIPAL_REGISTRY
)
from gatekeeperosint.db import AuditLog
from gatekeeperosint.exceptions import AmbiguousSubjectError
from gatekeeperosint.fuser import DataFuser

TEST_KEY = "gatekeeper_dev_key_99"

@pytest.fixture
async def compliance_test_db(monkeypatch):
    """Provides an isolated test database with seeded compliance schema and triggers."""
    test_engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    session_factory = async_sessionmaker(test_engine, expire_on_commit=False)

    monkeypatch.setattr(db, "async_engine", test_engine)
    monkeypatch.setattr(db, "AsyncSessionLocal", session_factory)
    monkeypatch.setattr(orch_module, "_db_initialized", True)

    async with test_engine.begin() as conn:
        await conn.run_sync(db.Base.metadata.create_all)

    # Seed compliance principals
    from gatekeeperosint.compliance import seed_compliance_data
    async with session_factory() as session:
        await seed_compliance_data(session)

    yield session_factory
    await test_engine.dispose()

@pytest.fixture
def compliance_client(compliance_test_db):
    """Provides a TestClient pointing to the isolated test database."""
    async def override_get_db():
        async with compliance_test_db() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_inv1_no_retrieval_before_authz(compliance_client) -> None:
    """INV-1: Verify that with an unauthorized purpose, retrieval never executes and returns 403."""
    # Let's mock a provider that we will check
    with patch.object(orchestrator.regrid, "query", new_callable=AsyncMock) as mock_query:
        # key_public_basic lacks FCRA purposes (Regrid is FCRA)
        resp = compliance_client.post(
            "/api/v1/investigate",
            headers={"X-API-Key": "key_public_basic"},
            json={
                "target": "100 Main St, Loudoun, VA",
                "action": "identity",
                "allowed_scopes": ["fcra_regulated"]
            }
        )
        # Should be forbidden
        assert resp.status_code == 403
        # Assert that the regrid query was never called
        mock_query.assert_not_called()


@pytest.mark.asyncio
async def test_inv2_non_accretion(compliance_test_db) -> None:
    """INV-2: Verify there is no persistent subjects table, and queries are ephemeral."""
    # 1. Assert database schema has no table named "subjects"
    assert "subjects" not in db.Base.metadata.tables
    
    # 2. Check table list manually
    async with compliance_test_db() as session:
        res = await session.execute(text("SELECT name FROM sqlite_master WHERE type='table';"))
        tables = [row[0] for row in res.fetchall()]
        assert "subjects" not in tables


@pytest.mark.asyncio
async def test_inv3_no_name_only_linkage(compliance_test_db) -> None:
    """INV-3: Assert that a name-string match alone yields low confidence (unverified candidate)."""
    async with compliance_test_db() as session:
        # Create a name entity and linked candidate
        target_val = "Alice Smith"
        target_entity = await DataFuser.get_or_create_entity(session, target_val, "name", "opencorporates")
        
        # Insert a record from a provider without corroboration
        payload = {"results": [{"name": "Bob Johnson"}]}
        
        extracted = await DataFuser.fuse_results(
            session,
            target_val,
            "name",
            "opencorporates",
            payload
        )
        await session.flush()
        
        # Verify created link has low confidence score (0.40 indicating unverified candidate)
        from gatekeeperosint.db import EntityLink
        stmt = select(EntityLink).where(
            (EntityLink.entity_a == target_entity.id) |
            (EntityLink.entity_b == target_entity.id)
        )
        res = await session.execute(stmt)
        links = res.scalars().all()
        assert len(links) > 0
        for l in links:
            assert l.confidence_score == 0.40


@pytest.mark.asyncio
async def test_inv4_regulated_dark(compliance_client) -> None:
    """INV-4: Verify principal lacking GLBA credentials cannot reach regulated connectors."""
    providers_to_disable = [
        "courtlistener", "opencorporates", "nppes", "regrid", "attom",
        "juneau_assessor", "loudoun_assessor", "bernco_assessor",
        "lake_il_assessor", "lake_oh_assessor", "miami_assessor",
        "wikidata", "epa_frs", "edgar", "sherlockeye", "fec",
        "dns", "crtsh", "gleif"
    ]
    patches = []
    for p in providers_to_disable:
        inst = getattr(orchestrator, p)
        patches.append(patch.object(inst, "is_configured", return_value=False))
    
    # Mock Vt/AbuseIPDB as if they are configured
    patches.append(patch.object(orchestrator.virustotal, "is_configured", return_value=True))
    patches.append(patch.object(orchestrator.abuseipdb, "is_configured", return_value=True))
    
    for pt in patches:
        pt.start()
        
    try:
        # key_public_basic is uncredentialed for virustotal and abuseipdb
        resp = compliance_client.post(
            "/api/v1/investigate",
            headers={"X-API-Key": "key_public_basic"},
            json={
                "target": "8.8.8.8",
                "action": "reputation",
                "allowed_scopes": ["general"]
            }
        )
        assert resp.status_code == 200
        data = resp.json()
        
        # Assert Vt and AbuseIPDB return Access Denied warnings in text report
        # instead of actual results
        text_report = data.get("raw_output", "")
        assert "Access Denied: Provider 'virustotal' is not authorized" in text_report
        assert "Access Denied: Provider 'abuseipdb' is not authorized" in text_report
        
    finally:
        for pt in patches:
            pt.stop()


@pytest.mark.asyncio
async def test_inv5_minimization() -> None:
    """INV-5: Verify that minimization strips unauthorized fields per purpose."""
    # 1. FCRA Purpose should strip political data and other non-permitted types
    report = {
        "results": [
            {"type": "email", "value": "test@example.com"},
            {"type": "username", "value": "FEC:12345"}, # Hack or political
            {"type": "domain", "value": "example.com"}  # Not allowed for tenant screening
        ]
    }
    
    minimized = minimize_report(report, Purpose.TENANT_SCREENING)
    res_list = minimized.get("results", [])
    
    # Verify email is retained
    assert any(r.get("type") == "email" for r in res_list)
    # Verify political data is stripped
    assert not any("FEC" in str(r) for r in res_list)
    # Verify domain is stripped
    assert not any(r.get("type") == "domain" for r in res_list)


@pytest.mark.asyncio
async def test_inv6_audit_integrity(compliance_test_db) -> None:
    """INV-6: Verify audit logs are immutable (triggers block updates/deletes) and hash-chained."""
    async with compliance_test_db() as session:
        from sqlalchemy import desc
        # 1. Write first audit record
        log1 = AuditLog(
            principal_id="user1",
            purpose=Purpose.OWN_EXPOSURE.value,
            subject_target="8.8.8.8",
            sources_requested={"sources": ["reputation"]},
            sources_executed={"sources": ["virustotal"]},
            fields_returned={"fields": ["score"]},
            prev_hash="GENESIS_HASH"
        )
        session.add(log1)
        await session.commit()
        
        # 2. Write second audit record
        stmt_prev = select(AuditLog.record_hash).order_by(desc(AuditLog.timestamp), desc(AuditLog.id)).limit(1)
        res_prev = await session.execute(stmt_prev)
        prev_hash = res_prev.scalar_one()
        
        log2 = AuditLog(
            principal_id="user1",
            purpose=Purpose.OWN_EXPOSURE.value,
            subject_target="8.8.8.9",
            sources_requested={"sources": ["reputation"]},
            sources_executed={"sources": ["virustotal"]},
            fields_returned={"fields": ["score"]},
            prev_hash=prev_hash
        )
        session.add(log2)
        await session.commit()
        
        # Refresh from database
        stmt = select(AuditLog).order_by(AuditLog.timestamp.asc())
        res = await session.execute(stmt)
        logs = res.scalars().all()
        assert len(logs) >= 2
        
        await session.refresh(logs[0])
        await session.refresh(logs[1])
        
        # Save string IDs to avoid lazy-loading on expired/rolled-back session instances
        log0_id = str(logs[0].id)
        log0_record_hash = str(logs[0].record_hash)
        
        # Verify hash chaining
        assert logs[0].prev_hash == "GENESIS_HASH"
        assert logs[1].prev_hash == log0_record_hash
        assert logs[1].record_hash is not None
        
        # 3. Attempt UPDATE -> Must fail with SQLite trigger error
        from sqlalchemy.exc import OperationalError, IntegrityError
        try:
            await session.execute(
                text(f"UPDATE audit_logs SET purpose = 'hacked' WHERE id = '{log0_id}'")
            )
            await session.commit()
            pytest.fail("UPDATE should have been prevented by trigger.")
        except (OperationalError, IntegrityError) as e:
            assert "Mutation not allowed" in str(e)
            await session.rollback()
            
        # 4. Attempt DELETE -> Must fail with SQLite trigger error
        try:
            await session.execute(
                text(f"DELETE FROM audit_logs WHERE id = '{log0_id}'")
            )
            await session.commit()
            pytest.fail("DELETE should have been prevented by trigger.")
        except (OperationalError, IntegrityError) as e:
            assert "Mutation not allowed" in str(e)
            await session.rollback()


@pytest.mark.asyncio
async def test_inv7_single_subject(compliance_client) -> None:
    """INV-7: Verify multi-match returns DISAMBIGUATION_REQUIRED without fanning out."""
    mock_fec_data = {
        "results": [
            {"name": "Robert Smith", "state": "AK", "employer": "State of Alaska"},
            {"name": "Robert Smith", "state": "WA", "employer": "Boeing"}
        ]
    }
    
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
        resp = compliance_client.post(
            "/api/v1/dossier",
            headers={"X-API-Key": TEST_KEY},
            json={
                "target": "Robert Smith",
                "max_depth": 1,
                "bypass_cache": True
            }
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "DISAMBIGUATION_REQUIRED"
        assert data["candidate_count"] == 2
        assert "candidates" in data
        # Ensure candidates are tokenized and return only discriminators
        candidates = data["candidates"]
        for c in candidates:
            assert "candidate_token" in c
            assert "discriminators" in c
            # Ensure full name/PII details are minimized/not fully leaked
            assert "name" not in c
    finally:
        for pt in patches:
            pt.stop()


@pytest.mark.asyncio
async def test_inv2_cache_authorization_adversarial(compliance_client, compliance_test_db) -> None:
    """INV-2 (Adversarial): Verify cache lookup is protected by PDP auth and cannot bypass authorization."""
    # Mock courtlistener configured
    with patch.object(orchestrator.courtlistener, "is_configured", return_value=True), \
         patch.object(orchestrator.courtlistener, "query", new_callable=AsyncMock, return_value={"results": []}):
         
        # 1. Authorized query from dev principal -> results get cached
        resp1 = compliance_client.post(
            "/api/v1/investigate",
            headers={"X-API-Key": "gatekeeper_dev_key_99"},
            json={
                "target": "John Smith",
                "action": "identity",
                "allowed_scopes": ["general"]
            }
        )
        assert resp1.status_code == 200
        
        # 2. Query from uncredentialed key requesting restricted scope -> must be blocked
        # (even though cache has the target data, PEP rejects it before checking the cache)
        resp2 = compliance_client.post(
            "/api/v1/investigate",
            headers={"X-API-Key": "key_public_basic"},
            json={
                "target": "John Smith",
                "action": "identity",
                "allowed_scopes": ["fcra_regulated"]
            }
        )
        assert resp2.status_code == 403


@pytest.mark.asyncio
async def test_inv3_regression_juneau_coincidental_address(compliance_test_db) -> None:
    """INV-3 (Adversarial/Regression): Verify unit number mismatch and 'In re' Mass-Torts yield low confidence."""
    async with compliance_test_db() as session:
        # Target has unit number Apartment 4
        target_name = "Alice Smith"
        target_entity = await DataFuser.get_or_create_entity(
            session, target_name, "name", "opencorporates"
        )
        
        # Manually link the target to an address entity with unit details
        addr_val = "Apartment 4, 120 4th St, Juneau, AK"
        addr_entity = await DataFuser.get_or_create_entity(
            session, addr_val, "address", "opencorporates"
        )
        await DataFuser.create_link(
            session, target_entity.id, addr_entity.id, "lives_at", "opencorporates", 1.0
        )
        await session.flush()
        
        # Scenario A: Coincidental address match in same building but different unit
        payload_diff_unit = {
            "results": [
                {
                    "name": "Bob Johnson",
                    "address": "Apartment 5, 120 4th St, Juneau, AK"
                }
            ]
        }
        await DataFuser.fuse_results(
            session, target_name, "name", "opencorporates", payload_diff_unit
        )
        await session.flush()
        
        # Link to Bob Johnson must have low confidence (0.40) due to unit mismatch
        bob_entity = await DataFuser.get_or_create_entity(
            session, "Bob Johnson", "name", "opencorporates"
        )
        from gatekeeperosint.db import EntityLink
        stmt = select(EntityLink).where(
            ((EntityLink.entity_a == target_entity.id) & (EntityLink.entity_b == bob_entity.id)) |
            ((EntityLink.entity_b == target_entity.id) & (EntityLink.entity_a == bob_entity.id))
        )
        res = await session.execute(stmt)
        link_bob = res.scalar_one_or_none()
        assert link_bob is not None
        assert link_bob.confidence_score == 0.40

        # Scenario B: Mass-Tort docket containing "In re Vioxx" (The Juneau litigation regression case)
        payload_mass_tort = {
            "results": [
                {
                    "name": "Charlie Miller",
                    "case_title": "In re Vioxx Products Liability Litigation"
                }
            ]
        }
        await DataFuser.fuse_results(
            session, target_name, "name", "courtlistener", payload_mass_tort
        )
        await session.flush()
        
        # Link to Charlie Miller must be restricted to 0.40 (unverified)
        charlie_entity = await DataFuser.get_or_create_entity(
            session, "Charlie Miller", "name", "courtlistener"
        )
        stmt_charlie = select(EntityLink).where(
            ((EntityLink.entity_a == target_entity.id) & (EntityLink.entity_b == charlie_entity.id)) |
            ((EntityLink.entity_b == target_entity.id) & (EntityLink.entity_a == charlie_entity.id))
        )
        res_charlie = await session.execute(stmt_charlie)
        link_charlie = res_charlie.scalar_one_or_none()
        assert link_charlie is not None
        assert link_charlie.confidence_score == 0.40


@pytest.mark.asyncio
async def test_verify_audit_log_chain_integrity(compliance_test_db) -> None:
    """INV-6 (Adversarial): Verify verify_audit_log_chain detects chain breaks and hash mismatches."""
    from gatekeeperosint.compliance import verify_audit_log_chain
    
    async with compliance_test_db() as session:
        # 1. Initially, empty database chain is valid
        assert await verify_audit_log_chain(session) is True
        
        # 2. Add two valid chained records
        from sqlalchemy import desc
        stmt_prev = select(AuditLog.record_hash).order_by(desc(AuditLog.timestamp), desc(AuditLog.id)).limit(1)
        res_prev = await session.execute(stmt_prev)
        prev_hash_val = res_prev.scalar_one_or_none()
        prev_hash = prev_hash_val if prev_hash_val else "GENESIS_HASH"

        log1 = AuditLog(
            principal_id="user1",
            purpose=Purpose.OWN_EXPOSURE.value,
            subject_target="8.8.8.8",
            sources_requested={"sources": ["reputation"]},
            sources_executed={"sources": ["virustotal"]},
            fields_returned={"fields": ["score"]},
            prev_hash=prev_hash
        )
        session.add(log1)
        await session.commit()
        await session.refresh(log1)
        
        log2 = AuditLog(
            principal_id="user1",
            purpose=Purpose.OWN_EXPOSURE.value,
            subject_target="8.8.8.9",
            sources_requested={"sources": ["reputation"]},
            sources_executed={"sources": ["virustotal"]},
            fields_returned={"fields": ["score"]},
            prev_hash=log1.record_hash
        )
        session.add(log2)
        await session.commit()
        
        # The chain must be intact
        assert await verify_audit_log_chain(session) is True
        
        # 3. Simulate out-of-band tampering by inserting a third record with a falsified prev_hash
        log3 = AuditLog(
            principal_id="user1",
            purpose=Purpose.OWN_EXPOSURE.value,
            subject_target="8.8.8.10",
            sources_requested={"sources": ["reputation"]},
            sources_executed={"sources": ["virustotal"]},
            fields_returned={"fields": ["score"]},
            prev_hash="TAMPERED_PREV_HASH" # Mismatch
        )
        session.add(log3)
        await session.commit()
        
        # Chain verification must now fail
        assert await verify_audit_log_chain(session) is False


@pytest.mark.asyncio
async def test_inv2_cache_no_cross_query_sharing(compliance_client, compliance_test_db) -> None:
    """INV-2 (Adversarial): Verify cache is query-scoped and does not share data across separate queries/requests."""
    # Mock courtlistener configured
    with patch.object(orchestrator.courtlistener, "is_configured", return_value=True), \
         patch.object(orchestrator.courtlistener, "query", new_callable=AsyncMock, return_value={"results": []}) as mock_query:

        # 1. Run first query -> executes query (cache miss)
        resp1 = compliance_client.post(
            "/api/v1/investigate",
            headers={"X-API-Key": "gatekeeper_dev_key_99"},
            json={
                "target": "John Smith",
                "action": "identity",
                "allowed_scopes": ["general"]
            }
        )
        assert resp1.status_code == 200
        assert mock_query.call_count == 1

        # 2. Run second query for the exact same target -> must also execute query (cache miss due to query-scoped/job_id caching)
        resp2 = compliance_client.post(
            "/api/v1/investigate",
            headers={"X-API-Key": "gatekeeper_dev_key_99"},
            json={
                "target": "John Smith",
                "action": "identity",
                "allowed_scopes": ["general"]
            }
        )
        assert resp2.status_code == 200
        # If cache were keyed by subject target, call_count would still be 1.
        # Since it is keyed by job_id (query-scoped), call_count must be 2.
        assert mock_query.call_count == 2

        # 3. Explicitly check database to verify different unique job_ids were generated upstream
        from gatekeeperosint.db import SearchJob
        async with compliance_test_db() as db_session:
            stmt_jobs = select(SearchJob).where(SearchJob.target == "John Smith")
            res_jobs = await db_session.execute(stmt_jobs)
            jobs = res_jobs.scalars().all()
            assert len(jobs) == 2
            assert jobs[0].id != jobs[1].id


@pytest.mark.asyncio
async def test_inv4_regulated_dark_no_constructor_calls(compliance_client) -> None:
    """INV-4 (Adversarial): Verify that uncredentialed requests never construct/initialize regulated provider classes."""
    # List of all provider private attributes on orchestrator that we want to track
    regulated_attrs = [
        "courtlistener", "opencorporates", "nppes", "regrid", "attom",
        "juneau_assessor", "loudoun_assessor", "bernco_assessor",
        "lake_il_assessor", "lake_oh_assessor", "miami_assessor",
        "wikidata", "epa_frs", "edgar", "sherlockeye", "fec",
        "dns", "crtsh", "gleif", "virustotal", "abuseipdb"
    ]
    
    # 1. Clear any cached lazy property instances on the global orchestrator to force construction on property access
    for attr in regulated_attrs:
        private_name = f"_{attr}"
        if hasattr(orchestrator, private_name):
            delattr(orchestrator, private_name)

    # 2. Patch the __init__, query and is_configured of all these provider classes in gatekeeperosint.providers
    init_mocks = {}
    patches = []
    
    provider_class_names = {
        "courtlistener": "CourtListenerProvider",
        "opencorporates": "OpenCorporatesProvider",
        "nppes": "NppesProvider",
        "regrid": "RegridProvider",
        "attom": "AttomProvider",
        "juneau_assessor": "JuneauAssessorProvider",
        "loudoun_assessor": "LoudounAssessorProvider",
        "bernco_assessor": "BerncoAssessorProvider",
        "lake_il_assessor": "LakeILAssessorProvider",
        "lake_oh_assessor": "LakeOHAssessorProvider",
        "miami_assessor": "MiamiAssessorProvider",
        "wikidata": "WikidataProvider",
        "epa_frs": "EpaFrsProvider",
        "edgar": "EdgarProvider",
        "sherlockeye": "SherlockeyeProvider",
        "fec": "FECProvider",
        "dns": "SystemDNSProvider",
        "crtsh": "CrtShProvider",
        "gleif": "GleifProvider",
        "virustotal": "VirusTotalProvider",
        "abuseipdb": "AbuseIPDBProvider",
    }
    
    for key, class_name in provider_class_names.items():
        # Mock __init__ to verify construction
        p_init = patch(f"gatekeeperosint.providers.{class_name}.__init__", return_value=None)
        mock_init = p_init.start()
        init_mocks[key] = mock_init
        patches.append(p_init)

        # Mock is_configured to return True so they run without actual credentials in config
        p_conf = patch(f"gatekeeperosint.providers.{class_name}.is_configured", return_value=True)
        p_conf.start()
        patches.append(p_conf)

        # Mock query to return empty results safely without network calls
        p_query = patch(f"gatekeeperosint.providers.{class_name}.query", new_callable=AsyncMock, return_value={"results": []})
        p_query.start()
        patches.append(p_query)
        
    try:
        # 3. Make an uncredentialed request to /api/v1/investigate for a name (which normally matches many identity/property/fec providers)
        # key_public_basic does NOT have credentials for Regrid, Attom, assessors, etc.
        resp = compliance_client.post(
            "/api/v1/investigate",
            headers={"X-API-Key": "key_public_basic"},
            json={
                "target": "John Smith",
                "action": "identity",
                "allowed_scopes": ["general"]
            }
        )
        assert resp.status_code == 200
        
        # 4. Verify that regulated dark/unauthorized constructors were NOT called
        # key_public_basic is authorized for PUBLIC_RECORD providers (e.g. courtlistener, opencorporates, nppes, wikidata, epa_frs, edgar, fec)
        # but NOT authorized for regulated/credentialed providers (e.g. regrid, attom, assessors, sherlockeye)
        unauthorized_providers = [
            "regrid", "attom", "juneau_assessor", "loudoun_assessor", "bernco_assessor",
            "lake_il_assessor", "lake_oh_assessor", "miami_assessor", "sherlockeye"
        ]
        
        for name in unauthorized_providers:
            assert init_mocks[name].call_count == 0, f"Provider '{name}' constructor was called for uncredentialed request!"
            
        # 5. Also verify that the authorized ones WERE indeed instantiated (our mock __init__ was called)
        authorized_providers = ["courtlistener", "opencorporates", "nppes", "wikidata", "epa_frs", "edgar", "fec"]
        for name in authorized_providers:
            assert init_mocks[name].call_count == 1, f"Provider '{name}' constructor was not called, but should have been authorized!"

    finally:
        for p in patches:
            p.stop()


@pytest.mark.asyncio
async def test_system_actor_verifies(compliance_test_db) -> None:
    """Assert that a record written with a null actor defaults to 'SYSTEM' and verifies correctly."""
    from gatekeeperosint.compliance import verify_audit_log_chain
    from gatekeeperosint.db import create_audit_log_entry
    
    async with compliance_test_db() as session:
        log = await create_audit_log_entry(
            db_session=session,
            event_type="QUERY",
            actor=None,
            event_body={"test": "data"},
            principal_id="SYSTEM",
            purpose=Purpose.PUBLIC_RECORD_GENERAL.value,
            subject_target="SYSTEM"
        )
        await session.commit()
        await session.refresh(log)
        
        assert log.actor == "SYSTEM"
        assert await verify_audit_log_chain(session) is True


@pytest.mark.asyncio
async def test_genesis_first_record(compliance_test_db) -> None:
    """Assert that the first record in an empty database is rooted at 'GENESIS_HASH'."""
    from gatekeeperosint.db import create_audit_log_entry
    
    async with compliance_test_db() as session:
        await session.execute(text("DELETE FROM audit_logs"))
        await session.commit()
        
        log = await create_audit_log_entry(
            db_session=session,
            event_type="QUERY",
            actor="SYSTEM",
            event_body={"test": "data"}
        )
        await session.commit()
        await session.refresh(log)
        
        assert log.prev_hash == "GENESIS_HASH"


@pytest.mark.asyncio
async def test_chain_fork_detection(compliance_test_db) -> None:
    """Assert that a chain fork (e.g. concurrent writes referencing the same prev_hash) is caught as a break."""
    from gatekeeperosint.compliance import verify_audit_log_chain
    
    async with compliance_test_db() as session:
        await session.execute(text("DELETE FROM audit_logs"))
        await session.commit()
        
        # Write first record (GENESIS)
        log1 = AuditLog(
            principal_id="user1",
            purpose=Purpose.OWN_EXPOSURE.value,
            subject_target="8.8.8.8",
            sources_requested={"s": []},
            sources_executed={"s": []},
            fields_returned={"f": []},
            prev_hash="GENESIS_HASH",
            actor="SYSTEM"
        )
        session.add(log1)
        await session.commit()
        await session.refresh(log1)
        
        # Write second record correctly chained to log1
        log2 = AuditLog(
            principal_id="user1",
            purpose=Purpose.OWN_EXPOSURE.value,
            subject_target="8.8.8.9",
            sources_requested={"s": []},
            sources_executed={"s": []},
            fields_returned={"f": []},
            prev_hash=log1.record_hash,
            actor="SYSTEM"
        )
        session.add(log2)
        await session.commit()
        await session.refresh(log2)
        
        # Verify valid chain
        assert await verify_audit_log_chain(session) is True
        
        # Write a third record that forks by referencing log1's hash instead of log2's hash
        log3 = AuditLog(
            principal_id="user1",
            purpose=Purpose.OWN_EXPOSURE.value,
            subject_target="8.8.8.10",
            sources_requested={"s": []},
            sources_executed={"s": []},
            fields_returned={"f": []},
            prev_hash=log1.record_hash,
            actor="SYSTEM"
        )
        session.add(log3)
        await session.commit()
        
        # Verify chain verification fails due to fork/break
        assert await verify_audit_log_chain(session) is False





# tests/test_fuser.py
"""Unit tests for the DataFuser entity parsing and correlation graph logic."""

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker

from gatekeeperosint.db import Base, Entity, EntityLink
from gatekeeperosint.fuser import DataFuser

@pytest.fixture
async def db_session():
    """Provides an in-memory SQLite database session for isolated testing."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    
    await engine.dispose()

def test_extract_entities_regex() -> None:
    """Test regex extraction of security indicators from raw payloads."""
    payload = {
        "metadata": {
            "author": "malicious-actor@threatdomain.com",
            "contact_phone": "+1 (555) 019-2834",
            "notes": "Spotted scanning from 192.168.1.100 (private, ignored) and public 8.8.8.8 IP."
        },
        "indicators": [
            {"domain": "evilscan.org", "md5": "44ea492211a7567d1a296317b6a12b67"},
            {"sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
        ]
    }

    extracted = DataFuser.extract_entities(payload)
    
    assert "malicious-actor@threatdomain.com" in extracted["email"]
    assert "evilscan.org" in extracted["domain"]
    assert "8.8.8.8" in extracted["ip"]
    assert "192.168.1.100" not in extracted["ip"]  # Private IP ignored
    assert "+15550192834" in extracted["phone"]
    assert "44ea492211a7567d1a296317b6a12b67" in extracted["hash"]
    assert "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" in extracted["hash"]

@pytest.mark.asyncio
async def test_fuse_results_persists_entities(db_session: AsyncSession) -> None:
    """Test that fuse_results creates entity nodes and relational edges in DB."""
    target = "example.com"
    target_type = "domain"
    provider_name = "system_dns"
    
    payload = {
        "a": ["93.184.216.34"],
        "txt": ["v=spf1 include:_spf.google.com -all"],
        "dmarc": ["v=DMARC1; p=none"]
    }

    async with db_session.begin():
        extracted = await DataFuser.fuse_results(
            db_session, target, target_type, provider_name, payload
        )

    assert "93.184.216.34" in extracted["ip"]

    # Verify entities exist in database
    stmt_entities = select(Entity)
    res_entities = await db_session.execute(stmt_entities)
    entities = res_entities.scalars().all()
    
    entity_values = {e.value for e in entities}
    assert "example.com" in entity_values
    assert "93.184.216.34" in entity_values

    # Verify EntityLink exist in database
    stmt_links = select(EntityLink)
    res_links = await db_session.execute(stmt_links)
    links = res_links.scalars().all()

    assert len(links) >= 1
    assert links[0].connection_type == "resolved_ip"
    assert links[0].discovered_via_provider == "system_dns"
    assert links[0].confidence_score == 1.0


@pytest.mark.asyncio
async def test_fuse_results_juneau_assessor(db_session: AsyncSession) -> None:
    """Test that Juneau Assessor results correctly fuse owners and addresses with compliance metadata."""
    target = "State of Alaska"
    target_type = "name"
    provider_name = "juneau_assessor"

    payload = {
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

    async with db_session.begin():
        extracted = await DataFuser.fuse_results(
            db_session, target, target_type, provider_name, payload
        )

    # State of Alaska is owner name, 120 4th St is address
    assert "State of Alaska" in extracted["name"]
    assert "120 4th St, Juneau, AK 99801" in extracted["address"]

    # Verify entities exist in database with fcra_regulated permitted_use
    stmt_entities = select(Entity)
    res_entities = await db_session.execute(stmt_entities)
    entities = res_entities.scalars().all()

    entity_values = {e.value for e in entities}
    assert "state of alaska" in entity_values
    assert "120 4th st, juneau, ak 99801" in entity_values

    for entity in entities:
        if entity.value in ("state of alaska", "120 4th st, juneau, ak 99801"):
            assert entity.permitted_use == "fcra_regulated"

    # Verify EntityLinks are set up as property_owner_of with fcra_regulated
    stmt_links = select(EntityLink)
    res_links = await db_session.execute(stmt_links)
    links = res_links.scalars().all()

    assert len(links) >= 1
    found_link = False
    for l in links:
        if l.connection_type == "property_owner_of" and l.discovered_via_provider == "juneau_assessor":
            found_link = True
            assert l.confidence_score == 0.95
            assert l.permitted_use == "fcra_regulated"

    assert found_link is True


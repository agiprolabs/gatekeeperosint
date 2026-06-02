# gatekeeperosint/compliance.py
"""Compliance gating models, registries, and authorization logic."""

import logging
from enum import Enum
from typing import Dict, List, Set
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

class Purpose(str, Enum):
    DEBT_COLLECTION = "DEBT_COLLECTION"
    PROCESS_SERVICE = "PROCESS_SERVICE"
    ASSET_RECOVERY = "ASSET_RECOVERY"
    FRAUD_INVESTIGATION = "FRAUD_INVESTIGATION"
    LEGAL_PROCEEDING = "LEGAL_PROCEEDING"
    INSURANCE_CLAIM = "INSURANCE_CLAIM"
    TENANT_SCREENING = "TENANT_SCREENING"
    EMPLOYMENT_SCREENING = "EMPLOYMENT_SCREENING"
    CREDIT_ELIGIBILITY = "CREDIT_ELIGIBILITY"
    OWN_EXPOSURE = "OWN_EXPOSURE"
    PUBLIC_RECORD_GENERAL = "PUBLIC_RECORD_GENERAL"

class Principal(BaseModel):
    id: str
    organization: str
    role: str
    is_verified: bool
    credentialed_purposes: Set[Purpose]

class SourceMetadata(BaseModel):
    name: str
    regime: str  # GLBA, DPPA, FCRA, PUBLIC_RECORD
    allowed_purposes: Set[Purpose]
    requires_credentialing: bool
    returns_pii_level: str  # HIGH, MEDIUM, LOW

# Static Principal repository mapping API Keys to credentialed Principals
PRINCIPAL_REGISTRY: Dict[str, Principal] = {
    "key_public_basic": Principal(
        id="public_basic_user",
        organization="Public Interest",
        role="Researcher",
        is_verified=True,
        credentialed_purposes={Purpose.PUBLIC_RECORD_GENERAL}
    ),
    "key_environmental_compliance": Principal(
        id="environmental_auditor",
        organization="EcoAudit Inc",
        role="Auditor",
        is_verified=True,
        credentialed_purposes={Purpose.OWN_EXPOSURE, Purpose.PUBLIC_RECORD_GENERAL}
    ),
    "key_investigator_pro": Principal(
        id="investigator_pro_user",
        organization="Apex Investigations",
        role="Licensed Investigator",
        is_verified=True,
        credentialed_purposes={
            Purpose.DEBT_COLLECTION,
            Purpose.PROCESS_SERVICE,
            Purpose.ASSET_RECOVERY,
            Purpose.FRAUD_INVESTIGATION,
            Purpose.INSURANCE_CLAIM,
            Purpose.LEGAL_PROCEEDING,
            Purpose.PUBLIC_RECORD_GENERAL
        }
    ),
    "key_political_analyst": Principal(
        id="political_analyst_user",
        organization="PolitiMetrics",
        role="Analyst",
        is_verified=True,
        credentialed_purposes={Purpose.OWN_EXPOSURE, Purpose.PUBLIC_RECORD_GENERAL}
    ),
    "gatekeeper_dev_key_99": Principal(
        id="developer_root",
        organization="GatekeeperOSINT Core Team",
        role="Developer",
        is_verified=True,
        credentialed_purposes=set(Purpose)
    )
}

# Static Source Registry detailing rules for each database connector
SOURCE_REGISTRY: Dict[str, SourceMetadata] = {
    "abuseipdb": SourceMetadata(
        name="AbuseIPDB",
        regime="GLBA",
        allowed_purposes={Purpose.FRAUD_INVESTIGATION, Purpose.OWN_EXPOSURE},
        requires_credentialing=True,
        returns_pii_level="LOW"
    ),
    "censys": SourceMetadata(
        name="Censys",
        regime="GLBA",
        allowed_purposes={Purpose.FRAUD_INVESTIGATION, Purpose.OWN_EXPOSURE},
        requires_credentialing=True,
        returns_pii_level="LOW"
    ),
    "crtsh": SourceMetadata(
        name="crt.sh",
        regime="PUBLIC_RECORD",
        allowed_purposes=set(Purpose),
        requires_credentialing=False,
        returns_pii_level="LOW"
    ),
    "haveibeenpwned": SourceMetadata(
        name="HaveIBeenPwned",
        regime="GLBA",
        allowed_purposes={Purpose.FRAUD_INVESTIGATION, Purpose.OWN_EXPOSURE},
        requires_credentialing=True,
        returns_pii_level="MEDIUM"
    ),
    "sherlockeye": SourceMetadata(
        name="Sherlockeye",
        regime="GLBA",
        allowed_purposes={
            Purpose.FRAUD_INVESTIGATION,
            Purpose.DEBT_COLLECTION,
            Purpose.OWN_EXPOSURE,
            Purpose.LEGAL_PROCEEDING
        },
        requires_credentialing=True,
        returns_pii_level="HIGH"
    ),
    "system_dns": SourceMetadata(
        name="System DNS",
        regime="PUBLIC_RECORD",
        allowed_purposes=set(Purpose),
        requires_credentialing=False,
        returns_pii_level="LOW"
    ),
    "virustotal": SourceMetadata(
        name="VirusTotal",
        regime="GLBA",
        allowed_purposes={Purpose.FRAUD_INVESTIGATION, Purpose.OWN_EXPOSURE},
        requires_credentialing=True,
        returns_pii_level="LOW"
    ),
    "courtlistener": SourceMetadata(
        name="CourtListener (Free Law Project)",
        regime="PUBLIC_RECORD",
        allowed_purposes=set(Purpose),
        requires_credentialing=False,
        returns_pii_level="LOW"
    ),
    "edgar": SourceMetadata(
        name="SEC EDGAR",
        regime="PUBLIC_RECORD",
        allowed_purposes=set(Purpose),
        requires_credentialing=False,
        returns_pii_level="LOW"
    ),
    "opencorporates": SourceMetadata(
        name="OpenCorporates",
        regime="PUBLIC_RECORD",
        allowed_purposes=set(Purpose),
        requires_credentialing=False,
        returns_pii_level="MEDIUM"
    ),
    "gleif": SourceMetadata(
        name="GLEIF",
        regime="PUBLIC_RECORD",
        allowed_purposes=set(Purpose),
        requires_credentialing=False,
        returns_pii_level="LOW"
    ),
    "nppes": SourceMetadata(
        name="CMS NPPES (NPI Registry)",
        regime="PUBLIC_RECORD",
        allowed_purposes=set(Purpose),
        requires_credentialing=False,
        returns_pii_level="MEDIUM"
    ),
    "regrid": SourceMetadata(
        name="Regrid",
        regime="FCRA",
        allowed_purposes={
            Purpose.TENANT_SCREENING,
            Purpose.EMPLOYMENT_SCREENING,
            Purpose.CREDIT_ELIGIBILITY,
            Purpose.DEBT_COLLECTION,
            Purpose.ASSET_RECOVERY
        },
        requires_credentialing=True,
        returns_pii_level="HIGH"
    ),
    "attom": SourceMetadata(
        name="ATTOM",
        regime="FCRA",
        allowed_purposes={
            Purpose.TENANT_SCREENING,
            Purpose.EMPLOYMENT_SCREENING,
            Purpose.CREDIT_ELIGIBILITY,
            Purpose.DEBT_COLLECTION,
            Purpose.ASSET_RECOVERY
        },
        requires_credentialing=True,
        returns_pii_level="HIGH"
    ),
    "firecrawl": SourceMetadata(
        name="Firecrawl Scraper",
        regime="GLBA",
        allowed_purposes={Purpose.FRAUD_INVESTIGATION, Purpose.OWN_EXPOSURE},
        requires_credentialing=True,
        returns_pii_level="MEDIUM"
    ),
    "juneau_assessor": SourceMetadata(
        name="City and Borough of Juneau Assessor Database",
        regime="FCRA",
        allowed_purposes={
            Purpose.TENANT_SCREENING,
            Purpose.EMPLOYMENT_SCREENING,
            Purpose.CREDIT_ELIGIBILITY,
            Purpose.DEBT_COLLECTION,
            Purpose.ASSET_RECOVERY
        },
        requires_credentialing=True,
        returns_pii_level="MEDIUM"
    ),
    "loudoun_assessor": SourceMetadata(
        name="Loudoun County, VA Assessor Database",
        regime="FCRA",
        allowed_purposes={
            Purpose.TENANT_SCREENING,
            Purpose.EMPLOYMENT_SCREENING,
            Purpose.CREDIT_ELIGIBILITY,
            Purpose.DEBT_COLLECTION,
            Purpose.ASSET_RECOVERY
        },
        requires_credentialing=True,
        returns_pii_level="MEDIUM"
    ),
    "bernco_assessor": SourceMetadata(
        name="Bernalillo County, NM Assessor Database",
        regime="FCRA",
        allowed_purposes={
            Purpose.TENANT_SCREENING,
            Purpose.EMPLOYMENT_SCREENING,
            Purpose.CREDIT_ELIGIBILITY,
            Purpose.DEBT_COLLECTION,
            Purpose.ASSET_RECOVERY
        },
        requires_credentialing=True,
        returns_pii_level="MEDIUM"
    ),
    "lake_il_assessor": SourceMetadata(
        name="Lake County, IL Assessor Database",
        regime="FCRA",
        allowed_purposes={
            Purpose.TENANT_SCREENING,
            Purpose.EMPLOYMENT_SCREENING,
            Purpose.CREDIT_ELIGIBILITY,
            Purpose.DEBT_COLLECTION,
            Purpose.ASSET_RECOVERY
        },
        requires_credentialing=True,
        returns_pii_level="MEDIUM"
    ),
    "lake_oh_assessor": SourceMetadata(
        name="Lake County, OH Assessor Database",
        regime="FCRA",
        allowed_purposes={
            Purpose.TENANT_SCREENING,
            Purpose.EMPLOYMENT_SCREENING,
            Purpose.CREDIT_ELIGIBILITY,
            Purpose.DEBT_COLLECTION,
            Purpose.ASSET_RECOVERY
        },
        requires_credentialing=True,
        returns_pii_level="MEDIUM"
    ),
    "miami_assessor": SourceMetadata(
        name="Miami-Dade County, FL Property Database",
        regime="FCRA",
        allowed_purposes={
            Purpose.TENANT_SCREENING,
            Purpose.EMPLOYMENT_SCREENING,
            Purpose.CREDIT_ELIGIBILITY,
            Purpose.DEBT_COLLECTION,
            Purpose.ASSET_RECOVERY
        },
        requires_credentialing=True,
        returns_pii_level="MEDIUM"
    ),
    "wikidata": SourceMetadata(
        name="Wikidata Open Knowledge Base",
        regime="PUBLIC_RECORD",
        allowed_purposes=set(Purpose),
        requires_credentialing=False,
        returns_pii_level="LOW"
    ),
    "epa_frs": SourceMetadata(
        name="EPA Envirofacts (Facility Registry Service)",
        regime="PUBLIC_RECORD",
        allowed_purposes=set(Purpose),
        requires_credentialing=False,
        returns_pii_level="LOW"
    ),
    "fec": SourceMetadata(
        name="Federal Election Commission (OpenFEC)",
        regime="PUBLIC_RECORD",
        allowed_purposes=set(Purpose),
        requires_credentialing=False,
        returns_pii_level="LOW"
    )
}

def authorize(
    principal: Principal,
    purpose: Purpose,
    source_name: str,
    subject: str
) -> bool:
    """Evaluate compliance gating authorization.
    
    Returns True if query is allowed, False otherwise.
    """
    # 1. Enforce that Principal is credentialed to assert this Purpose
    if purpose not in principal.credentialed_purposes:
        logger.warning(
            "Access Denied: Principal '%s' is not credentialed to assert purpose '%s'",
            principal.id, purpose
        )
        return False

    # 2. Get Source Metadata rules
    source_meta = SOURCE_REGISTRY.get(source_name)
    if not source_meta:
        logger.warning("Access Denied: Unknown source connector '%s'", source_name)
        return False

    # 3. Check if the Purpose is permitted by the Source's regulatory regime
    if purpose not in source_meta.allowed_purposes:
        logger.warning(
            "Access Denied: Purpose '%s' is not allowed on source '%s' (Regime: %s)",
            purpose, source_name, source_meta.regime
        )
        return False

    # 4. Check credentialing requirement for sensitive regimes (GLBA, DPPA, FCRA)
    if source_meta.requires_credentialing and not principal.is_verified:
        logger.warning(
            "Access Denied: Source '%s' requires verification but Principal '%s' is unverified",
            source_name, principal.id
        )
        return False

    logger.info(
        "Access Allowed: Principal '%s' -> Purpose '%s' -> Source '%s' -> Subject '%s'",
        principal.id, purpose, source_name, subject[:20]
    )
    return True

def is_scope_authorized(principal: Principal, purpose: Purpose, permitted_use: str) -> bool:
    """Check if a compliance scope tag (e.g. fcra_regulated) is authorized.
    
    Evaluates Principal credentials and asserted Purpose.
    """
    if not permitted_use or permitted_use == "general":
        return True

    # 1. Enforce that Principal is credentialed to assert this Purpose
    if purpose not in principal.credentialed_purposes:
        return False

    # 2. Match scope to permissible purposes
    if permitted_use == "fcra_regulated":
        allowed_fcra_purposes = {
            Purpose.TENANT_SCREENING,
            Purpose.EMPLOYMENT_SCREENING,
            Purpose.CREDIT_ELIGIBILITY,
            Purpose.DEBT_COLLECTION,
            Purpose.ASSET_RECOVERY
        }
        return purpose in allowed_fcra_purposes

    if permitted_use == "political_only":
        return purpose in {Purpose.OWN_EXPOSURE, Purpose.PUBLIC_RECORD_GENERAL}

    if permitted_use == "rcra_regulated":
        return purpose in {Purpose.OWN_EXPOSURE, Purpose.PUBLIC_RECORD_GENERAL}

    if permitted_use == "internal_only":
        allowed_internal_purposes = {
            Purpose.FRAUD_INVESTIGATION,
            Purpose.OWN_EXPOSURE,
            Purpose.DEBT_COLLECTION,
            Purpose.LEGAL_PROCEEDING
        }
        return purpose in allowed_internal_purposes

    return True

# Map of Purpose to allowed entity types in Dossier graph
PURPOSE_ALLOWED_ENTITIES: Dict[Purpose, Set[str]] = {
    Purpose.PROCESS_SERVICE: {"name", "address", "phone"},
    Purpose.DEBT_COLLECTION: {"name", "address", "phone", "email", "username"},
    Purpose.ASSET_RECOVERY: {"name", "address", "phone", "email", "username"},
    Purpose.LEGAL_PROCEEDING: {"name", "address", "phone", "email", "username"},
    Purpose.INSURANCE_CLAIM: {"name", "address", "phone", "email", "username"},
    Purpose.TENANT_SCREENING: {"name", "address", "phone", "email", "username"},
    Purpose.EMPLOYMENT_SCREENING: {"name", "address", "phone", "email", "username"},
    Purpose.CREDIT_ELIGIBILITY: {"name", "address", "phone", "email", "username"},
    Purpose.FRAUD_INVESTIGATION: {"name", "address", "phone", "email", "username", "domain", "ip", "hash", "url"},
    Purpose.OWN_EXPOSURE: {"name", "address", "phone", "email", "username", "domain", "ip", "hash", "url"},
    Purpose.PUBLIC_RECORD_GENERAL: {"name", "address", "phone", "email", "username", "domain", "ip", "hash", "url"}
}

def minimize_fields(dossier_data: dict, purpose: Purpose) -> dict:
    """Enforce server-side field and entity minimization based on the asserted Purpose."""
    allowed_types = PURPOSE_ALLOWED_ENTITIES.get(purpose, set())
    
    # 1. Filter entities in graph
    graph = dossier_data.get("graph", {})
    entities = graph.get("entities", [])
    filtered_entities = []
    filtered_ids = set()
    
    is_fcra = purpose in {Purpose.TENANT_SCREENING, Purpose.EMPLOYMENT_SCREENING, Purpose.CREDIT_ELIGIBILITY}
    
    for ent in entities:
        etype = ent.get("type")
        val = ent.get("value", "")
        
        # Strip political data for FCRA purposes
        if is_fcra:
            if etype == "username" and val.upper().startswith("FEC:"):
                continue
            if "political" in ent.get("connection_type", "").lower() or "political" in ent.get("type", "").lower():
                continue
                
        if etype in allowed_types:
            filtered_entities.append(ent)
            filtered_ids.add(ent.get("id"))
            
    # 2. Filter links in graph
    links = graph.get("links", [])
    filtered_links = []
    for link in links:
        src = link.get("source_id")
        tgt = link.get("target_id")
        ltype = link.get("type", "")
        
        if is_fcra and "political" in ltype.lower():
            continue
            
        if src in filtered_ids and tgt in filtered_ids:
            filtered_links.append(link)
            
    dossier_data["graph"]["entities"] = filtered_entities
    dossier_data["graph"]["links"] = filtered_links
    
    return dossier_data

def minimize_report(report_data: dict, purpose: Purpose) -> dict:
    """Enforce server-side field and entity minimization for single investigate report payloads."""
    allowed_types = PURPOSE_ALLOWED_ENTITIES.get(purpose, set())
    is_fcra = purpose in {Purpose.TENANT_SCREENING, Purpose.EMPLOYMENT_SCREENING, Purpose.CREDIT_ELIGIBILITY}
    
    # Results is a list of dicts
    results = report_data.get("results", [])
    if isinstance(results, list):
        filtered_results = []
        for r in results:
            if isinstance(r, dict):
                etype = r.get("type")
                if etype and etype not in allowed_types:
                    continue
                
                # Strip political information if FCRA
                if is_fcra:
                    val = r.get("value", "")
                    if etype == "username" and isinstance(val, str) and val.upper().startswith("FEC:"):
                        continue
                    if any("political" in str(x).lower() or "fec" in str(x).lower() for x in r.values()):
                        continue
                    clean_r = {}
                    for k, v in r.items():
                        if "political" not in k.lower() and "fec" not in k.lower():
                            clean_r[k] = v
                    filtered_results.append(clean_r)
                else:
                    filtered_results.append(r)
            else:
                filtered_results.append(r)
        report_data["results"] = filtered_results
        
    return report_data

import hashlib
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from gatekeeperosint.db import APIKeyModel, PrincipalModel, PrincipalPurposeModel

async def resolve_principal_from_api_key(session: AsyncSession, api_key: str) -> Principal | None:
    """Hash the API key, lookup in the database, and fetch the Principal and credentialed purposes."""
    if not api_key:
        return None
        
    key_hash = hashlib.sha256(api_key.encode()).hexdigest()
    
    stmt = (
        select(PrincipalModel)
        .join(APIKeyModel)
        .where(APIKeyModel.key_hash == key_hash)
    )
    res = await session.execute(stmt)
    db_principal = res.scalar_one_or_none()
    
    if not db_principal:
        return None
        
    # Get all credentialed purposes
    stmt_purp = select(PrincipalPurposeModel).where(PrincipalPurposeModel.principal_id == db_principal.id)
    res_purp = await session.execute(stmt_purp)
    db_purps = res_purp.scalars().all()
    
    purposes = {Purpose(p.purpose_code) for p in db_purps}
    
    return Principal(
        id=db_principal.id,
        organization=db_principal.organization,
        role=db_principal.role,
        is_verified=db_principal.is_verified,
        credentialed_purposes=purposes
    )

async def seed_compliance_data(session: AsyncSession) -> None:
    """Seed default principals, credentialed purposes, and API keys if they do not exist."""
    # Check if there are any principals
    stmt = select(PrincipalModel).limit(1)
    res = await session.execute(stmt)
    if res.scalar_one_or_none():
        return # Already seeded
        
    logger.info("Seeding compliance database with default Principals and hashed API Keys...")
    
    default_principals_data = [
        ("key_public_basic", "public_basic_user", "Public Interest", "Researcher", True, {Purpose.PUBLIC_RECORD_GENERAL}),
        ("key_environmental_compliance", "environmental_auditor", "EcoAudit Inc", "Auditor", True, {Purpose.OWN_EXPOSURE, Purpose.PUBLIC_RECORD_GENERAL}),
        ("key_investigator_pro", "investigator_pro_user", "Apex Investigations", "Licensed Investigator", True, {
            Purpose.DEBT_COLLECTION,
            Purpose.PROCESS_SERVICE,
            Purpose.ASSET_RECOVERY,
            Purpose.FRAUD_INVESTIGATION,
            Purpose.INSURANCE_CLAIM,
            Purpose.LEGAL_PROCEEDING,
            Purpose.PUBLIC_RECORD_GENERAL
        }),
        ("key_political_analyst", "political_analyst_user", "PolitiMetrics", "Analyst", True, {Purpose.OWN_EXPOSURE, Purpose.PUBLIC_RECORD_GENERAL}),
        ("gatekeeper_dev_key_99", "developer_root", "GatekeeperOSINT Core Team", "Developer", True, set(Purpose)),
    ]
    
    from gatekeeperosint.config import Config
    test_key = Config.DOSSIER_API_KEY
    if test_key and test_key not in [d[0] for d in default_principals_data]:
        default_principals_data.append((test_key, "developer_root", "GatekeeperOSINT Core Team", "Developer", True, set(Purpose)))
        
    for raw_key, p_id, org, role, verified, purposes in default_principals_data:
        stmt_check = select(PrincipalModel).where(PrincipalModel.id == p_id)
        res_check = await session.execute(stmt_check)
        p_model = res_check.scalar_one_or_none()
        
        if not p_model:
            p_model = PrincipalModel(
                id=p_id,
                organization=org,
                role=role,
                is_verified=verified
            )
            session.add(p_model)
            
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        stmt_hash = select(APIKeyModel).where(APIKeyModel.key_hash == key_hash)
        res_hash = await session.execute(stmt_hash)
        if not res_hash.scalar_one_or_none():
            session.add(APIKeyModel(key_hash=key_hash, principal_id=p_id))
            
        for purp in purposes:
            stmt_p = select(PrincipalPurposeModel).where(
                (PrincipalPurposeModel.principal_id == p_id) & 
                (PrincipalPurposeModel.purpose_code == purp.value)
            )
            res_p = await session.execute(stmt_p)
            if not res_p.scalar_one_or_none():
                session.add(PrincipalPurposeModel(principal_id=p_id, purpose_code=purp.value))
                
    await session.commit()


async def verify_audit_log_chain_details(session: AsyncSession) -> tuple[bool, dict]:
    """Verify integrity of the database audit log hash chain and build the event body details.
    
    This function is pure read-only and has no database side effects.
    """
    from sqlalchemy import select
    from gatekeeperosint.db import AuditLog
    import json
    import hashlib
    
    stmt = select(AuditLog).order_by(AuditLog.timestamp.asc(), AuditLog.id.asc())
    res = await session.execute(stmt)
    logs = res.scalars().all()
    
    expected_prev_hash = "GENESIS_HASH"
    intact = True
    broken_idx = None
    fail_reason = "ok"
    records_checked = 0
    
    for idx, log in enumerate(logs):
        if log.prev_hash != expected_prev_hash:
            logger.error(
                "Audit log chain broken: log id %s has prev_hash %s, expected %s",
                log.id, log.prev_hash, expected_prev_hash
            )
            intact = False
            broken_idx = idx
            fail_reason = "chain_broken"
            break
            
        canonical_data = {
            "prev_hash": log.prev_hash,
            "principal_id": log.principal_id,
            "purpose": log.purpose,
            "subject_target": log.subject_target,
            "sources_requested": log.sources_requested,
            "sources_executed": log.sources_executed,
            "fields_returned": log.fields_returned,
            "event_type": log.event_type or "QUERY",
            "actor": log.actor or "SYSTEM",
            "schema_version": log.schema_version or "1.0",
            "event_body": log.event_body or {},
        }
        serialized = json.dumps(canonical_data, sort_keys=True)
        recalculated_hash = hashlib.sha256(serialized.encode('utf-8')).hexdigest()
        
        if log.record_hash != recalculated_hash:
            logger.error(
                "Audit log hash mismatch: log id %s has record_hash %s, calculated %s",
                log.id, log.record_hash, recalculated_hash
            )
            intact = False
            broken_idx = idx
            fail_reason = "hash_mismatch"
            break
            
        expected_prev_hash = log.record_hash
        records_checked += 1
        
    event_body = {
        "check_type": "CHAIN_VERIFY",
        "outcome": "PASS" if intact else "FAIL",
        "records_checked": records_checked,
    }
    if not intact:
        event_body["broken_at_index"] = broken_idx
        event_body["reason"] = fail_reason
        
    return intact, event_body


async def verify_audit_log_chain(session: AsyncSession) -> bool:
    """Verify integrity of the database audit log hash chain without side effects.
    
    Returns True if the chain is intact, False if tampering is detected.
    """
    intact, _ = await verify_audit_log_chain_details(session)
    return intact


async def record_integrity_result(session: AsyncSession, event_body: dict):
    """Write an INTEGRITY check outcome event to the audit log."""
    from gatekeeperosint.db import create_audit_log_entry
    log_entry = await create_audit_log_entry(
        db_session=session,
        event_type="INTEGRITY",
        actor="SYSTEM",
        event_body=event_body,
        principal_id="SYSTEM",
        purpose="SYSTEM_EVENT",
        subject_target="SYSTEM"
    )
    return log_entry





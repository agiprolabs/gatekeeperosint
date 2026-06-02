# gatekeeperosint/web_server.py
"""FastAPI Gateway exposing the GatekeeperOSINT control plane as a REST API service."""

import logging
import os
from typing import Any, Dict, List, Optional
from datetime import datetime

import aiohttp
from fastapi import FastAPI, Depends, Header, HTTPException, Query, status, Request
from fastapi.responses import HTMLResponse
from mcp.server.sse import SseServerTransport
from starlette.routing import Route, Mount
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from gatekeeperosint.config import Config
from gatekeeperosint.db import AsyncSessionLocal, SearchJob, Entity, EntityLink
from gatekeeperosint.orchestrator import OSINTOrchestrator
from gatekeeperosint.mcp_server import app as mcp_app

logging.basicConfig(level=logging.INFO, format="[REST] %(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

from fastapi.staticfiles import StaticFiles

from contextlib import asynccontextmanager

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Ensure database tables exist and compliance seeding is completed on application startup."""
    from gatekeeperosint.db import init_db
    from gatekeeperosint.compliance import seed_compliance_data
    await init_db()
    async with AsyncSessionLocal() as session:
        await seed_compliance_data(session)
    yield

app = FastAPI(
    title="GatekeeperOSINT API",
    description="Aggregated OSINT & data fusion control plane for AI agents.",
    version="1.0.0",
    lifespan=lifespan,
)

REPORTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "reports"))
if not os.path.exists(REPORTS_DIR):
    os.makedirs(REPORTS_DIR)
app.mount("/reports", StaticFiles(directory=REPORTS_DIR), name="reports")

orchestrator = OSINTOrchestrator()
HTML_PATH = os.path.join(os.path.dirname(__file__), "index.html")

sse = SseServerTransport("/messages")

async def handle_sse(request: Request):
    """Establish SSE transport connection stream for Model Context Protocol."""
    async with sse.connect_sse(request.scope, request.receive, request._send) as (read_stream, write_stream):
        await mcp_app.run(
            read_stream,
            write_stream,
            mcp_app.create_initialization_options()
        )

app.router.routes.append(Route("/sse", endpoint=handle_sse, methods=["GET"]))
app.router.routes.append(Mount("/messages", app=sse.handle_post_message))

@app.get("/", response_class=HTMLResponse)
async def get_portal():
    """Serve the GatekeeperOSINT API and MCP documentation portal page."""
    if os.path.exists(HTML_PATH):
        with open(HTML_PATH, "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse(content="<h1>GatekeeperOSINT Developer Hub</h1><p>Documentation portal index.html is missing.</p>")





def process_ip(ip: str | None) -> str:
    import hashlib
    if not ip:
        return "unknown"
    return hashlib.sha256(ip.encode('utf-8')).hexdigest()[:16]

async def record_auth_event(
    outcome: str,
    credential_ref: str,
    reason: str,
    source_ip: str | None
) -> None:
    from gatekeeperosint.db import create_audit_log_entry, AsyncSessionLocal
    async with AsyncSessionLocal() as local_sess:
        await create_audit_log_entry(
            db_session=local_sess,
            event_type="AUTH",
            actor="SYSTEM",
            event_body={
                "outcome": outcome,
                "credential_ref": credential_ref,
                "reason": reason,
                "source_ip": process_ip(source_ip)
            },
            principal_id="SYSTEM",
            purpose="SYSTEM_EVENT",
            subject_target="SYSTEM"
        )
        await local_sess.commit()

async def record_denial_event(
    principal: Any,
    purpose: Any,
    target: str,
    sources_planned: List[str],
    deny_reason: str
) -> None:
    from gatekeeperosint.db import create_audit_log_entry, make_subject_token, AsyncSessionLocal
    subject_token = make_subject_token(target)
    actor_id = principal.id if hasattr(principal, "id") else str(principal)
    purpose_val = purpose.value if hasattr(purpose, "value") else str(purpose)
    async with AsyncSessionLocal() as local_sess:
        await create_audit_log_entry(
            db_session=local_sess,
            event_type="DENIAL",
            actor=actor_id,
            event_body={
                "declared_purpose": purpose_val,
                "subject_token": subject_token,
                "sources_planned": sources_planned,
                "pdp_decision": "DENY",
                "deny_reason": deny_reason
            },
            principal_id=actor_id,
            purpose=purpose_val,
            subject_target=target
        )
        await local_sess.commit()

async def record_disambiguation_event(
    principal: Any,
    purpose: Any,
    target: str,
    query_id: str,
    candidates: List[Dict[str, Any]]
) -> None:
    from gatekeeperosint.db import create_audit_log_entry, make_subject_token, AsyncSessionLocal
    subject_token = make_subject_token(target)
    discriminators = []
    for c in candidates:
        if c.get("state") and "state" not in discriminators:
            discriminators.append("state")
        if c.get("employer") and "employer" not in discriminators:
            discriminators.append("employer")
    actor_id = principal.id if hasattr(principal, "id") else str(principal)
    purpose_val = purpose.value if hasattr(purpose, "value") else str(purpose)
    async with AsyncSessionLocal() as local_sess:
        await create_audit_log_entry(
            db_session=local_sess,
            event_type="DISAMBIGUATION",
            actor=actor_id,
            event_body={
                "query_id": query_id,
                "seed_token": subject_token,
                "candidate_count": len(candidates),
                "discriminators_exposed": discriminators
            },
            principal_id=actor_id,
            purpose=purpose_val,
            subject_target=target
        )
        await local_sess.commit()

# Dependency to get a database session
async def get_db():
    async with AsyncSessionLocal() as session:
        yield session

# Dependency to verify paid service API Keys and return authorized scopes (bridge logic)
async def verify_api_key(
    request: Request,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    db_session: AsyncSession = Depends(get_db)
) -> List[str]:
    from gatekeeperosint.compliance import resolve_principal_from_api_key, Purpose
    import hashlib
    source_ip = request.client.host if request.client else None
    if not x_api_key:
        await record_auth_event("FAILURE", "none", "missing_header", source_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )
    principal = await resolve_principal_from_api_key(db_session, x_api_key)
    if not principal:
        await record_auth_event("FAILURE", "none", "invalid_key", source_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )
    credential_ref = hashlib.sha256(x_api_key.encode('utf-8')).hexdigest()[:8]
    await record_auth_event("SUCCESS", credential_ref, "ok", source_ip)
    
    scopes = ["general"]
    if principal.id == "developer_root":
        return ["general", "internal_only", "fcra_regulated", "political_only", "rcra_regulated"]
        
    if principal.role == "Licensed Investigator":
        scopes.extend(["internal_only", "fcra_regulated", "rcra_regulated"])
    elif principal.role == "Auditor":
        scopes.append("rcra_regulated")
    elif principal.role == "Analyst":
        scopes.append("political_only")
        
    return list(set(scopes))

# Dependency to resolve the Principal model
async def get_current_principal(
    request: Request,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    db_session: AsyncSession = Depends(get_db)
):
    from gatekeeperosint.compliance import resolve_principal_from_api_key
    import hashlib
    source_ip = request.client.host if request.client else None
    if not x_api_key:
        await record_auth_event("FAILURE", "none", "missing_header", source_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )
    principal = await resolve_principal_from_api_key(db_session, x_api_key)
    if not principal:
        await record_auth_event("FAILURE", "none", "invalid_key", source_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )
    return principal

from gatekeeperosint.compliance import Purpose

class InvestigationRequest(BaseModel):
    target: str = Field(..., description="The query target (e.g. email, IP, domain, username)")
    action: str = Field(..., description="The lookup category: 'identity', 'infrastructure', 'exposure', or 'reputation'")
    deep_research: bool = Field(False, description="Enable deeper multi-level account/relation resolution if supported")
    bypass_cache: bool = Field(False, description="Set True to ignore cached results and query external APIs directly")
    allowed_scopes: Optional[List[str]] = Field(None, description="Compliance scopes: general, political_only, fcra_regulated, internal_only")
    purpose: Optional[Purpose] = Field(None, description="The asserted permissible purpose code")
    candidate_token: Optional[str] = Field(None, description="Ambiguity resolution token selection")

class DossierRequest(BaseModel):
    target: str = Field(..., description="The query target to seed the dossier (e.g. email, IP, domain, username, name)")
    max_depth: int = Field(2, ge=1, le=5, description="Maximum recursion depth for the fan-out loop")
    bypass_cache: bool = Field(False, description="Set True to ignore cached results and query external APIs directly")
    generate_markdown: bool = Field(False, description="Set True to generate a Markdown report in reports/ alongside the PDF")
    allowed_scopes: Optional[List[str]] = Field(None, description="Compliance scopes: general, political_only, fcra_regulated, internal_only")
    purpose: Optional[Purpose] = Field(None, description="The asserted permissible purpose code")
    candidate_token: Optional[str] = Field(None, description="Ambiguity resolution token selection")


class JobSummary(BaseModel):
    id: str
    target: str
    target_type: str
    created_at: datetime
    status: str

class EntitySummary(BaseModel):
    id: str
    value: str
    entity_type: str
    first_seen: datetime
    last_seen: datetime
    source_name: Optional[str] = None
    source_url: Optional[str] = None
    retrieved_at: Optional[datetime] = None
    license: Optional[str] = None
    permitted_use: Optional[str] = None

class LinkSummary(BaseModel):
    entity_a: str
    entity_b: str
    connection_type: str
    discovered_via_provider: str
    confidence_score: float
    source_name: Optional[str] = None
    source_url: Optional[str] = None
    retrieved_at: Optional[datetime] = None
    license: Optional[str] = None
    permitted_use: Optional[str] = None

class ThreatGraphResponse(BaseModel):
    entity: EntitySummary
    links: List[LinkSummary]
    nodes: Dict[str, EntitySummary]

from fastapi.responses import JSONResponse
from gatekeeperosint.exceptions import AmbiguousSubjectError
import uuid

def write_audit_log(
    principal_id: str,
    purpose: str,
    target: str,
    action: str,
    executed_sources: List[str],
    fields_returned: List[str]
) -> None:
    """Write an immutable audit log entry in JSONL format to reports/audit.jsonl."""
    import os
    import json
    from datetime import datetime, timezone
    
    # Anonymize or minimize target if sensitive
    if "@" in target:
        parts = target.split("@")
        masked_target = f"{parts[0][:2]}...@{parts[1]}"
    elif len(target) > 5:
        masked_target = f"{target[:2]}...{target[-2:]}"
    else:
        masked_target = target
        
    log_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "principal_id": principal_id,
        "purpose": purpose,
        "subject_masked": masked_target,
        "action": action,
        "sources_executed": executed_sources,
        "fields_returned": fields_returned
    }
    
    reports_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "reports"))
    if not os.path.exists(reports_dir):
        os.makedirs(reports_dir)
        
    audit_file = os.path.join(reports_dir, "audit.jsonl")
    
    with open(audit_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(log_entry) + "\n")
        
    try:
        os.chmod(audit_file, 0o600)
    except Exception:
        pass

@app.post("/api/v1/investigate")
async def investigate(
    req: InvestigationRequest,
    db_session: AsyncSession = Depends(get_db),
    authorized_scopes: List[str] = Depends(verify_api_key),
    principal: Any = Depends(get_current_principal)
):
    """Run an OSINT investigation for a target, persist the raw data, and fuse the threat graph."""
    target = req.target.strip()
    action = req.action.strip().lower()
    ttl_hours = 0 if req.bypass_cache else 168

    # Determine compliance scope clearance
    if req.allowed_scopes is not None:
        unauthorized = [s for s in req.allowed_scopes if s not in authorized_scopes]
        if unauthorized:
            await record_denial_event(
                principal,
                req.purpose if req.purpose else Purpose.PUBLIC_RECORD_GENERAL,
                target,
                [action],
                "scope_not_authorized"
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: API Key is not authorized for compliance scopes: {unauthorized}",
            )
        scopes = req.allowed_scopes
    else:
        scopes = authorized_scopes

    # Determine the asserted purpose
    purpose = req.purpose
    if not purpose:
        if scopes and "fcra_regulated" in scopes:
            purpose = Purpose.DEBT_COLLECTION
        elif scopes and "political_only" in scopes:
            purpose = Purpose.PUBLIC_RECORD_GENERAL
        elif scopes and "rcra_regulated" in scopes:
            purpose = Purpose.OWN_EXPOSURE
        else:
            purpose = Purpose.PUBLIC_RECORD_GENERAL

    if purpose not in principal.credentialed_purposes:
        await record_denial_event(
            principal,
            purpose,
            target,
            [action],
            "purpose_not_credentialed"
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Forbidden: Principal '{principal.id}' is not credentialed for purpose '{purpose}'"
        )

    logger.info(
        "REST API Investigation Request: %s target=%s bypass_cache=%s allowed_scopes=%s purpose=%s",
        action, target, req.bypass_cache, scopes, purpose
    )

    import uuid
    async with aiohttp.ClientSession() as session:
        try:
            if action == "identity":
                report = await orchestrator.lookup_identity(
                    target,
                    session,
                    deep_research=req.deep_research,
                    db_session=db_session,
                    ttl_hours=ttl_hours,
                    allowed_scopes=scopes,
                    principal=principal,
                    purpose=purpose
                )
            elif action == "infrastructure":
                report = await orchestrator.lookup_infrastructure(
                    target,
                    session,
                    db_session=db_session,
                    ttl_hours=ttl_hours,
                    allowed_scopes=scopes,
                    principal=principal,
                    purpose=purpose
                )
            elif action == "exposure":
                report = await orchestrator.lookup_exposure(
                    target,
                    session,
                    db_session=db_session,
                    ttl_hours=ttl_hours,
                    allowed_scopes=scopes,
                    principal=principal,
                    purpose=purpose
                )
            elif action == "reputation":
                report = await orchestrator.lookup_reputation(
                    target,
                    session,
                    db_session=db_session,
                    ttl_hours=ttl_hours,
                    allowed_scopes=scopes,
                    principal=principal,
                    purpose=purpose
                )
            else:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Unsupported action: '{action}'. Must be 'identity', 'infrastructure', 'exposure', or 'reputation'."
                )

            # Record audit logging
            executed_sources = []
            fields_returned = []
            if hasattr(report, "results") and report.results:
                for r in report.results:
                    if isinstance(r, dict):
                        prov = r.get("source") or r.get("provider") or r.get("provider_name")
                        if prov and prov not in executed_sources:
                            executed_sources.append(prov.lower())
                        for k in r.keys():
                            if k not in ("source", "provider", "provider_name") and k not in fields_returned:
                                fields_returned.append(k)
            elif action == "reputation":
                if getattr(report, "threat_details", None):
                    executed_sources = list(report.threat_details.keys())
                fields_returned = list(report.model_dump().keys())
            elif action == "exposure":
                executed_sources = ["local_breaches"]
                if getattr(report, "breaches", None) and len(report.breaches) > 0:
                    executed_sources.append("haveibeenpwned")
                fields_returned = list(report.model_dump().keys())

            write_audit_log(principal.id, purpose.value, target, action, executed_sources, fields_returned)
            
            from gatekeeperosint.db import make_subject_token, payload_digest, create_audit_log_entry
            
            match_outcomes = []
            if hasattr(report, "results") and report.results:
                for r in report.results:
                    if isinstance(r, dict):
                        match_outcomes.append({
                            "confidence": r.get("confidence") or 1.0,
                            "label": "fact" if (r.get("confidence") or 1.0) >= 0.7 else "unverified_candidate"
                        })
                        
            event_body = {
                "query_id": f"q_{uuid.uuid4().hex[:8]}",
                "declared_purpose": purpose.value,
                "attestation": True,
                "subject_token": make_subject_token(target),
                "sources_touched": executed_sources,
                "fields_returned": fields_returned,
                "match_outcomes": match_outcomes,
                "pdp_decision": "ALLOW",
                "result_digest": payload_digest(report.model_dump() if hasattr(report, "model_dump") else report)
            }
            
            await create_audit_log_entry(
                db_session=db_session,
                event_type="QUERY",
                actor=principal.id,
                event_body=event_body,
                principal_id=principal.id,
                purpose=purpose.value,
                subject_target=target,
                sources_requested={"sources": [action]},
                sources_executed={"sources": executed_sources},
                fields_returned={"fields": fields_returned}
            )
            await db_session.commit()

            # Enforce server-side field minimization on output
            from gatekeeperosint.compliance import minimize_report
            report_dict = report.model_dump()
            report_dict = minimize_report(report_dict, purpose)

            return report_dict

        except AmbiguousSubjectError as exc:
            query_id = f"q_{uuid.uuid4().hex[:8]}"
            await record_disambiguation_event(
                principal=principal,
                purpose=purpose,
                target=target,
                query_id=query_id,
                candidates=exc.candidates
            )
            from fastapi.responses import JSONResponse
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "DISAMBIGUATION_REQUIRED",
                    "query_id": query_id,
                    "reason": str(exc),
                    "candidate_count": len(exc.candidates),
                    "candidates": [
                        {
                            "candidate_token": f"c_{idx}_{c['state'] or 'any'}_{c['employer'] or 'any'}",
                            "discriminators": {
                                "city_region": c["state"] or "Unknown Region",
                                "employer": c["employer"] or "Unknown Employer"
                            }
                        } for idx, c in enumerate(exc.candidates)
                    ],
                    "required_to_proceed": "Resubmit with candidate_token, or add discriminating fields (DOB, known prior address)."
                }
            )
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("Error during investigate lookup")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=str(exc)
            )

@app.post("/api/v1/dossier", response_model=Dict[str, Any])
async def build_dossier_endpoint(
    req: DossierRequest,
    db_session: AsyncSession = Depends(get_db),
    authorized_scopes: List[str] = Depends(verify_api_key),
    principal: Any = Depends(get_current_principal)
):
    """Recursively query and correlation-pivot to generate a complete dossier graph."""
    target = req.target.strip()
    ttl_hours = 0 if req.bypass_cache else 168

    # Determine compliance scope clearance
    if req.allowed_scopes is not None:
        unauthorized = [s for s in req.allowed_scopes if s not in authorized_scopes]
        if unauthorized:
            await record_denial_event(
                principal,
                req.purpose if req.purpose else Purpose.PUBLIC_RECORD_GENERAL,
                target,
                ["dossier"],
                "scope_not_authorized"
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: API Key is not authorized for compliance scopes: {unauthorized}",
            )
        scopes = req.allowed_scopes
    else:
        scopes = authorized_scopes

    # Determine the asserted purpose
    purpose = req.purpose
    if not purpose:
        if scopes and "fcra_regulated" in scopes:
            purpose = Purpose.DEBT_COLLECTION
        elif scopes and "political_only" in scopes:
            purpose = Purpose.PUBLIC_RECORD_GENERAL
        elif scopes and "rcra_regulated" in scopes:
            purpose = Purpose.OWN_EXPOSURE
        else:
            purpose = Purpose.PUBLIC_RECORD_GENERAL

    if purpose not in principal.credentialed_purposes:
        await record_denial_event(
            principal,
            purpose,
            target,
            ["dossier"],
            "purpose_not_credentialed"
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Forbidden: Principal '{principal.id}' is not credentialed for purpose '{purpose}'"
        )

    logger.info(
        "REST API Dossier Request: target=%s max_depth=%d bypass_cache=%s allowed_scopes=%s purpose=%s token=%s",
        target, req.max_depth, req.bypass_cache, scopes, purpose, req.candidate_token
    )

    async with aiohttp.ClientSession() as session:
        try:
            dossier_res = await orchestrator.build_dossier(
                target,
                session,
                max_depth=req.max_depth,
                db_session=db_session,
                ttl_hours=ttl_hours,
                allowed_scopes=scopes,
                generate_markdown=req.generate_markdown,
                principal=principal,
                purpose=purpose,
                candidate_token=req.candidate_token
            )
            
            # Record audit logging
            executed_providers = list(set(job.get("provider") for job in dossier_res.get("jobs_run", []) if job.get("provider")))
            fields_ret = [
                "entities_count",
                "links_count"
            ]
            write_audit_log(principal.id, purpose.value, target, "dossier", executed_providers, fields_ret)
            
            from gatekeeperosint.db import make_subject_token, payload_digest, create_audit_log_entry
            
            # Extract outcomes
            match_outcomes = []
            graph = dossier_res.get("graph", {})
            for link in graph.get("links", []):
                match_outcomes.append({
                    "confidence": link.get("confidence") or 1.0,
                    "label": "fact" if (link.get("confidence") or 1.0) >= 0.7 else "unverified_candidate"
                })
                
            event_body = {
                "query_id": f"q_{uuid.uuid4().hex[:8]}",
                "declared_purpose": purpose.value,
                "attestation": True,
                "subject_token": make_subject_token(target),
                "sources_touched": executed_providers,
                "fields_returned": fields_ret,
                "match_outcomes": match_outcomes,
                "pdp_decision": "ALLOW",
                "result_digest": payload_digest(dossier_res)
            }
            
            await create_audit_log_entry(
                db_session=db_session,
                event_type="QUERY",
                actor=principal.id,
                event_body=event_body,
                principal_id=principal.id,
                purpose=purpose.value,
                subject_target=target,
                sources_requested={"sources": ["dossier"]},
                sources_executed={"sources": executed_providers},
                fields_returned={"fields": fields_ret}
            )
            await db_session.commit()

            return dossier_res

        except AmbiguousSubjectError as exc:
            query_id = f"q_{uuid.uuid4().hex[:8]}"
            await record_disambiguation_event(
                principal=principal,
                purpose=purpose,
                target=target,
                query_id=query_id,
                candidates=exc.candidates
            )
            from fastapi.responses import JSONResponse
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "DISAMBIGUATION_REQUIRED",
                    "query_id": query_id,
                    "reason": str(exc),
                    "candidate_count": len(exc.candidates),
                    "candidates": [
                        {
                            "candidate_token": f"c_{idx}_{c['state'] or 'any'}_{c['employer'] or 'any'}",
                            "discriminators": {
                                "city_region": c["state"] or "Unknown Region",
                                "employer": c["employer"] or "Unknown Employer"
                            }
                        } for idx, c in enumerate(exc.candidates)
                    ],
                    "required_to_proceed": "Resubmit with candidate_token, or add discriminating fields (DOB, known prior address)."
                }
            )
        except Exception as exc:
            logger.exception("Error during dossier build")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=str(exc)
            )


@app.get("/api/v1/jobs", response_model=List[JobSummary], dependencies=[Depends(verify_api_key)])
async def list_jobs(
    limit: int = Query(50, ge=1, le=100),
    db_session: AsyncSession = Depends(get_db)
):
    """List historical search jobs and execution statuses."""
    stmt = select(SearchJob).order_by(SearchJob.created_at.desc()).limit(limit)
    res = await db_session.execute(stmt)
    jobs = res.scalars().all()
    
    return [
        JobSummary(
            id=j.id,
            target=j.target,
            target_type=j.target_type,
            created_at=j.created_at,
            status=j.status
        )
        for j in jobs
    ]

@app.get("/api/v1/entities", response_model=List[EntitySummary], dependencies=[Depends(verify_api_key)])
async def list_entities(
    query: Optional[str] = Query(None, description="Filter values by partial match"),
    entity_type: Optional[str] = Query(None, description="Filter by exact entity type"),
    limit: int = Query(50, ge=1, le=100),
    db_session: AsyncSession = Depends(get_db)
):
    """List all unique entities resolved and indexed in the fusion database."""
    stmt = select(Entity)
    if query:
        stmt = stmt.where(Entity.value.like(f"%{query.lower()}%"))
    if entity_type:
        stmt = stmt.where(Entity.entity_type == entity_type.lower())
        
    stmt = stmt.order_by(Entity.last_seen.desc()).limit(limit)
    res = await db_session.execute(stmt)
    entities = res.scalars().all()
    
    return [
        EntitySummary(
            id=e.id,
            value=e.value,
            entity_type=e.entity_type,
            first_seen=e.first_seen,
            last_seen=e.last_seen,
            source_name=e.source_name,
            source_url=e.source_url,
            retrieved_at=e.retrieved_at,
            license=e.license,
            permitted_use=e.permitted_use,
        )
        for e in entities
    ]

@app.get("/api/v1/entities/{entity_id}/graph", response_model=ThreatGraphResponse, dependencies=[Depends(verify_api_key)])
async def get_threat_graph(
    entity_id: str,
    db_session: AsyncSession = Depends(get_db)
):
    """Retrieve the unified fuser threat graph context for a specific entity ID."""
    # Find the target entity
    stmt_ent = select(Entity).where(Entity.id == entity_id)
    res_ent = await db_session.execute(stmt_ent)
    target_entity = res_ent.scalar_one_or_none()
    
    if not target_entity:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Entity with ID {entity_id} not found."
        )

    # Query links where target is either side A or B
    stmt_links = select(EntityLink).where(
        (EntityLink.entity_a == entity_id) | (EntityLink.entity_b == entity_id)
    )
    res_links = await db_session.execute(stmt_links)
    links = res_links.scalars().all()

    # Collect unique linked entity IDs to fetch their metadata too
    neighbor_ids = set()
    link_summaries = []
    for l in links:
        neighbor_ids.add(l.entity_a)
        neighbor_ids.add(l.entity_b)
        link_summaries.append(
            LinkSummary(
                entity_a=l.entity_a,
                entity_b=l.entity_b,
                connection_type=l.connection_type,
                discovered_via_provider=l.discovered_via_provider,
                confidence_score=l.confidence_score,
                source_name=l.source_name,
                source_url=l.source_url,
                retrieved_at=l.retrieved_at,
                license=l.license,
                permitted_use=l.permitted_use,
            )
        )

    # Fetch neighboring entities
    nodes_metadata = {}
    if neighbor_ids:
        stmt_neighbors = select(Entity).where(Entity.id.in_(list(neighbor_ids)))
        res_neighbors = await db_session.execute(stmt_neighbors)
        for n in res_neighbors.scalars().all():
            nodes_metadata[n.id] = EntitySummary(
                id=n.id,
                value=n.value,
                entity_type=n.entity_type,
                first_seen=n.first_seen,
                last_seen=n.last_seen,
                source_name=n.source_name,
                source_url=n.source_url,
                retrieved_at=n.retrieved_at,
                license=n.license,
                permitted_use=n.permitted_use,
            )

    return ThreatGraphResponse(
        entity=EntitySummary(
            id=target_entity.id,
            value=target_entity.value,
            entity_type=target_entity.entity_type,
            first_seen=target_entity.first_seen,
            last_seen=target_entity.last_seen,
            source_name=target_entity.source_name,
            source_url=target_entity.source_url,
            retrieved_at=target_entity.retrieved_at,
            license=target_entity.license,
            permitted_use=target_entity.permitted_use,
        ),
        links=link_summaries,
        nodes=nodes_metadata
    )

def main() -> None:
    """Run the web server gateway using uvicorn."""
    import uvicorn
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("gatekeeperosint.web_server:app", host="127.0.0.1", port=port, reload=True)

if __name__ == "__main__":
    main()

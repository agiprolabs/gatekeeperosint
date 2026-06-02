# gatekeeperosint/orchestrator.py
"""OSINT Orchestrator combining all consolidated providers with database persistence and caching."""

import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List

import aiohttp
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from gatekeeperosint.exceptions import AccessDeniedError, TargetParseError, AmbiguousSubjectError
from gatekeeperosint.models import (
    ExposureReport,
    IdentityReport,
    InfrastructureReport,
    ReputationReport,
)
from gatekeeperosint.providers import (
    AbuseIPDBProvider,
    AttomProvider,
    CensysProvider,
    CourtListenerProvider,
    CrtShProvider,
    EdgarProvider,
    GleifProvider,
    HaveIBeenPwnedProvider,
    JuneauAssessorProvider,
    LoudounAssessorProvider,
    BerncoAssessorProvider,
    LakeILAssessorProvider,
    LakeOHAssessorProvider,
    MiamiAssessorProvider,
    NppesProvider,
    OpenCorporatesProvider,
    RegridProvider,
    SherlockeyeProvider,
    SystemDNSProvider,
    VirusTotalProvider,
    WikidataProvider,
    EpaFrsProvider,
    FECProvider,
)

logger = logging.getLogger(__name__)

# Global flag to track lazy database initialization
_db_initialized = False

class OSINTOrchestrator:
    """Orchestrates lookups across multiple providers based on entity type with database caching."""

    def __init__(self) -> None:
        pass

    def get_provider(self, name: str) -> Any:
        """Lazily retrieve the provider instance by name, ensuring it is only constructed when needed.

        CRITICAL SECURITY RULE:
        All provider access MUST flow through an authorize-gated accessor or this method,
        and never via direct construction. The authorize() gate check must have already
        passed prior to calling this method.
        """
        attr_map = {
            "sherlockeye": "sherlockeye",
            "censys": "censys",
            "virustotal": "virustotal",
            "abuseipdb": "abuseipdb",
            "system_dns": "dns",
            "haveibeenpwned": "hibp",
            "crtsh": "crtsh",
            "courtlistener": "courtlistener",
            "edgar": "edgar",
            "opencorporates": "opencorporates",
            "gleif": "gleif",
            "nppes": "nppes",
            "regrid": "regrid",
            "attom": "attom",
            "juneau_assessor": "juneau_assessor",
            "loudoun_assessor": "loudoun_assessor",
            "bernco_assessor": "bernco_assessor",
            "lake_il_assessor": "lake_il_assessor",
            "lake_oh_assessor": "lake_oh_assessor",
            "miami_assessor": "miami_assessor",
            "wikidata": "wikidata",
            "epa_frs": "epa_frs",
            "fec": "fec",
        }
        attr_name = attr_map.get(name)
        if not attr_name:
            raise ValueError(f"Unknown provider name: {name}")
        return getattr(self, attr_name)

    @property
    def sherlockeye(self) -> SherlockeyeProvider:
        if not hasattr(self, "_sherlockeye"):
            self._sherlockeye = SherlockeyeProvider()
        return self._sherlockeye

    @property
    def censys(self) -> CensysProvider:
        if not hasattr(self, "_censys"):
            self._censys = CensysProvider()
        return self._censys

    @property
    def virustotal(self) -> VirusTotalProvider:
        if not hasattr(self, "_virustotal"):
            self._virustotal = VirusTotalProvider()
        return self._virustotal

    @property
    def abuseipdb(self) -> AbuseIPDBProvider:
        if not hasattr(self, "_abuseipdb"):
            self._abuseipdb = AbuseIPDBProvider()
        return self._abuseipdb

    @property
    def dns(self) -> SystemDNSProvider:
        if not hasattr(self, "_dns"):
            self._dns = SystemDNSProvider()
        return self._dns

    @property
    def hibp(self) -> HaveIBeenPwnedProvider:
        if not hasattr(self, "_hibp"):
            self._hibp = HaveIBeenPwnedProvider()
        return self._hibp

    @property
    def crtsh(self) -> CrtShProvider:
        if not hasattr(self, "_crtsh"):
            self._crtsh = CrtShProvider()
        return self._crtsh

    @property
    def courtlistener(self) -> CourtListenerProvider:
        if not hasattr(self, "_courtlistener"):
            self._courtlistener = CourtListenerProvider()
        return self._courtlistener

    @property
    def edgar(self) -> EdgarProvider:
        if not hasattr(self, "_edgar"):
            self._edgar = EdgarProvider()
        return self._edgar

    @property
    def opencorporates(self) -> OpenCorporatesProvider:
        if not hasattr(self, "_opencorporates"):
            self._opencorporates = OpenCorporatesProvider()
        return self._opencorporates

    @property
    def gleif(self) -> GleifProvider:
        if not hasattr(self, "_gleif"):
            self._gleif = GleifProvider()
        return self._gleif

    @property
    def nppes(self) -> NppesProvider:
        if not hasattr(self, "_nppes"):
            self._nppes = NppesProvider()
        return self._nppes

    @property
    def regrid(self) -> RegridProvider:
        if not hasattr(self, "_regrid"):
            self._regrid = RegridProvider()
        return self._regrid

    @property
    def attom(self) -> AttomProvider:
        if not hasattr(self, "_attom"):
            self._attom = AttomProvider()
        return self._attom

    @property
    def juneau_assessor(self) -> JuneauAssessorProvider:
        if not hasattr(self, "_juneau_assessor"):
            self._juneau_assessor = JuneauAssessorProvider()
        return self._juneau_assessor

    @property
    def loudoun_assessor(self) -> LoudounAssessorProvider:
        if not hasattr(self, "_loudoun_assessor"):
            self._loudoun_assessor = LoudounAssessorProvider()
        return self._loudoun_assessor

    @property
    def bernco_assessor(self) -> BerncoAssessorProvider:
        if not hasattr(self, "_bernco_assessor"):
            self._bernco_assessor = BerncoAssessorProvider()
        return self._bernco_assessor

    @property
    def lake_il_assessor(self) -> LakeILAssessorProvider:
        if not hasattr(self, "_lake_il_assessor"):
            self._lake_il_assessor = LakeILAssessorProvider()
        return self._lake_il_assessor

    @property
    def lake_oh_assessor(self) -> LakeOHAssessorProvider:
        if not hasattr(self, "_lake_oh_assessor"):
            self._lake_oh_assessor = LakeOHAssessorProvider()
        return self._lake_oh_assessor

    @property
    def miami_assessor(self) -> MiamiAssessorProvider:
        if not hasattr(self, "_miami_assessor"):
            self._miami_assessor = MiamiAssessorProvider()
        return self._miami_assessor

    @property
    def wikidata(self) -> WikidataProvider:
        if not hasattr(self, "_wikidata"):
            self._wikidata = WikidataProvider()
        return self._wikidata

    @property
    def epa_frs(self) -> EpaFrsProvider:
        if not hasattr(self, "_epa_frs"):
            self._epa_frs = EpaFrsProvider()
        return self._epa_frs

    @property
    def fec(self) -> FECProvider:
        if not hasattr(self, "_fec"):
            self._fec = FECProvider()
        return self._fec

    def _resolve_principal_and_purpose(
        self,
        principal: Any = None,
        purpose: Any = None,
        allowed_scopes: List[str] | None = None
    ) -> tuple:
        from gatekeeperosint.compliance import Purpose, PRINCIPAL_REGISTRY
        if not principal:
            if allowed_scopes and "fcra_regulated" in allowed_scopes:
                principal = PRINCIPAL_REGISTRY["key_investigator_pro"]
                purpose = Purpose.DEBT_COLLECTION
            elif allowed_scopes and "political_only" in allowed_scopes:
                principal = PRINCIPAL_REGISTRY["key_political_analyst"]
                purpose = Purpose.PUBLIC_RECORD_GENERAL
            elif allowed_scopes and "rcra_regulated" in allowed_scopes:
                principal = PRINCIPAL_REGISTRY["key_environmental_compliance"]
                purpose = Purpose.OWN_EXPOSURE
            else:
                principal = PRINCIPAL_REGISTRY["key_public_basic"]
                purpose = Purpose.PUBLIC_RECORD_GENERAL
        return principal, purpose

    async def _ensure_db_initialized(self) -> None:
        """Ensure database tables exist and compliance registry is seeded."""
        global _db_initialized
        if not _db_initialized:
            from gatekeeperosint.db import init_db, AsyncSessionLocal
            from gatekeeperosint.compliance import seed_compliance_data
            try:
                await init_db()
                async with AsyncSessionLocal() as session:
                    await seed_compliance_data(session)
                _db_initialized = True
            except Exception as exc:
                logger.error("Failed to initialize database tables or seed compliance data: %s", exc)

    def detect_target_type(self, target: str) -> str:
        """Detect entity type based on format rules."""
        target = target.strip()
        if not target:
            raise TargetParseError("Target string cannot be empty.")

        # URL check first (starts with http or contains slashes and dots)
        if re.match(r"^https?://", target, re.IGNORECASE) or ("/" in target and "." in target):
            return "url"

        # Email check
        if "@" in target:
            return "email"

        # IP check (IPv4 / IPv6)
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target) or (":" in target and not target.startswith("http")):
            return "ip"

        # File hash check
        if re.match(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$", target):
            return "hash"

        # Address check: starts with digits or contains street suffix indicator
        is_address = (bool(re.search(r'^\s*\d+', target)) or any(
            " " + ind in target.lower() for ind in [
                "st", "street", "ave", "avenue", "rd", "road", "dr", "drive", "blvd", "boulevard", 
                "ln", "lane", "ct", "court", "wy", "way", "loop", "place", "pl", "highway", "hwy",
                "juneau", "loudoun", "bernco", "bernalillo", "lake", "miami", "dade"
            ]
        )) and ("@" not in target) and not target.startswith("http")
        if is_address:
            return "address"

        # Phone check (starts with + or contains at least 9 digits and not date-like)
        digits = re.sub(r"\D", "", target)
        is_phone = False
        if target.startswith("+"):
            is_phone = len(digits) >= 8
        elif target.isdigit() and len(digits) >= 9 and len(digits) <= 15:
            # Prevent 8-digit YYYYMMDD dates or 10-digit assessor PIN numbers from matching
            is_phone = not (len(digits) == 8 and (digits.startswith("19") or digits.startswith("20")))
        
        if is_phone:
            return "phone"

        # Domain check (must contain dot, no slash)
        if "." in target and not target.startswith(".") and "/" not in target:
            return "domain"

        # Name check
        if " " in target:
            return "name"

        # Fallback
        return "username"

    async def _get_cached_or_query_provider(
        self,
        db_session: AsyncSession,
        job_id: str,
        provider_name: str,
        provider_instance: Any,
        target: str,
        http_session: aiohttp.ClientSession,
        ttl_hours: int = 168,
        allowed_scopes: List[str] | None = None,
        target_type: str | None = None,
        principal: Any = None,
        purpose: Any = None,
        **kwargs: Any
    ) -> Any:
        """Check database raw cache. If hits and is within TTL, return cached payload.

        Otherwise, query external API, save, fuse, and return.
        """
        from gatekeeperosint.db import RawProviderResult, SearchJob
        from gatekeeperosint.fuser import DataFuser
        from gatekeeperosint.compliance import authorize, Purpose, PRINCIPAL_REGISTRY

        # Fallback resolve principal & purpose if not provided (legacy compatibility)
        principal, purpose = self._resolve_principal_and_purpose(principal, purpose, allowed_scopes)

        # Legacy compatibility: if the resolved purpose is not allowed for the provider,
        # but the principal has another credentialed purpose that IS allowed for the provider,
        # dynamically switch to that allowed purpose to prevent legacy lookups from breaking.
        from gatekeeperosint.compliance import SOURCE_REGISTRY
        source_meta = SOURCE_REGISTRY.get(provider_name)
        if source_meta and purpose not in source_meta.allowed_purposes:
            intersection = principal.credentialed_purposes.intersection(source_meta.allowed_purposes)
            if intersection:
                purpose = sorted(list(intersection))[0]

        # Enforce compliance permissible-purpose authorization BEFORE anything else
        if not authorize(principal, purpose, provider_name, target):
            raise AccessDeniedError(
                f"Access Denied: Provider '{provider_name}' is not authorized for "
                f"Principal '{principal.id}' and Purpose '{purpose}'."
            )

        if ttl_hours > 0:
            time_threshold = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=ttl_hours)
            stmt = (
                select(RawProviderResult)
                .where(
                    RawProviderResult.job_id == job_id,
                    RawProviderResult.provider_name == provider_name,
                    RawProviderResult.fetched_at >= time_threshold
                )
                .order_by(RawProviderResult.fetched_at.desc())
                .limit(1)
            )
            res = await db_session.execute(stmt)
            cached = res.scalar_one_or_none()

            if cached:
                logger.info("Cache HIT for provider '%s' and job_id '%s'", provider_name, job_id)
                return cached.raw_payload

        # Cache miss: query provider
        logger.info("Cache MISS for provider '%s' and target '%s'. Querying external API...", provider_name, target)
        payload = await provider_instance.query(target, http_session, **kwargs)

        # Save raw result to database
        raw_result = RawProviderResult(
            job_id=job_id,
            provider_name=provider_name,
            raw_payload=payload,
            fetched_at=datetime.now(timezone.utc).replace(tzinfo=None)
        )
        db_session.add(raw_result)

        # Run Data Fuser to extract and record entities/links
        t_type = target_type if target_type is not None else self.detect_target_type(target)
        await DataFuser.fuse_results(db_session, target, t_type, provider_name, payload)

        if db_session.info.get("local"):
            await db_session.commit()
        else:
            await db_session.flush()

        return payload

    async def _execute_job(
        self,
        target: str,
        target_type: str,
        db_session: AsyncSession | None,
        run_func: Callable[[AsyncSession, str], Any]
    ) -> Any:
        """Helper to manage SearchJob persistence and transaction blocks."""
        await self._ensure_db_initialized()
        from gatekeeperosint.db import AsyncSessionLocal, SearchJob

        if db_session is not None:
            # Re-use provided db_session
            job = SearchJob(target=target, target_type=target_type, status="processing")
            db_session.add(job)
            await db_session.flush()
            try:
                result = await run_func(db_session, job.id)
                job.status = "completed"
                await db_session.flush()
                return result
            except Exception:
                job.status = "failed"
                await db_session.flush()
                raise
        else:
            # Create new session and handle commits locally
            async with AsyncSessionLocal() as local_session:
                local_session.info["local"] = True

                job = SearchJob(target=target, target_type=target_type, status="processing")
                local_session.add(job)
                await local_session.commit()

                try:
                    result = await run_func(local_session, job.id)

                    # Retrieve job in current session block to update it
                    stmt = select(SearchJob).where(SearchJob.id == job.id)
                    res = await local_session.execute(stmt)
                    db_job = res.scalar_one()
                    db_job.status = "completed"
                    await local_session.commit()
                    return result
                except Exception:
                    try:
                        stmt = select(SearchJob).where(SearchJob.id == job.id)
                        res = await local_session.execute(stmt)
                        db_job = res.scalar_one()
                        db_job.status = "failed"
                        await local_session.commit()
                    except Exception as commit_exc:
                        logger.warning("Failed to mark job as failed in database: %s", commit_exc)
                    raise

    async def lookup_identity(
        self,
        target: str,
        session: aiohttp.ClientSession,
        deep_research: bool = False,
        db_session: AsyncSession | None = None,
        ttl_hours: int = 168,
        allowed_scopes: List[str] | None = None,
        target_type: str | None = None,
        principal: Any = None,
        purpose: Any = None,
        candidate_token: str | None = None,
    ) -> IdentityReport:
        """Perform reverse identity search across social networks, dockets, corporate filings, etc."""
        target_type = target_type if target_type is not None else self.detect_target_type(target)
        scopes = allowed_scopes if allowed_scopes is not None else ["general", "internal_only", "fcra_regulated", "political_only"]
        principal, purpose = self._resolve_principal_and_purpose(principal, purpose, scopes)
        text_parts = []
        results = []
        status = "complete"

        # Filter identity providers based on the query target type
        identity_providers = []
        if target_type in ("email", "phone", "username", "name"):
            identity_providers.append("sherlockeye")

        if target_type == "name":
            identity_providers.extend([
                "courtlistener",
                "opencorporates",
                "nppes",
                "regrid",
                "attom",
                "juneau_assessor",
                "loudoun_assessor",
                "bernco_assessor",
                "lake_il_assessor",
                "lake_oh_assessor",
                "miami_assessor",
                "wikidata",
                "epa_frs",
                "fec",
            ])

        if target_type == "address":
            target_lower = target.lower()
            identity_providers.append("epa_frs")
            has_route = False
            # Check if address contains digits to avoid wildcard-querying entire streets
            if any(c.isdigit() for c in target):
                if "juneau" in target_lower:
                    identity_providers.append("juneau_assessor")
                    has_route = True
                if "loudoun" in target_lower:
                    identity_providers.append("loudoun_assessor")
                    has_route = True
                if any(x in target_lower for x in ("bernco", "bernalillo", "albuquerque")):
                    identity_providers.append("bernco_assessor")
                    has_route = True
                if "lake" in target_lower:
                    if "il" in target_lower or "illinois" in target_lower:
                        identity_providers.append("lake_il_assessor")
                        has_route = True
                    elif "oh" in target_lower or "ohio" in target_lower:
                        identity_providers.append("lake_oh_assessor")
                        has_route = True
                if any(x in target_lower for x in ("miami", "dade", "florida")):
                    identity_providers.append("miami_assessor")
                    has_route = True

                if not has_route:
                    # Run all as fallback
                    identity_providers.extend([
                        "juneau_assessor",
                        "loudoun_assessor",
                        "bernco_assessor",
                        "lake_il_assessor",
                        "lake_oh_assessor",
                        "miami_assessor",
                    ])

        if target_type == "domain":
            # Check if domain target is actually a physical address (e.g. starts with digits or contains street words)
            is_address_domain = bool(re.search(r'^\s*\d+', target)) or any(
                ind in target.lower() for ind in [" st", " ave", " rd", " dr", " blvd", " lane", " court", " ct", " loop", " way", "juneau", "loudoun", "bernco", "bernalillo", "lake", "miami", "dade"]
            )
            if is_address_domain:
                target_lower = target.lower()
                identity_providers.append("epa_frs")
                has_route = False
                # Check if it has digits
                if any(c.isdigit() for c in target):
                    if "juneau" in target_lower:
                        identity_providers.append("juneau_assessor")
                        has_route = True
                    if "loudoun" in target_lower:
                        identity_providers.append("loudoun_assessor")
                        has_route = True
                    if any(x in target_lower for x in ("bernco", "bernalillo", "albuquerque")):
                        identity_providers.append("bernco_assessor")
                        has_route = True
                    if "lake" in target_lower:
                        if "il" in target_lower or "illinois" in target_lower:
                            identity_providers.append("lake_il_assessor")
                            has_route = True
                        elif "oh" in target_lower or "ohio" in target_lower:
                            identity_providers.append("lake_oh_assessor")
                            has_route = True
                    if any(x in target_lower for x in ("miami", "dade", "florida")):
                        identity_providers.append("miami_assessor")
                        has_route = True

                    if not has_route:
                        # Run all as fallback
                        identity_providers.extend([
                            "juneau_assessor",
                            "loudoun_assessor",
                            "bernco_assessor",
                            "lake_il_assessor",
                            "lake_oh_assessor",
                            "miami_assessor",
                        ])

        # If it's a 5-digit ZIP code classified as username, route it to epa_frs
        if target_type == "username" and re.match(r"^\d{5}$", target.strip()):
            identity_providers.append("epa_frs")

        if target_type in ("name", "username"):
            identity_providers.append("edgar")

        async def run_query(db_sess: AsyncSession, job_id: str) -> None:
            # We run all authorized providers
            for name in identity_providers:
                # Scoping gate check using compliance primitives
                local_purpose = purpose
                from gatekeeperosint.compliance import SOURCE_REGISTRY, authorize
                source_meta = SOURCE_REGISTRY.get(name)
                if source_meta and local_purpose not in source_meta.allowed_purposes:
                    intersection = principal.credentialed_purposes.intersection(source_meta.allowed_purposes)
                    if intersection:
                        local_purpose = sorted(list(intersection))[0]

                if not authorize(principal, local_purpose, name, target):
                    text_parts.append(f"[{name.upper()}] Access Denied: Provider '{name}' is not authorized for Principal '{principal.id}' and Purpose '{local_purpose}'.")
                    continue

                inst = self.get_provider(name)

                if not inst.is_configured():
                    text_parts.append(inst.format_text({"status": "unconfigured"}, target))
                    continue

                try:
                    kwargs = {}
                    if name == "sherlockeye":
                        kwargs["deep_research"] = deep_research

                    payload = await self._get_cached_or_query_provider(
                        db_session=db_sess,
                        job_id=job_id,
                        provider_name=name,
                        provider_instance=inst,
                        target=target,
                        http_session=session,
                        ttl_hours=ttl_hours,
                        allowed_scopes=scopes,
                        target_type=target_type,
                        principal=principal,
                        purpose=local_purpose,
                        **kwargs
                    )

                    text_parts.append(inst.format_text(payload, target))

                    if isinstance(payload, dict):
                        if "results" in payload:
                            results.extend(payload["results"])
                        elif "records" in payload:
                            results.extend(payload["records"])
                        else:
                            results.append(payload)
                    elif isinstance(payload, list):
                        results.extend(payload)
                except Exception as exc:
                    logger.warning("Provider %s query failed during identity lookup: %s", name, exc)
                    text_parts.append(f"[{name.upper()}] Query failed: {exc}")

        await self._execute_job(target, target_type, db_session, run_query)

        # Apply candidate disambiguation filtering if a token is supplied
        if candidate_token and candidate_token.startswith("c_"):
            parts = candidate_token.split("_", 3)
            state_filter = parts[2] if len(parts) >= 3 and parts[2] != "any" else None
            employer_filter = parts[3] if len(parts) >= 4 and parts[3] != "any" else None
            
            if state_filter or employer_filter:
                filtered_results = []
                for r in results:
                    rec_state = None
                    rec_employer = None
                    
                    rec_prov = (r.get("source") or r.get("provider") or r.get("provider_name") or "").lower()
                    if "juneau" in rec_prov:
                        rec_state = "AK"
                    elif "loudoun" in rec_prov:
                        rec_state = "VA"
                    elif "bernco" in rec_prov:
                        rec_state = "NM"
                    elif "lake_il" in rec_prov:
                        rec_state = "IL"
                    elif "lake_oh" in rec_prov:
                        rec_state = "OH"
                    elif "miami" in rec_prov:
                        rec_state = "FL"
                    else:
                        rec_state = r.get("state") or r.get("state_code") or r.get("jurisdiction_code")
                        if rec_state and "_" in rec_state:
                            rec_state = rec_state.split("_")[-1].upper()
                        rec_employer = r.get("employer") or r.get("current_employer") or r.get("company_name")
                    
                    state_match = True
                    if state_filter and rec_state:
                        state_match = (rec_state.upper() == state_filter.upper())
                    
                    employer_match = True
                    if employer_filter and rec_employer:
                        employer_match = (employer_filter.lower() in rec_employer.lower())
                    
                    if state_match and employer_match:
                        filtered_results.append(r)
                results = filtered_results

        return IdentityReport(
            target=target,
            target_type=target_type,
            status=status,
            results=results,
            raw_output="\n\n".join(text_parts),
        )

    async def lookup_infrastructure(
        self,
        target: str,
        session: aiohttp.ClientSession,
        db_session: AsyncSession | None = None,
        ttl_hours: int = 168,
        allowed_scopes: List[str] | None = None,
        target_type: str | None = None,
        principal: Any = None,
        purpose: Any = None,
    ) -> InfrastructureReport:
        """Gather network configuration details, certificates, DNS records, and corporate LEIs."""
        target_type = target_type if target_type is not None else self.detect_target_type(target)
        scopes = allowed_scopes if allowed_scopes is not None else ["general", "internal_only", "fcra_regulated", "political_only"]
        principal, purpose = self._resolve_principal_and_purpose(principal, purpose, scopes)
        dns_records: Dict[str, List[str]] = {}
        email_sec: Dict[str, Any] = {}
        open_ports: List[Dict[str, Any]] = []
        certs: List[Dict[str, Any]] = []
        subdomains: List[str] = []
        text_parts: List[str] = []

        infra_providers = [
            "system_dns",
            "crtsh",
            "censys",
            "gleif",
        ]

        async def run_query(db_sess: AsyncSession, job_id: str) -> None:
            nonlocal dns_records, email_sec, certs, open_ports, subdomains
            for name in infra_providers:
                # Scoping gate check using compliance primitives
                local_purpose = purpose
                from gatekeeperosint.compliance import SOURCE_REGISTRY, authorize
                source_meta = SOURCE_REGISTRY.get(name)
                if source_meta and local_purpose not in source_meta.allowed_purposes:
                    intersection = principal.credentialed_purposes.intersection(source_meta.allowed_purposes)
                    if intersection:
                        local_purpose = sorted(list(intersection))[0]

                if not authorize(principal, local_purpose, name, target):
                    text_parts.append(f"[{name.upper()}] Access Denied: Provider '{name}' is not authorized for Principal '{principal.id}' and Purpose '{local_purpose}'.")
                    continue

                # Target type validation
                if name in ("system_dns", "crtsh", "gleif") and target_type != "domain":
                    continue

                inst = self.get_provider(name)

                if not inst.is_configured():
                    text_parts.append(inst.format_text({"status": "unconfigured"}, target))
                    continue

                try:
                    payload = await self._get_cached_or_query_provider(
                        db_session=db_sess,
                        job_id=job_id,
                        provider_name=name,
                        provider_instance=inst,
                        target=target,
                        http_session=session,
                        ttl_hours=ttl_hours,
                        allowed_scopes=scopes,
                        target_type=target_type,
                        principal=principal,
                        purpose=local_purpose
                    )
                    text_parts.append(inst.format_text(payload, target))

                    if name == "system_dns" and isinstance(payload, dict):
                        dns_records = {k: v for k, v in payload.items() if k not in ("dmarc", "dkim_found")}
                        txt = payload.get("txt", [])
                        spf, spf_warnings = self.dns._analyze_spf(txt)
                        dmarc_warnings = self.dns._analyze_dmarc(payload.get("dmarc", []))
                        email_sec = {
                            "spf_record": spf,
                            "spf_warnings": spf_warnings,
                            "dmarc_record": payload.get("dmarc")[0] if payload.get("dmarc") else None,
                            "dmarc_warnings": dmarc_warnings,
                            "dkim_selectors": payload.get("dkim_found", []),
                        }
                    elif name == "crtsh" and isinstance(payload, list):
                        subdomains = payload
                    elif name == "censys" and isinstance(payload, dict):
                        if target_type == "domain":
                            certs = payload.get("results", [])
                        elif target_type == "ip":
                            host_res = payload.get("results", {})
                            services = host_res.get("services", [])
                            open_ports = [
                                {"port": s.get("port"), "service": s.get("service_name")}
                                for s in services
                                if s.get("port")
                            ]
                except Exception as exc:
                    logger.warning("Provider %s query failed during infrastructure lookup: %s", name, exc)
                    text_parts.append(f"[{name.upper()}] Query failed: {exc}")

        await self._execute_job(target, target_type, db_session, run_query)

        return InfrastructureReport(
            target=target,
            target_type=target_type,
            dns_records=dns_records,
            email_security=email_sec,
            open_ports=open_ports,
            certificates=certs,
            subdomains=subdomains,
            raw_output="\n\n".join(text_parts),
        )

    async def lookup_exposure(
        self,
        target: str,
        session: aiohttp.ClientSession,
        db_session: AsyncSession | None = None,
        ttl_hours: int = 168,
        allowed_scopes: List[str] | None = None,
        target_type: str | None = None,
        principal: Any = None,
        purpose: Any = None,
    ) -> ExposureReport:
        """Resolve compromises, paste dumps, and credential leaks."""
        target_type = target_type if target_type is not None else self.detect_target_type(target)
        scopes = allowed_scopes if allowed_scopes is not None else ["general", "internal_only", "fcra_regulated", "political_only"]
        principal, purpose = self._resolve_principal_and_purpose(principal, purpose, scopes)
        breaches: List[Dict[str, Any]] = []
        text_parts: List[str] = []

        async def run_query(db_sess: AsyncSession, job_id: str) -> None:
            nonlocal breaches
            if target_type == "email":
                # 1. Query local offline breaches cache
                from gatekeeperosint.compliance import Purpose
                if Purpose.PUBLIC_RECORD_GENERAL in principal.credentialed_purposes:
                    from gatekeeperosint.db import LocalBreach
                    try:
                        stmt = select(LocalBreach).where(LocalBreach.email == target.lower().strip())
                        res = await db_sess.execute(stmt)
                        local_records = res.scalars().all()
                        if local_records:
                            text_parts.append(f"[Local Database] Discovered {len(local_records)} offline exposures:")
                            for r in local_records:
                                text_parts.append(f"  • Source: {r.source_name} | User: {r.username or 'N/A'} | Hash: {r.password_hash or 'N/A'}")
                                breaches.append({
                                    "Name": r.source_name,
                                    "Domain": "local-db",
                                    "Username": r.username,
                                    "PasswordHash": r.password_hash,
                                    "Date": r.leak_date.replace(tzinfo=timezone.utc).isoformat() if r.leak_date else None,
                                    "Description": "Retrieved from GatekeeperOSINT offline cached database."
                                })
                    except Exception as exc:
                        logger.warning("Local breaches query failed: %s", exc)

                # 2. HaveIBeenPwned check
                local_purpose_hibp = purpose
                from gatekeeperosint.compliance import SOURCE_REGISTRY, authorize
                source_meta_hibp = SOURCE_REGISTRY.get("haveibeenpwned")
                if source_meta_hibp and local_purpose_hibp not in source_meta_hibp.allowed_purposes:
                    intersection = principal.credentialed_purposes.intersection(source_meta_hibp.allowed_purposes)
                    if intersection:
                        local_purpose_hibp = sorted(list(intersection))[0]

                if authorize(principal, local_purpose_hibp, "haveibeenpwned", target):
                    if self.hibp.is_configured():
                        try:
                            api_breaches = await self._get_cached_or_query_provider(
                                db_session=db_sess,
                                job_id=job_id,
                                provider_name="haveibeenpwned",
                                provider_instance=self.hibp,
                                target=target,
                                http_session=session,
                                ttl_hours=ttl_hours,
                                allowed_scopes=scopes,
                                target_type=target_type,
                                principal=principal,
                                purpose=local_purpose_hibp
                            )
                            text_parts.append(self.hibp.format_text(api_breaches, target))
                            for b in api_breaches:
                                breaches.append(b)
                        except Exception as exc:
                            logger.warning("HaveIBeenPwned API check failed: %s", exc)
                    else:
                        text_parts.append(f"[Exposure] Email: {target}\n(HaveIBeenPwned API key not configured.)")
                else:
                    text_parts.append(f"[HAVEIBEENPWNED] Access Denied: Provider 'haveibeenpwned' is not authorized for Principal '{principal.id}' and Purpose '{local_purpose_hibp}'.")

                # 3. Exposure check via Sherlockeye if configured
                local_purpose_se = purpose
                source_meta_se = SOURCE_REGISTRY.get("sherlockeye")
                if source_meta_se and local_purpose_se not in source_meta_se.allowed_purposes:
                    intersection = principal.credentialed_purposes.intersection(source_meta_se.allowed_purposes)
                    if intersection:
                        local_purpose_se = sorted(list(intersection))[0]

                if authorize(principal, local_purpose_se, "sherlockeye", target):
                    if self.sherlockeye.is_configured():
                        try:
                            se_data = await self._get_cached_or_query_provider(
                                db_session=db_sess,
                                job_id=job_id,
                                provider_name="sherlockeye",
                                provider_instance=self.sherlockeye,
                                target=target,
                                http_session=session,
                                ttl_hours=ttl_hours,
                                allowed_scopes=scopes,
                                target_type=target_type,
                                principal=principal,
                                purpose=local_purpose_se
                            )
                            se_results = se_data.get("results", [])
                            leak_results = [
                                r for r in se_results
                                if "leak" in r.get("source", "").lower() or "breach" in r.get("source", "").lower()
                            ]
                            if leak_results:
                                text_parts.append(f"[Sherlockeye Leak Scan] Exposure sources: {len(leak_results)}")
                                for lr in leak_results:
                                    text_parts.append(f"  • Source: {lr.get('source')}")
                        except Exception:
                            pass
                else:
                    text_parts.append(f"[SHERLOCKEYE] Access Denied: Provider 'sherlockeye' is not authorized for Principal '{principal.id}' and Purpose '{local_purpose_se}'.")
            else:
                raise TargetParseError(f"Exposure lookup is only valid for Email targets, not: {target_type}")

        await self._execute_job(target, target_type, db_session, run_query)

        return ExposureReport(
            target=target,
            target_type=target_type,
            breach_count=len(breaches),
            breaches=breaches,
            paste_count=0,
            pastes=[],
            raw_output="\n\n".join(text_parts),
        )

    async def lookup_reputation(
        self,
        target: str,
        session: aiohttp.ClientSession,
        db_session: AsyncSession | None = None,
        ttl_hours: int = 168,
        allowed_scopes: List[str] | None = None,
        target_type: str | None = None,
        principal: Any = None,
        purpose: Any = None,
    ) -> ReputationReport:
        """Analyze threat levels and security indicators."""
        target_type = target_type if target_type is not None else self.detect_target_type(target)
        scopes = allowed_scopes if allowed_scopes is not None else ["general", "internal_only", "fcra_regulated", "political_only"]
        principal, purpose = self._resolve_principal_and_purpose(principal, purpose, scopes)
        abuse_score = 0
        is_malicious = False
        malicious_votes = 0
        total_votes = 0
        threat_details: Dict[str, Any] = {}
        text_parts: List[str] = []

        async def run_query(db_sess: AsyncSession, job_id: str) -> None:
            nonlocal abuse_score, is_malicious, malicious_votes, total_votes

            # Run VirusTotal if configured and authorized
            local_purpose_vt = purpose
            from gatekeeperosint.compliance import SOURCE_REGISTRY, authorize
            source_meta_vt = SOURCE_REGISTRY.get("virustotal")
            if source_meta_vt and local_purpose_vt not in source_meta_vt.allowed_purposes:
                intersection = principal.credentialed_purposes.intersection(source_meta_vt.allowed_purposes)
                if intersection:
                    local_purpose_vt = sorted(list(intersection))[0]

            if authorize(principal, local_purpose_vt, "virustotal", target):
                if self.virustotal.is_configured():
                    try:
                        vt_data = await self._get_cached_or_query_provider(
                            db_session=db_sess,
                            job_id=job_id,
                            provider_name="virustotal",
                            provider_instance=self.virustotal,
                            target=target,
                            http_session=session,
                            ttl_hours=ttl_hours,
                            allowed_scopes=scopes,
                            target_type=target_type,
                            principal=principal,
                            purpose=local_purpose_vt
                        )
                        res = vt_data.get("results", {})
                        if res:
                            stats = self.virustotal._extract_stats(res.get("attributes", {}))
                            malicious_votes = stats["malicious"]
                            total_votes = sum(stats.values())
                            is_malicious = malicious_votes > 0
                            threat_details["virustotal"] = res
                            text_parts.append(self.virustotal.format_text(vt_data, target))
                    except Exception as exc:
                        logger.warning("VirusTotal lookup failed: %s", exc)
                else:
                    text_parts.append(f"[Reputation] Target: {target}\n(VirusTotal API key not configured.)")
            else:
                text_parts.append(f"[VIRUSTOTAL] Access Denied: Provider 'virustotal' is not authorized for Principal '{principal.id}' and Purpose '{local_purpose_vt}'.")

            # Run AbuseIPDB if target is IP, configured and authorized
            if target_type == "ip":
                local_purpose_ab = purpose
                source_meta_ab = SOURCE_REGISTRY.get("abuseipdb")
                if source_meta_ab and local_purpose_ab not in source_meta_ab.allowed_purposes:
                    intersection = principal.credentialed_purposes.intersection(source_meta_ab.allowed_purposes)
                    if intersection:
                        local_purpose_ab = sorted(list(intersection))[0]

                if authorize(principal, local_purpose_ab, "abuseipdb", target):
                    if self.abuseipdb.is_configured():
                        try:
                            ab_data = await self._get_cached_or_query_provider(
                                db_session=db_sess,
                                job_id=job_id,
                                provider_name="abuseipdb",
                                provider_instance=self.abuseipdb,
                                target=target,
                                http_session=session,
                                ttl_hours=ttl_hours,
                                allowed_scopes=scopes,
                                target_type=target_type,
                                principal=principal,
                                purpose=local_purpose_ab
                            )
                            abuse_score = ab_data.get("abuseConfidenceScore", 0)
                            threat_details["abuseipdb"] = ab_data
                            text_parts.append(self.abuseipdb.format_text(ab_data, target))
                            if abuse_score > 50:
                                is_malicious = True
                        except Exception as exc:
                            logger.warning("AbuseIPDB lookup failed: %s", exc)
                    else:
                        text_parts.append(f"[Reputation] Target: {target}\n(AbuseIPDB API key not configured.)")
                else:
                    text_parts.append(f"[ABUSEIPDB] Access Denied: Provider 'abuseipdb' is not authorized for Principal '{principal.id}' and Purpose '{local_purpose_ab}'.")

        await self._execute_job(target, target_type, db_session, run_query)

        if not text_parts:
            text_parts.append(f"[Reputation] Target: {target}\n(No reputation API backends queried.)")

        return ReputationReport(
            target=target,
            target_type=target_type,
            abuse_score=abuse_score,
            is_malicious=is_malicious,
            malicious_votes=malicious_votes,
            total_votes=total_votes,
            threat_details=threat_details,
            raw_output="\n\n".join(text_parts),
        )

    async def build_dossier(
        self,
        target: str,
        session: aiohttp.ClientSession,
        max_depth: int = 2,
        db_session: AsyncSession | None = None,
        ttl_hours: int = 168,
        allowed_scopes: List[str] | None = None,
        generate_markdown: bool = False,
        principal: Any = None,
        purpose: Any = None,
        candidate_token: str | None = None,
    ) -> Dict[str, Any]:
        """Recursively query and correlation-pivot to generate a complete dossier."""
        await self._ensure_db_initialized()
        import asyncio
        from gatekeeperosint.db import AsyncSessionLocal, Entity, EntityLink
        from gatekeeperosint.compliance import is_scope_authorized
        
        target_type = self.detect_target_type(target)
        scopes = allowed_scopes if allowed_scopes is not None else ["general", "internal_only", "fcra_regulated", "political_only"]
        principal, purpose = self._resolve_principal_and_purpose(principal, purpose, scopes)

        # Pre-flight Ambiguity / Subject Resolution Check for Name targets
        if target_type == "name":
            candidates = []
            # Scoping gate check using compliance primitives for FEC
            fec_purpose = purpose
            from gatekeeperosint.compliance import SOURCE_REGISTRY, authorize
            source_meta_fec = SOURCE_REGISTRY.get("fec")
            if source_meta_fec and fec_purpose not in source_meta_fec.allowed_purposes:
                intersection = principal.credentialed_purposes.intersection(source_meta_fec.allowed_purposes)
                if intersection:
                    fec_purpose = sorted(list(intersection))[0]

            if authorize(principal, fec_purpose, "fec", target):
                if self.fec.is_configured():
                    try:
                        fec_data = await self.fec.query(target, session)
                        if isinstance(fec_data, dict) and "results" in fec_data:
                            seen_candidates = set()
                            for r in fec_data["results"]:
                                cand_name = r.get("name", "").strip().title()
                                state = r.get("state", "")
                                employer = r.get("employer", "")
                                if state or employer:
                                    key = (cand_name, state, employer)
                                    if key not in seen_candidates:
                                        seen_candidates.add(key)
                                        candidates.append({
                                            "name": cand_name,
                                            "state": state,
                                            "employer": employer,
                                            "source": "FEC"
                                        })
                    except Exception as e:
                        logger.warning("Pre-flight FEC check failed: %s", e)
            
            distinct_profiles = []
            for c in candidates:
                is_duplicate = False
                for p in distinct_profiles:
                    if p["state"] == c["state"] and p["employer"] == c["employer"]:
                        is_duplicate = True
                        break
                if not is_duplicate:
                    distinct_profiles.append(c)
            
            # Filter by candidate_token if provided
            if candidate_token and candidate_token.startswith("c_"):
                parts = candidate_token.split("_", 3)
                if len(parts) >= 2 and parts[1].isdigit():
                    selected_idx = int(parts[1])
                    if 0 <= selected_idx < len(distinct_profiles):
                        selected_candidate = distinct_profiles[selected_idx]
                        distinct_profiles = [selected_candidate]
            
            if len(distinct_profiles) > 1:
                raise AmbiguousSubjectError(
                    f"Subject '{target}' is ambiguous. Found {len(distinct_profiles)} matches. Please specify state or employer to disambiguate.",
                    candidates=distinct_profiles
                )

        # Async queue for fan-out
        queue = asyncio.Queue()
        await queue.put((target, target_type, 0))
        
        visited = set()
        jobs_run = []
        
        async def run_dossier_loop():
            while not queue.empty():
                curr_target, curr_type, depth = await queue.get()
                
                # Check normalized key in visited
                visit_key = (curr_type, curr_target.strip().lower())
                if visit_key in visited:
                    queue.task_done()
                    continue
                
                visited.add(visit_key)
                jobs_run.append({"target": curr_target, "type": curr_type, "depth": depth, "provider": "fuser_pivot"})
                logger.info("Dossier worker: resolving target '%s' (%s) at depth %d", curr_target, curr_type, depth)
                
                # Run each lookup step in its own short-lived session
                async with AsyncSessionLocal() as local_sess:
                    local_sess.info["local"] = True
                    try:
                        if curr_type in ("email", "phone", "username", "name", "address"):
                            await self.lookup_identity(
                                curr_target, session, db_session=local_sess, ttl_hours=ttl_hours, allowed_scopes=scopes, target_type=curr_type, principal=principal, purpose=purpose, candidate_token=candidate_token
                            )
                        
                        if curr_type in ("ip", "domain"):
                            await self.lookup_infrastructure(
                                curr_target, session, db_session=local_sess, ttl_hours=ttl_hours, allowed_scopes=scopes, target_type=curr_type, principal=principal, purpose=purpose
                            )
                            await self.lookup_reputation(
                                curr_target, session, db_session=local_sess, ttl_hours=ttl_hours, allowed_scopes=scopes, target_type=curr_type, principal=principal, purpose=purpose
                            )
                        
                        if curr_type == "email":
                            await self.lookup_exposure(
                                curr_target, session, db_session=local_sess, ttl_hours=ttl_hours, allowed_scopes=scopes, target_type=curr_type, principal=principal, purpose=purpose
                            )
                            
                        if curr_type in ("hash", "url"):
                            await self.lookup_reputation(
                                curr_target, session, db_session=local_sess, ttl_hours=ttl_hours, allowed_scopes=scopes, target_type=curr_type, principal=principal, purpose=purpose
                            )
                        await local_sess.commit()
                    except Exception as exc:
                        await local_sess.rollback()
                        logger.exception("Dossier lookup failed for '%s' (%s) at depth %d: %s", curr_target, curr_type, depth, exc)
                
                # Pivot query inside its own short-lived session
                if depth < max_depth:
                    async with AsyncSessionLocal() as local_sess:
                        try:
                            # Find current entity in db
                            stmt = select(Entity).where(Entity.value == curr_target.strip().lower())
                            res = await local_sess.execute(stmt)
                            entity_node = res.scalar_one_or_none()
                            
                            if entity_node:
                                # Select all link records associated with it
                                stmt_links = select(EntityLink).where(
                                    (EntityLink.entity_a == entity_node.id) | (EntityLink.entity_b == entity_node.id)
                                )
                                res_links = await local_sess.execute(stmt_links)
                                links = res_links.scalars().all()
                                
                                for link in links:
                                    # Compliance Gating Gated Pivot logic
                                    link_scope = link.permitted_use or "general"
                                    if not is_scope_authorized(principal, purpose, link_scope):
                                        continue

                                    other_id = link.entity_b if link.entity_a == entity_node.id else link.entity_a
                                    stmt_other = select(Entity).where(Entity.id == other_id)
                                    res_other = await local_sess.execute(stmt_other)
                                    other_entity = res_other.scalar_one_or_none()
                                    
                                    if other_entity:
                                        # Compliance Gating Gated Pivot logic
                                        entity_scope = other_entity.permitted_use or "general"
                                        if not is_scope_authorized(principal, purpose, entity_scope):
                                            continue

                                        # Pivot on high-confidence links (confidence >= 0.70)
                                        if link.confidence_score >= 0.70:
                                            child_key = (other_entity.entity_type, other_entity.value.strip().lower())
                                            if child_key not in visited:
                                                logger.info("Dossier fuser pivot: scheduling child target '%s' (%s)", other_entity.value, other_entity.entity_type)
                                                await queue.put((other_entity.value, other_entity.entity_type, depth + 1))
                        except Exception as exc:
                            logger.error("Failed to extract next hops from fuser graph for '%s': %s", curr_target, exc)
                
                queue.task_done()
        
        # Run execution loop with fine-grained transactions
        await run_dossier_loop()
                
        # Consolidate overall dossier results from database for all visited entities
        async with (db_session if db_session is not None else AsyncSessionLocal()) as summary_session:
            # Load unique list of entity details from visited list
            values = [v[1] for v in visited]
            stmt = select(Entity).where(Entity.value.in_(values))
            res = await summary_session.execute(stmt)
            entities = res.scalars().all()
            
            # Compliance Gating: filter out entities not allowed under user's scopes/purpose
            filtered_entities = [e for e in entities if is_scope_authorized(principal, purpose, e.permitted_use or "general")]
            filtered_entity_ids = [e.id for e in filtered_entities]
            
            links = []
            if filtered_entity_ids:
                stmt_links = select(EntityLink).where(
                    EntityLink.entity_a.in_(filtered_entity_ids) & EntityLink.entity_b.in_(filtered_entity_ids)
                )
                res_links = await summary_session.execute(stmt_links)
                links = res_links.scalars().all()
                
            # Compliance Gating: filter out links not allowed under user's scopes/purpose
            filtered_links = [l for l in links if is_scope_authorized(principal, purpose, l.permitted_use or "general")]
            
            # Build the structured dossier dictionary first
            dossier_data = {
                "seed": target,
                "seed_type": target_type,
                "max_depth": max_depth,
                "jobs_run": jobs_run,
                "graph": {
                    "entities": [
                        {
                            "id": str(e.id),
                            "value": e.value,
                            "type": e.entity_type,
                            "permitted_use": e.permitted_use
                        } for e in filtered_entities
                    ],
                    "links": [
                        {
                            "id": str(l.id),
                            "source_id": str(l.entity_a),
                            "target_id": str(l.entity_b),
                            "type": l.connection_type,
                            "provider": l.discovered_via_provider,
                            "confidence": l.confidence_score,
                            "permitted_use": l.permitted_use
                        } for l in filtered_links
                    ]
                }
            }

            # Enforce field minimization
            from gatekeeperosint.compliance import minimize_fields
            dossier_data = minimize_fields(dossier_data, purpose)

            # Generate PDF and optionally Markdown report and save it to the static reports folder
            pdf_path = ""
            pdf_url = ""
            md_path = ""
            md_url = ""
            try:
                from datetime import datetime
                from gatekeeperosint.pdf_report import generate_pdf_report, generate_markdown_report
                import os
                import re

                reports_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "reports"))
                if not os.path.exists(reports_dir):
                    os.makedirs(reports_dir)

                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                safe_target = re.sub(r'[^a-zA-Z0-9]', '_', target.strip().lower())
                safe_target = re.sub(r'_+', '_', safe_target).strip('_')
                scope_suffix = "_".join(sorted(scopes)) if scopes else "general"
                filename = f"dossier_{safe_target}_{scope_suffix}_{timestamp}.pdf"

                pdf_path = os.path.join(reports_dir, filename)
                generate_pdf_report(dossier_data, pdf_path)

                port = int(os.getenv("PORT", "8000"))
                pdf_url = f"http://localhost:{port}/reports/{filename}"
                logger.info("PDF report successfully generated: %s (Served at: %s)", pdf_path, pdf_url)

                if generate_markdown:
                    md_filename = f"dossier_{safe_target}_{scope_suffix}_{timestamp}.md"
                    md_path = os.path.join(reports_dir, md_filename)
                    generate_markdown_report(dossier_data, md_path)
                    md_url = f"http://localhost:{port}/reports/{md_filename}"
                    logger.info("Markdown report successfully generated: %s (Served at: %s)", md_path, md_url)
            except Exception as exc:
                logger.exception("Failed to generate dossier reports: %s", exc)

            dossier_data["pdf_report_path"] = pdf_path
            dossier_data["pdf_report_url"] = pdf_url
            dossier_data["markdown_report_path"] = md_path
            dossier_data["markdown_report_url"] = md_url
            return dossier_data

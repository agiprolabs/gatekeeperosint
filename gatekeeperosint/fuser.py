# gatekeeperosint/fuser.py
"""Entity correlation and threat graph fusion engine for GatekeeperOSINT."""

import ipaddress
import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Set, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from gatekeeperosint.db import Entity, EntityLink

logger = logging.getLogger(__name__)

# Regular expressions for entity extraction
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b")
PHONE_RE = re.compile(r"\+?[\d\s().\-]{9,20}")
HASH_MD5_RE = re.compile(r"\b[0-9a-fA-F]{32}\b")
HASH_SHA1_RE = re.compile(r"\b[0-9a-fA-F]{40}\b")
HASH_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")

# Noise filters to avoid polluting the entity threat graph
IGNORED_DOMAINS = {
    "google.com", "googleapis.com", "gmail.com", "github.com",
    "sherlockeye.io", "censys.io", "virustotal.com", "abuseipdb.com",
    "haveibeenpwned.com", "cloudflare.com", "apple.com", "microsoft.com",
    "w3.org", "schema.org", "wikipedia.org", "sec.gov", "iana.org",
    "example.com", "example.org", "example.net"
}

PROVIDER_COMPLIANCE_METADATA = {
    "abuseipdb": {
        "source_name": "AbuseIPDB",
        "source_url": "https://www.abuseipdb.com/",
        "license": "AbuseIPDB Terms of Service",
        "permitted_use": "internal_only",
    },
    "censys": {
        "source_name": "Censys",
        "source_url": "https://censys.io/",
        "license": "Censys Terms of Service",
        "permitted_use": "internal_only",
    },
    "crtsh": {
        "source_name": "crt.sh",
        "source_url": "https://crt.sh/",
        "license": "Public Domain",
        "permitted_use": "general",
    },
    "haveibeenpwned": {
        "source_name": "HaveIBeenPwned",
        "source_url": "https://haveibeenpwned.com/",
        "license": "HaveIBeenPwned Terms of Service",
        "permitted_use": "internal_only",
    },
    "sherlockeye": {
        "source_name": "Sherlockeye",
        "source_url": "https://sherlockeye.io/",
        "license": "Sherlockeye Terms of Service",
        "permitted_use": "internal_only",
    },
    "system_dns": {
        "source_name": "System DNS",
        "source_url": "Local DNS Resolver",
        "license": "Public Domain",
        "permitted_use": "general",
    },
    "virustotal": {
        "source_name": "VirusTotal",
        "source_url": "https://www.virustotal.com/",
        "license": "VirusTotal Terms of Service",
        "permitted_use": "internal_only",
    },
    "courtlistener": {
        "source_name": "CourtListener (Free Law Project)",
        "source_url": "https://www.courtlistener.com/",
        "license": "Public Domain / CC-BY-ND",
        "permitted_use": "general",
    },
    "edgar": {
        "source_name": "SEC EDGAR",
        "source_url": "https://www.sec.gov/edgar",
        "license": "Public Domain",
        "permitted_use": "general",
    },
    "opencorporates": {
        "source_name": "OpenCorporates",
        "source_url": "https://opencorporates.com/",
        "license": "Open Database License (ODbL)",
        "permitted_use": "general",
    },
    "gleif": {
        "source_name": "GLEIF",
        "source_url": "https://www.gleif.org/",
        "license": "CC0 1.0 Universal",
        "permitted_use": "general",
    },
    "nppes": {
        "source_name": "CMS NPPES (NPI Registry)",
        "source_url": "https://npiregistry.cms.hhs.gov/",
        "license": "Public Domain",
        "permitted_use": "general",
    },
    "regrid": {
        "source_name": "Regrid",
        "source_url": "https://regrid.com/",
        "license": "Regrid License Agreement",
        "permitted_use": "fcra_regulated",
    },
    "attom": {
        "source_name": "ATTOM",
        "source_url": "https://www.attomdata.com/",
        "license": "ATTOM Data License",
        "permitted_use": "fcra_regulated",
    },
    "firecrawl": {
        "source_name": "Firecrawl Scraper",
        "source_url": "https://firecrawl.dev/",
        "license": "Custom Target License / Fair Use",
        "permitted_use": "internal_only",
    },
    "juneau_assessor": {
        "source_name": "City and Borough of Juneau Assessor Database",
        "source_url": "https://juneau.org/finance/assessor",
        "license": "Public Records / Permitted Municipal Use",
        "permitted_use": "fcra_regulated",
    },
    "loudoun_assessor": {
        "source_name": "Loudoun County, VA Assessor Database",
        "source_url": "https://reparcelasmt.loudoun.gov/pt/",
        "license": "Public Records / Permitted Municipal Use",
        "permitted_use": "fcra_regulated",
    },
    "bernco_assessor": {
        "source_name": "Bernalillo County, NM Assessor Database",
        "source_url": "https://assessor.bernco.gov/public.access/",
        "license": "Public Records / Permitted Municipal Use",
        "permitted_use": "fcra_regulated",
    },
    "lake_il_assessor": {
        "source_name": "Lake County, IL Assessor Database",
        "source_url": "https://tax.lakecountyil.gov/",
        "license": "Public Records / Permitted Municipal Use",
        "permitted_use": "fcra_regulated",
    },
    "lake_oh_assessor": {
        "source_name": "Lake County, OH Assessor Database",
        "source_url": "https://auditor.lakecountyohio.gov/",
        "license": "Public Records / Permitted Municipal Use",
        "permitted_use": "fcra_regulated",
    },
    "miami_assessor": {
        "source_name": "Miami-Dade County, FL Property Database",
        "source_url": "https://gisweb.miamidade.gov/",
        "license": "Public Records / Permitted Municipal Use",
        "permitted_use": "fcra_regulated",
    },
    "wikidata": {
        "source_name": "Wikidata Open Knowledge Base",
        "source_url": "https://www.wikidata.org/",
        "license": "Creative Commons CC0 / Public Domain",
        "permitted_use": "general",
    },
    "epa_frs": {
        "source_name": "EPA Envirofacts (Facility Registry Service)",
        "source_url": "https://www.epa.gov/enviro",
        "license": "Public Domain / Federal Open Data",
        "permitted_use": "rcra_regulated",
    },
    "fec": {
        "source_name": "Federal Election Commission (OpenFEC)",
        "source_url": "https://api.open.fec.gov/",
        "license": "Public Domain / Federal Open Data",
        "permitted_use": "political_only",
    },
}

def clean_phone(phone_str: str) -> str | None:
    """Normalize phone numbers to digits only, keeping leading +."""
    digits = re.sub(r"\D", "", phone_str)
    if len(digits) < 8:
        return None
    return f"+{digits}" if phone_str.startswith("+") else digits

def extract_indicators_recursively(data: Any, found_emails: Set[str], found_domains: Set[str],
                                  found_ips: Set[str], found_phones: Set[str],
                                  found_hashes: Set[str], allow_phones: bool = False) -> None:
    """Recursively scan nested dict/list/string structure to extract entities."""
    if isinstance(data, dict):
        for key, val in data.items():
            # Skip keys that might store unrelated metadata like api endpoints or hashes
            if key in ("url", "href", "endpoint", "link"):
                continue
            extract_indicators_recursively(val, found_emails, found_domains, found_ips, found_phones, found_hashes, allow_phones=allow_phones)
    elif isinstance(data, list):
        for item in data:
            extract_indicators_recursively(item, found_emails, found_domains, found_ips, found_phones, found_hashes, allow_phones=allow_phones)
    elif isinstance(data, str):
        # Scan string using regexes

        # 1. Emails
        for email in EMAIL_RE.findall(data):
            found_emails.add(email.lower().strip())

        # 2. IPs
        # Scan words to check for valid IP addresses
        words = re.split(r"[\s,\'\"]+", data)
        for word in words:
            word_clean = word.strip(".:;()")
            try:
                ip = ipaddress.ip_address(word_clean)
                if not ip.is_private and not ip.is_loopback and not ip.is_multicast:
                    found_ips.add(str(ip))
            except ValueError:
                pass

        # 3. Domains
        for domain in DOMAIN_RE.findall(data):
            domain_lower = domain.lower().strip()
            # Ignore IP-like strings detected as domains
            try:
                ipaddress.ip_address(domain_lower)
            except ValueError:
                if domain_lower not in IGNORED_DOMAINS and not any(domain_lower.endswith("." + d) for d in IGNORED_DOMAINS):
                    found_domains.add(domain_lower)

        # 4. Phones
        if allow_phones:
            for phone in PHONE_RE.findall(data):
                cleaned = clean_phone(phone)
                if cleaned:
                    # Let's make sure it's not a date or parcel ID (at least 9 digits or starts with +)
                    if len(cleaned) >= 9 or phone.startswith("+"):
                        if not (len(cleaned) == 8 and (cleaned.startswith("19") or cleaned.startswith("20"))):
                            found_phones.add(cleaned)

        # 5. Hashes
        for h in HASH_MD5_RE.findall(data):
            found_hashes.add(h.lower())
        for h in HASH_SHA1_RE.findall(data):
            found_hashes.add(h.lower())
        for h in HASH_SHA256_RE.findall(data):
            found_hashes.add(h.lower())

class DataFuser:
    """Extracts, normalizes, and fuses security entities and correlations into the database."""

    @staticmethod
    def extract_entities(payload: Any, provider_name: str | None = None) -> Dict[str, List[str]]:
        """Scan raw payload and return lists of extracted indicators."""
        found_emails: Set[str] = set()
        found_domains: Set[str] = set()
        found_ips: Set[str] = set()
        found_phones: Set[str] = set()
        found_hashes: Set[str] = set()

        allow_phones = (provider_name is None or provider_name in ("nppes", "sherlockeye"))

        extract_indicators_recursively(
            payload, found_emails, found_domains, found_ips, found_phones, found_hashes,
            allow_phones=allow_phones
        )

        return {
            "email": list(found_emails),
            "domain": list(found_domains),
            "ip": list(found_ips),
            "phone": list(found_phones),
            "hash": list(found_hashes),
        }

    @staticmethod
    def _is_more_restrictive(new_scope: str | None, old_scope: str | None) -> bool:
        if not old_scope:
            return True
        if not new_scope:
            return False
        priorities = {
            "fcra_regulated": 4,
            "internal_only": 3,
            "rcra_regulated": 2,
            "political_only": 2,
            "general": 1
        }
        return priorities.get(new_scope, 0) > priorities.get(old_scope, 0)

    @classmethod
    async def get_or_create_entity(
        cls,
        session: AsyncSession,
        value: str,
        entity_type: str,
        provider_name: str | None = None,
    ) -> Entity:
        """Fetch an existing entity by value, or create a new one if it does not exist."""
        value = value.strip().lower()
        stmt = select(Entity).where(Entity.value == value)
        result = await session.execute(stmt)
        entity = result.scalar_one_or_none()

        meta = PROVIDER_COMPLIANCE_METADATA.get(provider_name, {}) if provider_name else {}
        source_name = meta.get("source_name", "unknown")
        source_url = meta.get("source_url")
        retrieved_at = datetime.now(timezone.utc).replace(tzinfo=None)
        license_str = meta.get("license")
        permitted_use = meta.get("permitted_use", "general")

        if entity:
            entity.last_seen = datetime.now(timezone.utc).replace(tzinfo=None)
            if provider_name:
                if not entity.permitted_use or cls._is_more_restrictive(permitted_use, entity.permitted_use):
                    entity.permitted_use = permitted_use
                    entity.source_name = source_name
                    entity.source_url = source_url
                    entity.license = license_str
                entity.retrieved_at = retrieved_at
        else:
            entity = Entity(
                value=value,
                entity_type=entity_type,
                first_seen=datetime.now(timezone.utc).replace(tzinfo=None),
                last_seen=datetime.now(timezone.utc).replace(tzinfo=None),
                source_name=source_name,
                source_url=source_url,
                retrieved_at=retrieved_at,
                license=license_str,
                permitted_use=permitted_use,
            )
            session.add(entity)
            await session.flush()  # Populate the entity ID

        return entity

    @classmethod
    async def create_link(
        cls,
        session: AsyncSession,
        entity_a_id: str,
        entity_b_id: str,
        connection_type: str,
        provider_name: str,
        confidence_score: float = 1.0,
    ) -> None:
        """Create a link between two entities if it does not already exist."""
        # Order the entity IDs to avoid duplicate reverse links
        id_1, id_2 = sorted([entity_a_id, entity_b_id])

        stmt = select(EntityLink).where(
            (EntityLink.entity_a == id_1) &
            (EntityLink.entity_b == id_2) &
            (EntityLink.connection_type == connection_type)
        )
        result = await session.execute(stmt)
        link = result.scalar_one_or_none()

        meta = PROVIDER_COMPLIANCE_METADATA.get(provider_name, {})
        source_name = meta.get("source_name", "unknown")
        source_url = meta.get("source_url")
        retrieved_at = datetime.now(timezone.utc).replace(tzinfo=None)
        license_str = meta.get("license")
        permitted_use = meta.get("permitted_use", "general")

        if not link:
            link = EntityLink(
                entity_a=id_1,
                entity_b=id_2,
                connection_type=connection_type,
                discovered_via_provider=provider_name,
                confidence_score=confidence_score,
                source_name=source_name,
                source_url=source_url,
                retrieved_at=retrieved_at,
                license=license_str,
                permitted_use=permitted_use,
            )
            session.add(link)
            await session.flush()
        else:
            if not link.permitted_use or cls._is_more_restrictive(permitted_use, link.permitted_use):
                link.permitted_use = permitted_use
                link.source_name = source_name
                link.source_url = source_url
                link.license = license_str
            link.retrieved_at = retrieved_at

    @classmethod
    async def fuse_results(
        cls,
        session: AsyncSession,
        target: str,
        target_type: str,
        provider_name: str,
        payload: Any,
    ) -> Dict[str, List[str]]:
        """Extract entities from the provider raw payload and fuse them with the target."""
        if not payload:
            return {}

        # 1. Initialize the base target entity
        target_entity = await cls.get_or_create_entity(session, target, target_type, provider_name)

        # 2. Extract nested entities
        extracted = cls.extract_entities(payload, provider_name)

        # 3. Handle provider-specific structured extraction for higher accuracy
        cls._apply_structural_rules(provider_name, payload, extracted)

        # 4. Filter out target itself from extracted items to avoid self-linking
        target_val_lower = target.lower().strip()
        for etype, values in extracted.items():
            extracted[etype] = [v for v in values if v != target_val_lower]

        # 5. Persist extracted entities and link them to the target
        linked_entities = []
        try:
            stmt_linked = select(Entity).join(
                EntityLink,
                ((EntityLink.entity_a == Entity.id) & (EntityLink.entity_b == target_entity.id)) |
                ((EntityLink.entity_b == Entity.id) & (EntityLink.entity_a == target_entity.id))
            )
            res_linked = await session.execute(stmt_linked)
            linked_entities = res_linked.scalars().all()
        except Exception as le_exc:
            logger.warning("Fuser failed to retrieve linked entities for corroboration: %s", le_exc)

        for entity_type, values in extracted.items():
            for val in values:
                try:
                    assoc_entity = await cls.get_or_create_entity(session, val, entity_type, provider_name)

                    # Determine connection classification & confidence
                    conn_type, confidence = cls._determine_relationship(
                        target_type, entity_type, provider_name
                    )

                    if (target_type == "name" or entity_type == "name") and provider_name in ("courtlistener", "fec", "opencorporates"):
                        corroborated = False
                        import json
                        import re
                        payload_str = json.dumps(payload).lower()
                        for le in linked_entities:
                            if le.entity_type in ("address", "email", "phone"):
                                if le.entity_type == "address":
                                    target_addr = le.value.lower()
                                    if target_addr in payload_str:
                                        unit_pattern = re.compile(r'(?:apt|unit|ste|suite|room|rm|#)\s*([a-z0-9\-]+)', re.IGNORECASE)
                                        m_target = unit_pattern.search(target_addr)
                                        m_payload = unit_pattern.search(payload_str)
                                        if m_target and m_payload:
                                            if m_target.group(1).lower() == m_payload.group(1).lower():
                                                corroborated = True
                                                break
                                        elif not m_target and not m_payload:
                                            corroborated = True
                                            break
                                else:
                                    if le.value.lower() in payload_str:
                                        corroborated = True
                                        break
                        if not corroborated:
                            # Set confidence score low, indicating an unverified candidate
                            confidence = 0.40

                        # Special Mass-Tort / Class-Action Gating to prevent false litigation association (e.g. In re Vioxx)
                        if provider_name == "courtlistener" and "in re" in payload_str:
                            confidence = 0.40


                    await cls.create_link(
                        session,
                        target_entity.id,
                        assoc_entity.id,
                        connection_type=conn_type,
                        provider_name=provider_name,
                        confidence_score=confidence,
                    )
                except Exception as exc:
                    logger.warning("Fuser failed to link entity %s (%s): %s", val, entity_type, exc)

        return extracted

    @staticmethod
    def _apply_structural_rules(provider_name: str, payload: Any, extracted: Dict[str, List[str]]) -> None:
        """Inject highly accurate entities based on structured knowledge of provider schema."""
        if provider_name == "haveibeenpwned" and isinstance(payload, list):
            domains = extracted.setdefault("domain", [])
            for breach in payload:
                domain = breach.get("Domain")
                if domain:
                    domain_lower = domain.lower().strip()
                    if domain_lower not in domains and domain_lower not in IGNORED_DOMAINS:
                        domains.append(domain_lower)

        elif provider_name == "system_dns" and isinstance(payload, dict):
            ips = extracted.setdefault("ip", [])
            for record_type in ("a", "aaaa"):
                for ip in payload.get(record_type, []):
                    try:
                        validated = str(ipaddress.ip_address(ip))
                        if validated not in ips:
                            ips.append(validated)
                    except ValueError:
                        pass
        elif provider_name == "crtsh" and isinstance(payload, list):
            domains = extracted.setdefault("domain", [])
            for sub in payload:
                sub_lower = sub.lower().strip()
                if sub_lower not in domains and sub_lower not in IGNORED_DOMAINS:
                    domains.append(sub_lower)

        elif provider_name == "courtlistener" and isinstance(payload, dict):
            urls = extracted.setdefault("url", [])
            names = extracted.setdefault("name", [])
            for res in payload.get("results", []):
                url = res.get("url")
                if url:
                    full_url = f"www.courtlistener.com{url}" if not url.startswith("http") else url
                    if full_url not in urls:
                        urls.append(full_url)
                name = res.get("name")
                if name:
                    names.append(name)

        elif provider_name == "edgar" and isinstance(payload, dict):
            company_name = payload.get("company_name")
            if company_name:
                extracted.setdefault("name", []).append(company_name)
            cik = payload.get("cik")
            if cik:
                extracted.setdefault("username", []).append(f"CIK:{cik}")

        elif provider_name == "opencorporates" and isinstance(payload, dict):
            results = payload.get("results", [])
            for res in results:
                comp_name = res.get("name")
                if comp_name:
                    extracted.setdefault("name", []).append(comp_name)
                for off in res.get("officers", []):
                    off_name = off.get("name")
                    if off_name:
                        extracted.setdefault("name", []).append(off_name)

        elif provider_name == "gleif" and isinstance(payload, dict):
            records = payload.get("records", [])
            for rec in records:
                legal_name = rec.get("legal_name")
                if legal_name:
                    extracted.setdefault("name", []).append(legal_name)
                lei = rec.get("lei")
                if lei:
                    extracted.setdefault("username", []).append(f"LEI:{lei}")

        elif provider_name == "nppes" and isinstance(payload, dict):
            results = payload.get("results", [])
            for res in results:
                p_name = res.get("name")
                if p_name:
                    extracted.setdefault("name", []).append(p_name)
                npi = res.get("npi")
                if npi:
                    extracted.setdefault("username", []).append(f"NPI:{npi}")

        elif provider_name == "wikidata" and isinstance(payload, dict):
            records = payload.get("records", [])
            for rec in records:
                comp = rec.get("company_name")
                if comp:
                    extracted.setdefault("name", []).append(comp)
                for f in rec.get("founders", []):
                    extracted.setdefault("name", []).append(f)
                for c in rec.get("ceos", []):
                    extracted.setdefault("name", []).append(c)
                for p in rec.get("parents", []):
                    extracted.setdefault("name", []).append(p)
                web = rec.get("website")
                if web:
                    domain_clean = re.sub(r"^https?://(www\.)?", "", web, flags=re.IGNORECASE).split("/")[0]
                    if domain_clean:
                        extracted.setdefault("domain", []).append(domain_clean)

        elif provider_name in ("regrid", "attom", "juneau_assessor", "loudoun_assessor", "bernco_assessor", "lake_il_assessor", "lake_oh_assessor", "miami_assessor") and isinstance(payload, dict):
            results = payload.get("results", [])
            for res in results:
                owner = res.get("owner")
                if owner and owner != "Unknown Owner":
                    extracted.setdefault("name", []).append(owner)
                addr = res.get("address")
                if addr:
                    extracted.setdefault("address", []).append(addr)

        elif provider_name == "epa_frs" and isinstance(payload, list):
            names = extracted.setdefault("name", [])
            addresses = extracted.setdefault("address", [])
            for facility in payload:
                name = facility.get("primary_name")
                if name:
                    names.append(name)
                addr = facility.get("std_full_address") or facility.get("location_address")
                if addr:
                    addresses.append(addr)

        elif provider_name == "fec" and isinstance(payload, dict):
            names = extracted.setdefault("name", [])
            usernames = extracted.setdefault("username", [])
            for res in payload.get("results", []):
                name = res.get("name")
                if name:
                    names.append(name)
                committee = res.get("committee_name")
                if committee:
                    names.append(committee)
                comm_id = res.get("committee_id")
                if comm_id:
                    usernames.append(f"FEC:{comm_id}")
                employer = res.get("employer")
                if employer and employer.strip().upper() not in ("N/A", "NONE", "RETIRED", "SELF", "SELF-EMPLOYED", "UNEMPLOYED", "SELF EMPLOYED"):
                    names.append(employer)

    @staticmethod
    def _determine_relationship(type_a: str, type_b: str, provider: str) -> Tuple[str, float]:
        """Classify connection context and assign confidence score."""
        if provider == "system_dns":
            if type_a == "domain" and type_b == "ip":
                return "resolved_ip", 1.0
            if type_a == "domain" and type_b == "domain":
                return "dns_record_reference", 0.9
        elif provider == "haveibeenpwned":
            if type_a == "email" and type_b == "domain":
                return "compromised_site_leak", 0.8
        elif provider == "censys":
            if type_a == "domain" and type_b == "ip":
                return "hosted_infrastructure", 0.95
            if type_a == "domain" and type_b == "domain":
                return "cert_alternative_name", 0.85
        elif provider == "virustotal":
            if type_b == "hash":
                return "associated_malware_file", 0.9
            return "threat_intelligence_pivot", 0.75
        elif provider == "sherlockeye":
            return "social_profile_correlation", 0.8
        elif provider == "crtsh":
            return "subdomain_of", 0.98

        # New Legal/Corporate relationship rules
        elif provider == "courtlistener":
            return "court_record_association", 0.85
        elif provider == "edgar":
            return "corporate_filing_association", 0.9
        elif provider == "opencorporates":
            return "officer_of", 0.95
        elif provider == "gleif":
            if type_a == "username" and type_b == "username":
                return "parent_company_of", 0.98
            return "lei_resolved", 0.98
        elif provider == "nppes":
            return "professional_licensing_verification", 0.9
        elif provider in ("regrid", "attom", "juneau_assessor", "loudoun_assessor", "bernco_assessor", "lake_il_assessor", "lake_oh_assessor", "miami_assessor"):
            return "property_owner_of", 0.95
        elif provider == "wikidata":
            if type_a == "name" and type_b == "name":
                return "officer_of", 0.95
            if type_a == "name" and type_b == "domain":
                return "official_website", 0.98
        elif provider == "epa_frs":
            return "epa_regulated_facility", 0.95
        elif provider == "fec":
            if type_a == "name" and type_b == "name":
                return "political_contribution_or_employment", 0.9
            if type_a == "name" and type_b == "username":
                return "political_committee_registration", 0.95
            return "campaign_finance_correlation", 0.8

        # Fallback relationship
        return "general_correlation", 0.5

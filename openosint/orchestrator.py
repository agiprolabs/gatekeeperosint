# openosint/orchestrator.py
"""OSINT Orchestrator combining all consolidated providers."""

import logging
import re
from typing import Any, Dict, List

import aiohttp

from openosint.exceptions import ConfigurationError, TargetParseError
from openosint.models import (
    ExposureReport,
    IdentityReport,
    InfrastructureReport,
    ReputationReport,
)
from openosint.providers import (
    AbuseIPDBProvider,
    CensysProvider,
    HaveIBeenPwnedProvider,
    SherlockeyeProvider,
    SystemDNSProvider,
    VirusTotalProvider,
)

logger = logging.getLogger(__name__)

class OSINTOrchestrator:
    """Orchestrates lookups across multiple providers based on entity type."""

    def __init__(self) -> None:
        self.sherlockeye = SherlockeyeProvider()
        self.censys = CensysProvider()
        self.virustotal = VirusTotalProvider()
        self.abuseipdb = AbuseIPDBProvider()
        self.dns = SystemDNSProvider()
        self.hibp = HaveIBeenPwnedProvider()

    def detect_target_type(self, target: str) -> str:
        """Detect entity type based on format rules."""
        target = target.strip()
        if not target:
            raise TargetParseError("Target string cannot be empty.")

        # URL check first (contains colons and dots)
        if re.match(r"^https?://", target, re.IGNORECASE):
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

        # Phone check
        digits = re.sub(r"\D", "", target)
        if (target.startswith("+") or target.isdigit()) and len(digits) >= 8:
            return "phone"

        # Domain check
        if "." in target and not target.startswith("."):
            return "domain"

        # Name check
        if " " in target:
            return "name"

        # Fallback
        return "username"

    async def lookup_identity(
        self, target: str, session: aiohttp.ClientSession, deep_research: bool = False
    ) -> IdentityReport:
        """Perform reverse identity search across social networks, phone directories, etc."""
        target_type = self.detect_target_type(target)
        if not self.sherlockeye.is_configured():
            raise ConfigurationError(
                "Sherlockeye provider is not configured. Set SHERLOCKEYE_API_KEY environment variable."
            )

        raw_data = await self.sherlockeye.query(target, session, deep_research=deep_research)
        results = raw_data.get("results", [])
        status = raw_data.get("status", "complete")
        formatted = self.sherlockeye.format_text(raw_data, target)

        return IdentityReport(
            target=target,
            target_type=target_type,
            status=status,
            results=results,
            raw_output=formatted,
        )

    async def lookup_infrastructure(self, target: str, session: aiohttp.ClientSession) -> InfrastructureReport:
        """Gather network configuration details, certificates, and DNS records."""
        target_type = self.detect_target_type(target)
        dns_records: Dict[str, List[str]] = {}
        email_sec: Dict[str, Any] = {}
        open_ports: List[Dict[str, Any]] = []
        certs: List[Dict[str, Any]] = []
        text_parts: List[str] = []

        if target_type == "domain":
            # DNS lookup
            dns_data = await self.dns.query(target, session)
            dns_records = {k: v for k, v in dns_data.items() if k not in ("dmarc", "dkim_found")}

            # Extract email security metrics
            txt = dns_data.get("txt", [])
            spf, spf_warnings = self.dns._analyze_spf(txt)
            dmarc_warnings = self.dns._analyze_dmarc(dns_data.get("dmarc", []))
            email_sec = {
                "spf_record": spf,
                "spf_warnings": spf_warnings,
                "dmarc_record": dns_data.get("dmarc")[0] if dns_data.get("dmarc") else None,
                "dmarc_warnings": dmarc_warnings,
                "dkim_selectors": dns_data.get("dkim_found", []),
            }

            text_parts.append(self.dns.format_text(dns_data, target))

            # Censys certificates lookup if configured
            if self.censys.is_configured():
                try:
                    censys_data = await self.censys.query(target, session)
                    if censys_data.get("status") == "success":
                        certs = censys_data.get("results", [])
                        text_parts.append(self.censys.format_text(censys_data, target))
                except Exception as exc:
                    logger.warning("Censys lookup failed during infrastructure resolution: %s", exc)

        elif target_type == "ip":
            # Censys host lookup if configured
            if self.censys.is_configured():
                censys_data = await self.censys.query(target, session)
                if censys_data.get("status") == "success":
                    host_res = censys_data.get("results", {})
                    services = host_res.get("services", [])
                    open_ports = [
                        {"port": s.get("port"), "service": s.get("service_name")}
                        for s in services
                        if s.get("port")
                    ]
                    text_parts.append(self.censys.format_text(censys_data, target))
            else:
                text_parts.append(f"[Infrastructure] IP: {target}\n(Censys API key not configured for port details.)")

        else:
            raise TargetParseError(f"Infrastructure lookup is only valid for Domain and IP targets, not: {target_type}")

        return InfrastructureReport(
            target=target,
            target_type=target_type,
            dns_records=dns_records,
            email_security=email_sec,
            open_ports=open_ports,
            certificates=certs,
            raw_output="\n\n".join(text_parts),
        )

    async def lookup_exposure(self, target: str, session: aiohttp.ClientSession) -> ExposureReport:
        """Resolve compromises, paste dumps, and credential leaks."""
        target_type = self.detect_target_type(target)
        breaches: List[Dict[str, Any]] = []
        text_parts: List[str] = []

        if target_type == "email":
            # HaveIBeenPwned check if configured
            if self.hibp.is_configured():
                breaches = await self.hibp.query(target, session)
                text_parts.append(self.hibp.format_text(breaches, target))
            else:
                text_parts.append(f"[Exposure] Email: {target}\n(HaveIBeenPwned API key not configured.)")

            # Exposure check via Sherlockeye if configured
            if self.sherlockeye.is_configured():
                try:
                    se_data = await self.sherlockeye.query(target, session)
                    se_results = se_data.get("results", [])
                    # Identify breach or leak references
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
            raise TargetParseError(f"Exposure lookup is only valid for Email targets, not: {target_type}")

        return ExposureReport(
            target=target,
            target_type=target_type,
            breach_count=len(breaches),
            breaches=breaches,
            paste_count=0,
            pastes=[],
            raw_output="\n\n".join(text_parts),
        )

    async def lookup_reputation(self, target: str, session: aiohttp.ClientSession) -> ReputationReport:
        """Analyze threat levels and security indicators."""
        target_type = self.detect_target_type(target)
        abuse_score = 0
        is_malicious = False
        malicious_votes = 0
        total_votes = 0
        threat_details: Dict[str, Any] = {}
        text_parts: List[str] = []

        # Run VirusTotal if configured
        if self.virustotal.is_configured():
            try:
                vt_data = await self.virustotal.query(target, session)
                res = vt_data.get("results", {})
                if res:
                    stats = self.virustotal._extract_stats(res.get("attributes", {}))
                    malicious_votes = stats["malicious"]
                    total_votes = sum(stats.values())
                    is_malicious = malicious_votes > 0
                    threat_details["virustotal"] = res
                    text_parts.append(self.virustotal.format_text(vt_data, target))
            except Exception as exc:
                logger.warning("VirusTotal lookup failed during reputation resolution: %s", exc)

        # Run AbuseIPDB if target is IP and configured
        if target_type == "ip" and self.abuseipdb.is_configured():
            try:
                ab_data = await self.abuseipdb.query(target, session)
                abuse_score = ab_data.get("abuseConfidenceScore", 0)
                threat_details["abuseipdb"] = ab_data
                text_parts.append(self.abuseipdb.format_text(ab_data, target))
                if abuse_score > 50:
                    is_malicious = True
            except Exception as exc:
                logger.warning("AbuseIPDB lookup failed during reputation resolution: %s", exc)

        if not text_parts:
            text_parts.append(f"[Reputation] Target: {target}\n(No reputation API backends configured.)")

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

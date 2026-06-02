# gatekeeperosint/providers/virustotal.py
"""VirusTotal provider implementation using purely asynchronous aiohttp requests."""

import asyncio
import logging
import re
from typing import Any, Dict, List

import aiohttp

from gatekeeperosint.config import Config
from gatekeeperosint.exceptions import ConfigurationError, ProviderError
from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class VirusTotalProvider(BaseProvider):
    """Integrates the VirusTotal v3 API for IP, domain, URL, and file hash analysis."""

    API_BASE = "https://www.virustotal.com/api/v3"
    IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
    HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
    URL_RE = re.compile(r"^https?://", re.IGNORECASE)

    def is_configured(self) -> bool:
        return bool(Config.VIRUSTOTAL_API_KEY)

    def _detect_input_type(self, target: str) -> str:
        target = target.strip()
        if self.IP_RE.match(target):
            return "ip"
        if self.HASH_RE.match(target):
            return "hash"
        if self.URL_RE.match(target):
            return "url"
        return "domain"

    def _build_headers(self) -> Dict[str, str]:
        if not Config.VIRUSTOTAL_API_KEY:
            raise ConfigurationError("VIRUSTOTAL_API_KEY environment variable is not configured.")
        return {"x-apikey": Config.VIRUSTOTAL_API_KEY}

    async def _api_get(self, session: aiohttp.ClientSession, endpoint: str) -> Dict[str, Any]:
        url = f"{self.API_BASE}{endpoint}"
        async with session.get(url, headers=self._build_headers()) as resp:
            if resp.status == 404:
                return {"data": {}}
            if resp.status >= 400:
                raise ProviderError(f"VirusTotal request failed with HTTP {resp.status}")
            return await resp.json()

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Query VirusTotal API.

        Parameters
        ----------
        target : str
            The target (IP, Domain, File Hash, or URL).
        session : aiohttp.ClientSession
            HTTP client session.
        """
        if not self.is_configured():
            raise ConfigurationError("VirusTotal is not configured.")

        target = target.strip()
        input_type = self._detect_input_type(target)

        if input_type == "ip":
            data = await self._api_get(session, f"/ip_addresses/{target}")
            return {"type": "ip", "target": target, "results": data.get("data", {})}
        elif input_type == "domain":
            data = await self._api_get(session, f"/domains/{target}")
            return {"type": "domain", "target": target, "results": data.get("data", {})}
        elif input_type == "hash":
            data = await self._api_get(session, f"/files/{target}")
            return {"type": "hash", "target": target, "results": data.get("data", {})}
        else:
            # Submit URL for analysis
            submit_url = f"{self.API_BASE}/urls"
            headers = self._build_headers()
            async with session.post(submit_url, headers=headers, data={"url": target}) as resp:
                if resp.status >= 400:
                    raise ProviderError(f"VirusTotal URL submission failed with HTTP {resp.status}")
                body = await resp.json()
                analysis_id = body.get("data", {}).get("id")

            if not analysis_id:
                raise ProviderError("VirusTotal did not return an analysis ID.")

            # Poll GET /analyses/{id}
            analysis_url = f"/analyses/{analysis_id}"
            poll_data = {}
            for _ in range(5):
                await asyncio.sleep(2)
                poll_data = await self._api_get(session, analysis_url)
                status = poll_data.get("data", {}).get("attributes", {}).get("status", "")
                if status == "completed":
                    break

            return {"type": "url", "target": target, "results": poll_data.get("data", {})}

    def _extract_stats(self, attrs: Dict[str, Any]) -> Dict[str, int]:
        stats = attrs.get("last_analysis_stats", attrs.get("stats", {}))
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
        }

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format VirusTotal JSON output into human-readable text."""
        target_type = data.get("type", "unknown")
        results = data.get("results", {})
        if not results:
            return f"[VirusTotal] No data found for target: {query_label}"

        attrs = results.get("attributes", {})
        stats = self._extract_stats(attrs)

        def append_stats_lines(lines: List[str]):
            lines.append(f"[VirusTotal] Malicious: {stats['malicious']}")
            lines.append(f"[VirusTotal] Suspicious: {stats['suspicious']}")
            lines.append(f"[VirusTotal] Harmless: {stats['harmless']}")
            lines.append(f"[VirusTotal] Undetected: {stats['undetected']}")
            if stats["malicious"] > 0:
                lines.append(f"⚠️  FLAGGED AS MALICIOUS by {stats['malicious']} engines")

        if target_type == "ip":
            lines = ["[VirusTotal] Type: ip", f"[VirusTotal] IP: {query_label}"]
            country = attrs.get("country", "")
            if country:
                lines.append(f"[VirusTotal] Country: {country}")
            asn = attrs.get("asn", "")
            as_owner = attrs.get("as_owner", "")
            if asn:
                lines.append(f"[VirusTotal] ASN: AS{asn} {as_owner}".rstrip())
            network = attrs.get("network", "")
            if network:
                lines.append(f"[VirusTotal] Network: {network}")
            append_stats_lines(lines)
            return "\n".join(lines)

        elif target_type == "domain":
            lines = ["[VirusTotal] Type: domain", f"[VirusTotal] Domain: {query_label}"]
            registrar = attrs.get("registrar", "")
            if registrar:
                lines.append(f"[VirusTotal] Registrar: {registrar}")
            creation = attrs.get("creation_date", "")
            if creation:
                lines.append(f"[VirusTotal] Created: {creation}")
            categories = attrs.get("categories", {})
            if categories:
                cat_vals = list(categories.values())[:3]
                lines.append(f"[VirusTotal] Categories: {', '.join(cat_vals)}")
            append_stats_lines(lines)
            return "\n".join(lines)

        elif target_type == "url":
            lines = ["[VirusTotal] Type: url", f"[VirusTotal] Final URL: {query_label}"]
            append_stats_lines(lines)
            return "\n".join(lines)

        else:
            lines = ["[VirusTotal] Type: file", f"[VirusTotal] Hash: {query_label}"]
            name = attrs.get("meaningful_name", "")
            if name:
                lines.append(f"[VirusTotal] Name: {name}")
            ftype = attrs.get("type_description", "")
            if ftype:
                lines.append(f"[VirusTotal] File Type: {ftype}")
            size = attrs.get("size", "")
            if size:
                lines.append(f"[VirusTotal] Size: {size} bytes")
            threat_label = attrs.get("popular_threat_classification", {}).get("suggested_threat_label", "")
            if threat_label:
                lines.append(f"[VirusTotal] Threat Label: {threat_label}")
            append_stats_lines(lines)
            return "\n".join(lines)

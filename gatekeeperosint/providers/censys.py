# gatekeeperosint/providers/censys.py
"""Censys provider implementation using direct HTTP requests to Censys Search v2 API."""

import base64
import logging
import re
from typing import Any, Dict

import aiohttp

from gatekeeperosint.config import Config
from gatekeeperosint.exceptions import ConfigurationError, ProviderError
from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class CensysProvider(BaseProvider):
    """Integrates the Censys Search v2 API for host (IP) and certificate (domain) queries."""

    API_BASE = "https://search.censys.io/api/v2"
    IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")

    def is_configured(self) -> bool:
        return bool(Config.CENSYS_API_ID and Config.CENSYS_SECRET)

    def _is_ip_address(self, target: str) -> bool:
        return bool(self.IP_RE.match(target.strip()))

    def _build_headers(self) -> Dict[str, str]:
        if not Config.CENSYS_API_ID or not Config.CENSYS_SECRET:
            raise ConfigurationError(
                "Censys API ID or Secret not configured. Set CENSYS_API_ID and CENSYS_SECRET."
            )
        auth_str = f"{Config.CENSYS_API_ID}:{Config.CENSYS_SECRET}"
        encoded = base64.b64encode(auth_str.encode("utf-8")).decode("utf-8")
        return {
            "Authorization": f"Basic {encoded}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Query Censys Search.

        Parameters
        ----------
        target : str
            The IP address or domain.
        session : aiohttp.ClientSession
            HTTP client session.
        kwargs : dict
            timeout_seconds : int, default 30
        """
        if not self.is_configured():
            raise ConfigurationError("Censys API keys not configured.")

        target = target.strip()
        headers = self._build_headers()

        if self._is_ip_address(target):
            # Query Host View API
            url = f"{self.API_BASE}/hosts/{target}"
            logger.info("Querying Censys Hosts API for: %s", target)
            async with session.get(url, headers=headers) as resp:
                if resp.status == 404:
                    return {"type": "ip", "target": target, "results": {}, "status": "not_found"}
                if resp.status >= 400:
                    raise ProviderError(f"Censys host query failed with HTTP {resp.status}")
                body = await resp.json()
                return {"type": "ip", "target": target, "results": body.get("result", {}), "status": "success"}
        else:
            # Query Certificate Search API
            url = f"{self.API_BASE}/certificates"
            params = {"q": f"parsed.names: {target}", "per_page": 20}
            logger.info("Querying Censys Certificates API for: %s", target)
            async with session.get(url, headers=headers, params=params) as resp:
                if resp.status == 404:
                    return {"type": "domain", "target": target, "results": [], "status": "not_found"}
                if resp.status >= 400:
                    raise ProviderError(f"Censys certificate query failed with HTTP {resp.status}")
                body = await resp.json()
                hits = body.get("result", {}).get("hits", [])
                return {"type": "domain", "target": target, "results": hits, "status": "success"}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format Censys JSON output into human-readable text."""
        status = data.get("status", "unknown")
        target_type = data.get("type", "unknown")
        results = data.get("results", {})

        if status == "unconfigured":
            if self._is_ip_address(query_label):
                return f"[Censys] IP: {query_label}\n(Censys API key not configured for port details.)"
            else:
                return f"[Censys] Domain: {query_label}\n(Censys API key not configured for certificate details.)"

        if status == "not_found":
            return f"[Censys] No data found for target: {query_label}"

        if target_type == "ip":
            lines = ["[Censys] Type: ip", f"[Censys] IP: {query_label}"]
            services = results.get("services", [])
            ports = sorted({str(s.get("port")) for s in services if s.get("port")})
            if ports:
                lines.append(f"[Censys] Open Ports: {', '.join(ports[:20])}")

            svc_names = []
            seen = set()
            for s in services:
                name = s.get("service_name", "")
                if name and name not in seen:
                    seen.add(name)
                    svc_names.append(name)
            if svc_names:
                lines.append(f"[Censys] Services: {', '.join(svc_names[:20])}")

            asn_data = results.get("autonomous_system", {})
            asn = asn_data.get("asn", "")
            asn_name = asn_data.get("name", "")
            if asn:
                lines.append(f"[Censys] ASN: AS{asn} {asn_name}".rstrip())

            location = results.get("location", {})
            country = location.get("country", "")
            if country:
                lines.append(f"[Censys] Country: {country}")

            last_updated = results.get("last_updated_at", "")
            if last_updated:
                lines.append(f"[Censys] Last Updated: {last_updated[:10]}")

            return "\n".join(lines)

        else:
            lines = [
                "[Censys] Type: domain",
                f"[Censys] Domain: {query_label}",
                f"[Censys] Certificates Found: {len(results)}",
            ]
            if not results:
                return "\n".join(lines)

            first = results[0]
            parsed = first.get("parsed", {})

            # Note: in Censys v2 cert search API structure, hit items contain names, issuer, etc.
            issuer_orgs = parsed.get("issuer", {}).get("organization", [])
            if isinstance(issuer_orgs, list) and issuer_orgs:
                lines.append(f"[Censys] Issuer: {issuer_orgs[0]}")
            elif isinstance(issuer_orgs, str) and issuer_orgs:
                lines.append(f"[Censys] Issuer: {issuer_orgs}")

            names = parsed.get("names", [])
            if names:
                lines.append(f"[Censys] SANs: {', '.join(names[:10])}")

            starts = []
            ends = []
            for r in results:
                val = r.get("parsed", {}).get("validity", {})
                if val.get("start"):
                    starts.append(val["start"])
                if val.get("end"):
                    ends.append(val["end"])

            if starts:
                lines.append(f"[Censys] First Seen: {min(starts)[:10]}")
            if ends:
                lines.append(f"[Censys] Last Seen: {max(ends)[:10]}")

            return "\n".join(lines)

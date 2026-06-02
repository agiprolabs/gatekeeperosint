# gatekeeperosint/providers/abuseipdb.py
"""AbuseIPDB provider implementation."""

import logging
import re
from typing import Any, Dict

import aiohttp

from gatekeeperosint.config import Config
from gatekeeperosint.exceptions import ConfigurationError, ProviderError
from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class AbuseIPDBProvider(BaseProvider):
    """Integrates the AbuseIPDB v2 API for IP reputation check."""

    API_URL = "https://api.abuseipdb.com/api/v2/check"
    MAX_AGE_IN_DAYS = 90
    ABUSE_SCORE_THRESHOLD = 50

    IP_RE = re.compile(
        r"^("
        r"(\d{1,3}\.){3}\d{1,3}"  # IPv4
        r"|"
        r"([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}"  # IPv6
        r")$"
    )

    def is_configured(self) -> bool:
        return bool(Config.ABUSEIPDB_API_KEY)

    def _is_valid_ip(self, ip: str) -> bool:
        return bool(self.IP_RE.match(ip.strip()))

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Query AbuseIPDB.

        Parameters
        ----------
        target : str
            The IP address to check.
        session : aiohttp.ClientSession
            HTTP client session.
        """
        if not self.is_configured():
            raise ConfigurationError("AbuseIPDB is not configured.")

        ip = target.strip()
        if not self._is_valid_ip(ip):
            raise ValueError(f"Invalid IP address format: {ip}")

        headers = {"Key": Config.ABUSEIPDB_API_KEY, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": str(self.MAX_AGE_IN_DAYS)}

        try:
            async with session.get(self.API_URL, headers=headers, params=params) as resp:
                if resp.status == 401:
                    raise ProviderError("AbuseIPDB: invalid API key.")
                if resp.status == 422:
                    raise ProviderError("AbuseIPDB: invalid IP address format.")
                if resp.status == 429:
                    raise ProviderError("AbuseIPDB: rate limit exceeded.")
                if resp.status != 200:
                    raise ProviderError(f"AbuseIPDB returned HTTP {resp.status}.")

                body = await resp.json()
                return body.get("data", {})
        except aiohttp.ClientError as exc:
            raise ProviderError(f"Network error querying AbuseIPDB: {exc}")

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format AbuseIPDB JSON output into human-readable text."""
        score = data.get("abuseConfidenceScore", 0)
        lines = [
            f"[AbuseIPDB] IP: {data.get('ipAddress', query_label)}",
            f"[AbuseIPDB] Abuse Confidence Score: {score}%",
            f"[AbuseIPDB] Total Reports: {data.get('totalReports', 0)}",
            f"[AbuseIPDB] Country: {data.get('countryCode', 'N/A')}",
            f"[AbuseIPDB] ISP: {data.get('isp', 'N/A')}",
            f"[AbuseIPDB] Domain: {data.get('domain', 'N/A')}",
            f"[AbuseIPDB] Last Reported: {data.get('lastReportedAt') or 'Never'}",
        ]
        if score > self.ABUSE_SCORE_THRESHOLD:
            lines.append("⚠️  HIGH ABUSE CONFIDENCE — flagged by AbuseIPDB")
        return "\n".join(lines)

# openosint/providers/haveibeenpwned.py
"""HaveIBeenPwned provider implementation for breach lookups."""

import logging
from typing import Any, Dict, List

import aiohttp

from openosint.config import Config
from openosint.exceptions import ConfigurationError, ProviderError
from openosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class HaveIBeenPwnedProvider(BaseProvider):
    """Integrates the HaveIBeenPwned v3 API for breach lookups."""

    API_URL = "https://haveibeenpwned.com/api/v3/breachedaccount"

    def is_configured(self) -> bool:
        return bool(Config.HIBP_API_KEY)

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> List[Dict[str, Any]]:
        """Query HaveIBeenPwned for email breaches.

        Parameters
        ----------
        target : str
            The email address to check.
        session : aiohttp.ClientSession
            HTTP client session.
        """
        if not self.is_configured():
            raise ConfigurationError("HaveIBeenPwned is not configured.")

        email = target.strip().lower()
        url = f"{self.API_URL}/{email}"
        headers = {
            "hibp-api-key": Config.HIBP_API_KEY,
            "user-agent": "OpenOSINT",
            "Accept": "application/json",
        }

        try:
            async with session.get(url, headers=headers, params={"truncateResponse": "false"}) as resp:
                if resp.status == 404:
                    return []  # No breaches found
                if resp.status == 401:
                    raise ProviderError("HaveIBeenPwned: invalid API key.")
                if resp.status == 429:
                    raise ProviderError("HaveIBeenPwned: rate limit exceeded.")
                if resp.status != 200:
                    raise ProviderError(f"HaveIBeenPwned returned HTTP {resp.status}.")

                body = await resp.json()
                if isinstance(body, list):
                    return body
                return []
        except aiohttp.ClientError as exc:
            raise ProviderError(f"Network error querying HaveIBeenPwned: {exc}")

    def format_text(self, breaches: List[Dict[str, Any]], query_label: str) -> str:
        """Format HaveIBeenPwned JSON output into human-readable text."""
        lines = [
            f"[HaveIBeenPwned] Email: {query_label}",
            f"[HaveIBeenPwned] Breach Count: {len(breaches)}",
        ]
        if not breaches:
            lines.append("[HaveIBeenPwned] No breaches found.")
            return "\n".join(lines)

        lines.append("\n[HaveIBeenPwned] Breaches found:")
        for b in breaches:
            name = b.get("Name", "Unknown")
            domain = b.get("Domain", "")
            date = b.get("BreachDate", "")
            data_classes = ", ".join(b.get("DataClasses", []))
            lines.append(f"  • {name} ({domain}) - Date: {date}")
            lines.append(f"    Exposed Data: {data_classes}")

        return "\n".join(lines)

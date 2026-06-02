# gatekeeperosint/providers/crtsh.py
"""Public crt.sh Certificate Transparency logs scraper provider."""

import logging
from typing import Any, Dict, List, Set
import aiohttp

from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class CrtShProvider(BaseProvider):
    """Scrapes public crt.sh Certificate Transparency logs to find subdomains."""

    API_URL = "https://crt.sh/"

    def is_configured(self) -> bool:
        # Public API, no key required
        return True

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> List[str]:
        """Query crt.sh for subdomains of the target domain.

        Parameters
        ----------
        target : str
            The base domain name (e.g., example.com)
        session : aiohttp.ClientSession
            HTTP client session.
        """
        domain = target.strip().lower()
        params = {"q": f"%.{domain}", "output": "json"}

        try:
            logger.info("Querying crt.sh CT logs for domain: %s", domain)
            async with session.get(self.API_URL, params=params, timeout=15) as resp:
                if resp.status != 200:
                    logger.warning("crt.sh returned HTTP status %d", resp.status)
                    return []
                
                try:
                    data = await resp.json()
                except Exception:
                    # Sometimes crt.sh returns malformed JSON or plain text if overloaded
                    return []

                if not isinstance(data, list):
                    return []

                subdomains: Set[str] = set()
                for entry in data:
                    # common_name can contain subdomains
                    c_name = entry.get("common_name", "").strip().lower()
                    if c_name and c_name.endswith(domain) and not c_name.startswith("*"):
                        subdomains.add(c_name)

                    # name_value can contain multiple domains separated by newline
                    n_value = entry.get("name_value", "")
                    for name in n_value.split("\n"):
                        name_clean = name.strip().lower()
                        if name_clean and name_clean.endswith(domain) and not name_clean.startswith("*"):
                            subdomains.add(name_clean)

                return sorted(list(subdomains))

        except Exception as exc:
            logger.warning("Failed to query crt.sh for %s: %s", domain, exc)
            return []

    def format_text(self, data: Any, query_label: str) -> str:
        """Format crt.sh subdomains list to human-readable output."""
        if isinstance(data, dict) and data.get("status") == "unconfigured":
            return f"[crt.sh] API key or provider not configured. Skipping CT log query for '{query_label}'."
            
        if not data:
            return f"[crt.sh] No subdomains discovered in public CT logs for: {query_label}"
        
        lines = [
            f"[crt.sh] Discovered {len(data)} subdomains in public logs for {query_label}:",
        ]
        for sub in data[:30]:  # Limit output in text block to first 30 subdomains
            lines.append(f"  • {sub}")
        if len(data) > 30:
            lines.append(f"  ... and {len(data) - 30} more subdomains (check JSON output for full list).")
        return "\n".join(lines)

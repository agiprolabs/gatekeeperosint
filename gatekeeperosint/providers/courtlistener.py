# gatekeeperosint/providers/courtlistener.py
"""CourtListener API provider for court records, opinions, and judges."""

import logging
import asyncio
from typing import Any, Dict, List, Optional
import aiohttp

from gatekeeperosint.config import Config
from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class CourtListenerProvider(BaseProvider):
    """Wraps CourtListener REST API v4 to search judicial opinions, dockets, and judges."""

    BASE_URL = "https://www.courtlistener.com/api/rest/v4"

    def is_configured(self) -> bool:
        return bool(Config.COURTLISTENER_API_KEY)

    async def _safe_get(self, session: aiohttp.ClientSession, url: str, params: Dict[str, Any], headers: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """Perform request with exponential backoff on HTTP 429 rate limit."""
        backoff = 2.0
        max_attempts = 5
        for attempt in range(max_attempts):
            try:
                async with session.get(url, params=params, headers=headers, timeout=10) as resp:
                    if resp.status == 200:
                        return await resp.json()
                    elif resp.status == 429:
                        logger.warning(
                            "CourtListener rate limited (429) on attempt %d/%d. Waiting %.1fs...",
                            attempt + 1, max_attempts, backoff
                        )
                        await asyncio.sleep(backoff)
                        backoff *= 2.0
                    else:
                        logger.warning("CourtListener request returned unexpected status %d", resp.status)
                        return None
            except Exception as exc:
                logger.warning("CourtListener exception on attempt %d: %s", attempt + 1, exc)
                if attempt == max_attempts - 1:
                    raise
                await asyncio.sleep(backoff)
                backoff *= 2.0
        return None

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Query CourtListener for opinions, dockets, and judges.

        Parameters
        ----------
        target : str
            The query term (e.g., entity name, judge name, case topic).
        session : aiohttp.ClientSession
            Shared client session.
        """
        if not self.is_configured():
            logger.warning("CourtListener API key is not set. Returning empty search results.")
            return {"status": "unconfigured", "results": []}

        headers = {"Authorization": f"Token {Config.COURTLISTENER_API_KEY}"}
        results = []

        try:
            url_search = f"{self.BASE_URL}/search/"

            # 1. Search opinions (type=o)
            params_opinions = {"q": target, "type": "o"}
            data_opinions = await self._safe_get(session, url_search, params_opinions, headers)
            if data_opinions:
                opinions = data_opinions.get("results", [])
                for item in opinions[:5]:
                    results.append({
                        "category": "opinion",
                        "title": item.get("caseName", "Unknown Opinion"),
                        "url": item.get("absolute_url", ""),
                        "description": item.get("snippet", ""),
                        "court": item.get("court", ""),
                        "date_filed": item.get("dateFiled", ""),
                    })

            # 2. Search dockets (type=r for RECAP dockets)
            params_dockets = {"q": target, "type": "r"}
            data_dockets = await self._safe_get(session, url_search, params_dockets, headers)
            if data_dockets:
                dockets = data_dockets.get("results", [])
                for item in dockets[:5]:
                    results.append({
                        "category": "docket",
                        "title": item.get("caseName", "Unknown Docket"),
                        "url": item.get("docket_absolute_url") or item.get("absolute_url", ""),
                        "description": item.get("snippet", ""),
                        "court": item.get("court", ""),
                        "date_filed": item.get("dateFiled", ""),
                    })

            # 3. Search judges (type=p for people/judges)
            params_judges = {"q": target, "type": "p"}
            data_judges = await self._safe_get(session, url_search, params_judges, headers)
            if data_judges:
                judges = data_judges.get("results", [])
                for item in judges[:5]:
                    results.append({
                        "category": "judge",
                        "name": item.get("name", "Unknown Judge"),
                        "url": item.get("absolute_url", ""),
                        "description": item.get("snippet", ""),
                    })

            return {"status": "success", "results": results}

        except Exception as exc:
            logger.error("Failed to query CourtListener for '%s': %s", target, exc)
            return {"status": "error", "error": str(exc), "results": []}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format results to human-readable output."""
        if data.get("status") == "unconfigured":
            return f"[CourtListener] API key not configured. Skipping court record check for '{query_label}'."

        results = data.get("results", [])
        if not results:
            return f"[CourtListener] No court opinions, dockets, or judges found matching: {query_label}"

        lines = [f"[CourtListener] Discovered {len(results)} court records for {query_label}:"]
        for r in results:
            cat = r.get("category", "").upper()
            if cat == "JUDGE":
                lines.append(f"  • [JUDGE] Name: {r.get('name')} | URL: https://www.courtlistener.com{r.get('url')}")
            else:
                lines.append(
                    f"  • [{cat}] Title: {r.get('title')} | Court: {r.get('court')} | "
                    f"Filed: {r.get('date_filed')} | URL: https://www.courtlistener.com{r.get('url')}"
                )
        return "\n".join(lines)

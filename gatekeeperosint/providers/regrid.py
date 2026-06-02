# gatekeeperosint/providers/regrid.py
"""Regrid API provider for parcel boundaries and property ownership."""

import logging
from typing import Any, Dict, List, Optional
import aiohttp

from gatekeeperosint.config import Config
from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class RegridProvider(BaseProvider):
    """Integrates Regrid Parcel API to lookup property parcels, owner names, and boundaries."""

    BASE_URL = "https://api.regrid.com/api/v2"

    def is_configured(self) -> bool:
        return bool(Config.REGRID_API_KEY)

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Query Regrid for property parcel metadata.

        Parameters
        ----------
        target : str
            The physical address or APN/Parcel ID to look up.
        session : aiohttp.ClientSession
            HTTP client session.
        """
        if not self.is_configured():
            logger.warning("Regrid API key is not configured. Skipping parcel query.")
            return {"status": "unconfigured", "results": []}

        # Search query parameters
        params = {
            "q": target,
            "token": Config.REGRID_API_KEY,
        }

        result = {"status": "success", "results": []}

        try:
            # We use the search typeahead or general search endpoint
            search_url = f"{self.BASE_URL}/search"
            logger.info("Querying Regrid for address: %s", target)
            async with session.get(search_url, params=params, timeout=10) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    results_list = data.get("results", [])
                    for item in results_list[:5]:
                        properties = item.get("properties", {})
                        result["results"].append({
                            "parcel_id": item.get("id") or properties.get("parcel_id"),
                            "address": properties.get("address"),
                            "owner": properties.get("owner"),
                            "acres": properties.get("ll_gisacre"),
                            "land_use": properties.get("lbcs_activity_desc"),
                            "zoning": properties.get("zoning"),
                            "longitude": item.get("centroid", {}).get("lon"),
                            "latitude": item.get("centroid", {}).get("lat")
                        })
                else:
                    logger.warning("Regrid API returned HTTP status %d", resp.status)
                    result["status"] = "error"
                    result["error"] = f"Regrid API returned status {resp.status}"

            return result

        except Exception as exc:
            logger.error("Failed to query Regrid for '%s': %s", target, exc)
            return {"status": "error", "error": str(exc), "results": []}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format Regrid parcel results to human-readable output."""
        if data.get("status") == "unconfigured":
            return f"[Regrid] API key not configured. Skipping property parcel lookup for '{query_label}'."

        results = data.get("results", [])
        if not results:
            return f"[Regrid] No property parcels found matching: {query_label}"

        lines = [
            f"[Regrid] Discovered {len(results)} parcel records for {query_label}:",
            "  🚨 NOTICE: Property records containing owner names are FCRA-regulated. Gating apply."
        ]
        for r in results:
            lines.append(
                f"  • Address: {r.get('address')} | Owner: {r.get('owner') or 'N/A'} | "
                f"APN/Parcel ID: {r.get('parcel_id')} | Acres: {r.get('acres') or 'N/A'} | "
                f"Land Use: {r.get('land_use') or 'N/A'} | Zoning: {r.get('zoning') or 'N/A'}"
            )
        return "\n".join(lines)

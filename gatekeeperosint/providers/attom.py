# gatekeeperosint/providers/attom.py
"""ATTOM API provider for property profiles, deeds, and sales history."""

import logging
from typing import Any, Dict, List, Optional
import aiohttp

from gatekeeperosint.config import Config
from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class AttomProvider(BaseProvider):
    """Integrates ATTOM Property API to lookup property deeds, ownership, and sales history."""

    BASE_URL = "https://api.gateway.attomdata.com/propertyapi/v1.0.0"

    def is_configured(self) -> bool:
        return bool(Config.ATTOM_API_KEY)

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Query ATTOM for property basic profile details.

        Parameters
        ----------
        target : str
            Physical address (e.g. '123 Main St, Springfield, OR') or zip code.
        session : aiohttp.ClientSession
            HTTP client session.
        """
        if not self.is_configured():
            logger.warning("ATTOM API key is not configured. Skipping property query.")
            return {"status": "unconfigured", "results": []}

        headers = {
            "apikey": Config.ATTOM_API_KEY,
            "Accept": "application/json"
        }

        # Try to resolve by address basicprofile
        params = {"address": target}
        result = {"status": "success", "results": []}

        try:
            url = f"{self.BASE_URL}/property/basicprofile"
            logger.info("Querying ATTOM Basic Profile for address: %s", target)
            async with session.get(url, params=params, headers=headers, timeout=10) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    properties = data.get("property", [])
                    for p in properties:
                        identifier = p.get("identifier", {})
                        ob = p.get("assessment", {}).get("owner", {})
                        addr = p.get("address", {})
                        
                        owner_name = ob.get("ownerName1") or ob.get("ownerName2") or "Unknown Owner"
                        full_address = addr.get("oneLineAddress") or f"{addr.get('line1', '')}, {addr.get('locality', '')}, {addr.get('countrySubd', '')}"

                        result["results"].append({
                            "attom_id": identifier.get("attomId"),
                            "fips": identifier.get("fips"),
                            "apn": identifier.get("apn"),
                            "address": full_address,
                            "owner": owner_name,
                            "year_built": p.get("summary", {}).get("yearbuilt"),
                            "property_type": p.get("summary", {}).get("propclass"),
                        })
                else:
                    logger.warning("ATTOM API basicprofile returned HTTP status %d", resp.status)
                    # Try fallback detail route if basicprofile didn't succeed
                    fallback_url = f"{self.BASE_URL}/property/detail"
                    logger.info("Querying ATTOM Detail fallback for address: %s", target)
                    async with session.get(fallback_url, params=params, headers=headers, timeout=10) as fb_resp:
                        if fb_resp.status == 200:
                            data = await fb_resp.json()
                            properties = data.get("property", [])
                            for p in properties:
                                identifier = p.get("identifier", {})
                                ob = p.get("assessment", {}).get("owner", {})
                                addr = p.get("address", {})
                                result["results"].append({
                                    "attom_id": identifier.get("attomId"),
                                    "fips": identifier.get("fips"),
                                    "apn": identifier.get("apn"),
                                    "address": addr.get("oneLineAddress") or f"{addr.get('line1', '')}, {addr.get('locality', '')}",
                                    "owner": ob.get("ownerName1") or "Unknown Owner",
                                    "year_built": p.get("summary", {}).get("yearbuilt"),
                                    "property_type": p.get("summary", {}).get("propclass"),
                                })
                        else:
                            logger.warning("ATTOM API detail returned HTTP status %d", fb_resp.status)
                            result["status"] = "error"
                            result["error"] = f"ATTOM API basicprofile status {resp.status}, detail status {fb_resp.status}"

            return result

        except Exception as exc:
            logger.error("Failed to query ATTOM for '%s': %s", target, exc)
            return {"status": "error", "error": str(exc), "results": []}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format ATTOM property results to human-readable output."""
        if data.get("status") == "unconfigured":
            return f"[ATTOM] API key not configured. Skipping property deed registry lookup for '{query_label}'."

        results = data.get("results", [])
        if not results:
            return f"[ATTOM] No property registry details found matching: {query_label}"

        lines = [
            f"[ATTOM] Discovered {len(results)} property records for {query_label}:",
            "  🚨 NOTICE: Property records containing owner names are FCRA-regulated. Gating apply."
        ]
        for r in results:
            lines.append(
                f"  • Address: {r.get('address')} | Owner: {r.get('owner')} | APN: {r.get('apn')} | "
                f"Type: {r.get('property_type')} | Built: {r.get('year_built') or 'N/A'} (Attom ID: {r.get('attom_id')})"
            )
        return "\n".join(lines)

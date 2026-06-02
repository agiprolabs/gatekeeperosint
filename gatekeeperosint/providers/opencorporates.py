# gatekeeperosint/providers/opencorporates.py
"""OpenCorporates API provider for global business registry details."""

import logging
from typing import Any, Dict, List, Optional
import aiohttp

from gatekeeperosint.config import Config
from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class OpenCorporatesProvider(BaseProvider):
    """Integrates OpenCorporates REST API v0.4 to search corporate entity registrations globally."""

    BASE_URL = "https://api.opencorporates.com/v0.4"

    def is_configured(self) -> bool:
        return bool(Config.OPENCORPORATES_API_KEY)

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Search companies matching a target name or registration ID.

        Parameters
        ----------
        target : str
            The company name or corporate registration identifier.
        session : aiohttp.ClientSession
            HTTP client session.
        """
        if not self.is_configured():
            logger.warning("OpenCorporates API key is not configured. Skipping registry search.")
            return {"status": "unconfigured", "results": []}

        # Search query parameters
        params = {
            "q": target,
            "api_token": Config.OPENCORPORATES_API_KEY,
        }

        result = {"status": "success", "results": []}

        try:
            search_url = f"{self.BASE_URL}/companies/search"
            logger.info("Querying OpenCorporates for company name: %s", target)
            async with session.get(search_url, params=params, timeout=10) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    companies = data.get("results", {}).get("companies", [])
                    
                    # Fetch detailed officer info for the top 3 company results to minimize API consumption
                    for item in companies[:3]:
                        company = item.get("company", {})
                        name = company.get("name")
                        company_number = company.get("company_number")
                        jurisdiction_code = company.get("jurisdiction_code")
                        
                        comp_info = {
                            "name": name,
                            "company_number": company_number,
                            "jurisdiction_code": jurisdiction_code,
                            "incorporation_date": company.get("incorporation_date"),
                            "dissolution_date": company.get("dissolution_date"),
                            "current_status": company.get("current_status"),
                            "registered_address": company.get("registered_address_in_full"),
                            "opencorporates_url": company.get("opencorporates_url"),
                            "officers": []
                        }

                        # Fetch officers for this specific company
                        officers_url = f"{self.BASE_URL}/companies/{jurisdiction_code}/{company_number}/officers"
                        try:
                            async with session.get(officers_url, params={"api_token": Config.OPENCORPORATES_API_KEY}, timeout=5) as off_resp:
                                if off_resp.status == 200:
                                    off_data = await off_resp.json()
                                    officers_list = off_data.get("results", {}).get("officers", [])
                                    for o_item in officers_list:
                                        officer = o_item.get("officer", {})
                                        comp_info["officers"].append({
                                            "name": officer.get("name"),
                                            "role": officer.get("position"),
                                            "start_date": officer.get("start_date"),
                                            "end_date": officer.get("end_date")
                                        })
                        except Exception as off_exc:
                            logger.warning("Failed to fetch officers for company %s: %s", company_number, off_exc)

                        result["results"].append(comp_info)
                else:
                    logger.warning("OpenCorporates returned HTTP status %d", resp.status)
                    result["status"] = "error"
                    result["error"] = f"OpenCorporates API returned status {resp.status}"

            return result

        except Exception as exc:
            logger.error("Failed to query OpenCorporates for '%s': %s", target, exc)
            return {"status": "error", "error": str(exc), "results": []}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format OpenCorporates results to human-readable output."""
        if data.get("status") == "unconfigured":
            return f"[OpenCorporates] API key not configured. Skipping business registry query for '{query_label}'."

        results = data.get("results", [])
        if not results:
            return f"[OpenCorporates] No registered companies found matching: {query_label}"

        lines = [f"[OpenCorporates] Discovered {len(results)} business registry matches for {query_label}:"]
        for c in results:
            lines.append(
                f"  • Company: {c.get('name')} | Number: {c.get('company_number')} | "
                f"Jurisdiction: {c.get('jurisdiction_code')} | Status: {c.get('current_status')} | "
                f"Address: {c.get('registered_address')} | URL: {c.get('opencorporates_url')}"
            )
            officers = c.get("officers", [])
            if officers:
                lines.append("    Officers/Principals:")
                for o in officers:
                    lines.append(f"      - {o.get('name')} ({o.get('role')})")
        return "\n".join(lines)

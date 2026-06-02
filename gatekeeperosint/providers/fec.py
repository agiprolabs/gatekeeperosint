# gatekeeperosint/providers/fec.py
"""FEC (Federal Election Commission) campaign finance API provider."""

import logging
from typing import Any, Dict
import aiohttp

from gatekeeperosint.config import Config
from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class FECProvider(BaseProvider):
    """Integrates Federal Election Commission (FEC) API for political contribution search."""

    BASE_URL = "https://api.open.fec.gov/v1"

    def is_configured(self) -> bool:
        # Defaults to DEMO_KEY, so it is always configured
        return bool(Config.FEC_API_KEY)

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Search contributions matching a contributor name.

        Parameters
        ----------
        target : str
            The contributor name to search (e.g. 'Akiyama Alan Kent').
        session : aiohttp.ClientSession
            HTTP client session.
        """
        if not self.is_configured():
            return {"status": "unconfigured", "results": []}

        params = {
            "api_key": Config.FEC_API_KEY,
            "contributor_name": target,
            "sort": "-contribution_receipt_date",
            "per_page": 10,
        }

        result = {"status": "success", "results": []}

        try:
            url = f"{self.BASE_URL}/schedules/schedule_a/"
            logger.info("Querying FEC API for contributor: %s", target)
            async with session.get(url, params=params, timeout=12) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    raw_results = data.get("results", [])
                    
                    for item in raw_results:
                        contrib = {
                            "name": item.get("contributor_name"),
                            "city": item.get("contributor_city"),
                            "state": item.get("contributor_state"),
                            "zip": item.get("contributor_zip"),
                            "employer": item.get("contributor_employer"),
                            "occupation": item.get("contributor_occupation"),
                            "committee_id": item.get("committee_id"),
                            "committee_name": item.get("committee_name"),
                            "amount": item.get("contribution_receipt_amount"),
                            "date": item.get("contribution_receipt_date"),
                        }
                        result["results"].append(contrib)
                else:
                    logger.warning("FEC API returned HTTP status %d", resp.status)
                    result["status"] = "error"
                    result["error"] = f"FEC API returned status {resp.status}"
            return result
        except Exception as exc:
            logger.error("Failed to query FEC for '%s': %s", target, exc)
            return {"status": "error", "error": str(exc), "results": []}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format FEC results to human-readable output."""
        if data.get("status") == "unconfigured":
            return f"[FEC] API key not configured. Skipping campaign finance query for '{query_label}'."

        results = data.get("results", [])
        if not results:
            return f"[FEC] No campaign contributions found matching: {query_label}"

        lines = [f"[FEC] Discovered {len(results)} campaign contributions for {query_label}:"]
        for r in results:
            lines.append(
                f"  • Date: {r.get('date')} | Amount: ${r.get('amount')} | Recipient: {r.get('committee_name')} ({r.get('committee_id')}) | "
                f"Contributor: {r.get('name')} | Employer: {r.get('employer')} ({r.get('occupation')}) | "
                f"Location: {r.get('city')}, {r.get('state')} {r.get('zip')}"
            )
        return "\n".join(lines)

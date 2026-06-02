# gatekeeperosint/providers/gleif.py
"""GLEIF API provider for Legal Entity Identifier records and parent/child relationships."""

import logging
import re
from typing import Any, Dict, List, Optional
import aiohttp

from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class GleifProvider(BaseProvider):
    """Integrates the Global Legal Entity Identifier Foundation (GLEIF) open API to resolve corporate identifiers."""

    BASE_URL = "https://api.gleif.org/api/v1"
    # LEIs are exactly 20 characters alphanumeric
    LEI_RE = re.compile(r"^[0-9A-Z]{20}$")

    def is_configured(self) -> bool:
        # Open API, no key required
        return True

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Query GLEIF for LEI records and relations.

        Parameters
        ----------
        target : str
            Legal name or 20-character LEI identifier.
        session : aiohttp.ClientSession
            HTTP client session.
        """
        target_clean = target.strip()
        result = {"status": "success", "records": []}

        try:
            if self.LEI_RE.match(target_clean):
                url = f"{self.BASE_URL}/lei-records/{target_clean}"
                logger.info("Querying GLEIF by LEI ID: %s", target_clean)
                async with session.get(url, timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        records = [data.get("data")] if data.get("data") else []
                    else:
                        logger.warning("GLEIF record fetch returned status %d", resp.status)
                        records = []
            else:
                url = f"{self.BASE_URL}/lei-records"
                params = {"filter[entity.legalName]": target_clean}
                logger.info("Querying GLEIF by Legal Name: %s", target_clean)
                async with session.get(url, params=params, timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        records = data.get("data", [])
                    else:
                        logger.warning("GLEIF search returned status %d", resp.status)
                        records = []

            for record in records[:5]:
                attributes = record.get("attributes", {})
                entity = attributes.get("entity", {})
                relationships_node = record.get("relationships", {})

                direct_parent_id = relationships_node.get("direct-parent", {}).get("data", {}).get("id") if relationships_node else None
                ultimate_parent_id = relationships_node.get("ultimate-parent", {}).get("data", {}).get("id") if relationships_node else None

                result["records"].append({
                    "lei": record.get("id"),
                    "legal_name": entity.get("legalName", {}).get("name"),
                    "jurisdiction": entity.get("jurisdiction"),
                    "legal_form": entity.get("legalForm", {}).get("entityLegalFormCode"),
                    "status": entity.get("status"),
                    "registered_address": entity.get("legalAddress", {}).get("addressLines", []),
                    "city": entity.get("legalAddress", {}).get("city"),
                    "country": entity.get("legalAddress", {}).get("country"),
                    "direct_parent": direct_parent_id,
                    "ultimate_parent": ultimate_parent_id,
                })

            return result

        except Exception as exc:
            logger.error("Failed to query GLEIF for '%s': %s", target, exc)
            return {"status": "error", "error": str(exc), "records": []}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format GLEIF records to human-readable output."""
        if data.get("status") == "error":
            return f"[GLEIF] Error querying registry for '{query_label}': {data.get('error')}"

        records = data.get("records", [])
        if not records:
            return f"[GLEIF] No Legal Entity Identifier (LEI) records found for: {query_label}"

        lines = [f"[GLEIF] Discovered {len(records)} Legal Entity Identifier matches for {query_label}:"]
        for r in records:
            addr = ", ".join(r.get("registered_address", [])) or "N/A"
            lines.append(
                f"  • Entity: {r.get('legal_name')} | LEI: {r.get('lei')} | "
                f"Jurisdiction: {r.get('jurisdiction')} | Country: {r.get('country')} | "
                f"Address: {addr}, {r.get('city')} | Status: {r.get('status')}"
            )
            if r.get("direct_parent"):
                lines.append(f"    - Direct Parent LEI: {r.get('direct_parent')}")
            if r.get("ultimate_parent"):
                lines.append(f"    - Ultimate Parent LEI: {r.get('ultimate_parent')}")
        return "\n".join(lines)

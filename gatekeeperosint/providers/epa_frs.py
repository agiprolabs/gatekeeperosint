# gatekeeperosint/providers/epa_frs.py
"""EPA Facility Registry Service (FRS) and RCRAInfo database provider."""

import logging
import re
import urllib.parse
from typing import Any, Dict, List
import aiohttp

from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class EpaFrsProvider(BaseProvider):
    """Queries the EPA Envirofacts Facility Registry Service (FRS) database for RCRA-regulated facilities."""

    def is_configured(self) -> bool:
        # Public API, no keys required
        return True

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> List[Dict[str, Any]]:
        """Query Envirofacts FRS_FACILITY_SITE table for regulated facilities.

        Parameters
        ----------
        target : str
            ZIP code, City/State, Company Name, or Street Address.
        session : aiohttp.ClientSession
            HTTP client session.
        """
        target_clean = target.strip()
        if not target_clean:
            return []

        # Construct Envirofacts efservice URL
        base_url = "https://enviro.epa.gov/enviro/efservice/FRS_FACILITY_SITE"
        
        # 1. 5-digit ZIP code check
        if re.match(r"^\d{5}$", target_clean):
            url = f"{base_url}/ZIP_CODE/{target_clean}/rows/1:20/JSON"
        # 2. City, State combination check (e.g. "Juneau, AK")
        elif "," in target_clean:
            parts = [p.strip() for p in target_clean.split(",")]
            if len(parts) >= 2:
                city = parts[0].upper()
                state = parts[1].upper()
                if len(state) == 2 and re.match(r"^[A-Z]{2}$", state):
                    encoded_city = urllib.parse.quote(city)
                    url = f"{base_url}/CITY_NAME/{encoded_city}/STATE_ABBR/{state}/rows/1:20/JSON"
                else:
                    encoded_target = urllib.parse.quote(target_clean.upper())
                    url = f"{base_url}/LOCATION_ADDRESS/CONTAINING/{encoded_target}/rows/1:20/JSON"
            else:
                encoded_target = urllib.parse.quote(target_clean.upper())
                url = f"{base_url}/LOCATION_ADDRESS/CONTAINING/{encoded_target}/rows/1:20/JSON"
        # 3. Address vs Company Name check
        else:
            is_address = any(term in target_clean.lower() for term in [" st", " ave", " rd", " dr", " blvd", " lane", " ct", " court", " way", " loop"])
            encoded_target = urllib.parse.quote(target_clean.upper())
            if is_address:
                url = f"{base_url}/LOCATION_ADDRESS/CONTAINING/{encoded_target}/rows/1:20/JSON"
            else:
                url = f"{base_url}/PRIMARY_NAME/CONTAINING/{encoded_target}/rows/1:20/JSON"

        try:
            logger.info("Querying EPA Envirofacts FRS: %s", url)
            async with session.get(url, timeout=15) as resp:
                if resp.status != 200:
                    logger.warning("EPA FRS API returned HTTP status %d", resp.status)
                    return []
                
                try:
                    data = await resp.json()
                except Exception:
                    return []

                if isinstance(data, dict) and "error" in data:
                    logger.warning("EPA FRS API returned error: %s", data["error"])
                    return []

                if not isinstance(data, list):
                    return []

                return data

        except Exception as exc:
            logger.warning("Failed to query EPA FRS for %s: %s", target, exc)
            return []

    def format_text(self, data: Any, query_label: str) -> str:
        """Format FRS records to human-readable output."""
        if isinstance(data, dict) and data.get("status") == "unconfigured":
            return f"[EPA FRS] API key not configured. Skipping facilities query for '{query_label}'."
            
        if not data:
            return f"[EPA FRS] No RCRA or regulated facilities discovered for: {query_label}"

        lines = [
            f"[EPA FRS] Discovered {len(data)} regulated facilities/RCRA sites for '{query_label}':",
        ]
        for r in data[:10]:
            name = r.get("primary_name", "Unknown Facility")
            reg_id = r.get("registry_id", "N/A")
            address = r.get("std_full_address") or r.get("location_address") or "N/A"
            reason = r.get("review_reason") or "N/A"
            lines.append(f"  • {name} | FRS Registry ID: {reg_id} | Address: {address} | Info: {reason}")
            
        if len(data) > 10:
            lines.append(f"  ... and {len(data) - 10} more facilities (check JSON for complete list).")
        return "\n".join(lines)

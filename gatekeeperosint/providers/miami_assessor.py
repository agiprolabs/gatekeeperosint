import logging
import re
from typing import Any, Dict

import aiohttp

from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class MiamiAssessorProvider(BaseProvider):
    """Direct ArcGIS REST connector for Miami-Dade County, FL Property Database."""

    QUERY_URL = "https://gisweb.miamidade.gov/arcgis/rest/services/MD_LandInformation/MapServer/26/query"

    def is_configured(self) -> bool:
        return True

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Query Miami-Dade property data via the ArcGIS REST API.

        Parameters
        ----------
        target : str
            Owner name, address, or folio number.
        session : aiohttp.ClientSession
            HTTP client session.
        """
        if not self.is_configured():
            return {"status": "unconfigured", "results": []}

        target = target.strip()
        
        # 1. Determine query type and construct where clause
        # Folio is typically a 13-digit number
        digits_only = re.sub(r"\D", "", target)
        if len(digits_only) == 13 and target.isdigit():
            where = f"FOLIO = '{target}'"
        # Address starts with numbers
        elif re.match(r"^\s*\d+", target):
            # Clean address to remove common trailing details like "Miami", "FL", zip codes
            addr_words = [w for w in re.split(r"[\s,]+", target) if w]
            ignored = {"miami", "fl", "florida", "dade", "st", "street", "ave", "avenue", "rd", "road", "ln", "lane"}
            clean_words = []
            for w in addr_words:
                if w.lower() in ignored or (w.isdigit() and len(w) == 5):
                    continue
                # Strip ordinal suffix (e.g. 10th -> 10)
                w_clean = re.sub(r"(?<=\d)(st|nd|rd|th)$", "", w, flags=re.IGNORECASE)
                clean_words.append(w_clean)
            
            clean_addr = " ".join(clean_words) if clean_words else target
            # Match number and street
            where = f"UPPER(TRUE_SITE_ADDR) LIKE '%{clean_addr.upper()}%'"
        else:
            # Owner search
            where = f"UPPER(TRUE_OWNER1) LIKE '%{target.upper()}%'"

        params = {
            "where": where,
            "outFields": "FOLIO,TRUE_OWNER1,TRUE_SITE_ADDR,TRUE_SITE_CITY,TRUE_SITE_ZIP_CODE,TRUE_MAILING_ADDR1",
            "returnGeometry": "false",
            "f": "json",
            "resultRecordCount": "20"
        }

        logger.info("Querying Miami-Dade ArcGIS MapServer with: %s", where)
        try:
            async with session.get(self.QUERY_URL, params=params, timeout=15) as resp:
                if resp.status != 200:
                    logger.warning("Miami-Dade GIS query returned status %d", resp.status)
                    return {"status": "success", "results": []}

                data = await resp.json()
                features = data.get("features", [])
                
                results = []
                for f in features:
                    attrs = f.get("attributes", {})
                    # Standardize fields to match other property search results
                    city = attrs.get("TRUE_SITE_CITY", "").strip()
                    zip_code = attrs.get("TRUE_SITE_ZIP_CODE", "").strip()
                    addr = attrs.get("TRUE_SITE_ADDR", "").strip()
                    full_address = f"{addr}, {city}, FL {zip_code}".strip(", ")

                    results.append({
                        "parcel_id": attrs.get("FOLIO", "").strip(),
                        "owner": attrs.get("TRUE_OWNER1", "").strip(),
                        "address": full_address,
                        "mailing_address": attrs.get("TRUE_MAILING_ADDR1", "").strip(),
                        "source_jurisdiction": "Miami-Dade County, FL"
                    })

                return {"status": "success", "results": results}
        except Exception as exc:
            logger.error("Failed to query Miami-Dade GIS REST API: %s", exc)
            return {"status": "error", "error": str(exc), "results": []}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        if data.get("status") == "unconfigured":
            return f"[Miami-Dade Assessor] Provider not configured. Skipping property lookup for '{query_label}'."

        results = data.get("results", [])
        if not results:
            return f"[Miami-Dade Assessor] No properties found matching: {query_label}"

        lines = [
            f"[Miami-Dade Assessor] Discovered {len(results)} parcel records matching '{query_label}':",
            "  🚨 NOTICE: Property records containing owner names are FCRA-regulated. Gating applies."
        ]
        for r in results:
            lines.append(
                f"  • Address: {r.get('address')} | Owner: {r.get('owner') or 'N/A'} | "
                f"Folio ID: {r.get('parcel_id')}"
            )
        return "\n".join(lines)

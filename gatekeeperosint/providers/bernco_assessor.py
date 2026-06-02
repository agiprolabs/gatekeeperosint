import asyncio
import json
import logging
import os
import re
import sys
import tempfile
from typing import Any, Dict

import aiohttp

from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class BerncoAssessorProvider(BaseProvider):
    """Custom connector for the Bernalillo County, NM Assessor Database."""

    def is_configured(self) -> bool:
        return True

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        if not self.is_configured():
            return {"status": "unconfigured", "results": []}

        target = target.strip()
        if not target:
            return {"status": "success", "results": []}

        # 1. Determine query type and construct where clause
        # Parcel PINs are typically alphanumeric/numeric strings (sometimes starting with ABQ)
        is_pin = False
        if re.match(r'^[A-Za-z0-9\-]{4,20}$', target) and not re.match(r'^\d+\s+[A-Za-z]', target):
            is_pin = True

        results = []

        # We have two map services to query:
        # CABQ (City of Albuquerque): Layer 246
        # BERNCO (Bernalillo County): Layer 245
        cabq_url = "https://pdsgismaps.bernco.gov/server/rest/services/CABQ/Abq_Platted_Parcels/MapServer/246/query"
        bernco_url = "https://pdsgismaps.bernco.gov/server/rest/services/BERNCOBASEMAP/BC_Platted_Parcels/MapServer/245/query"

        urls = [cabq_url, bernco_url]

        if is_pin:
            where = f"UPPER(PIN) = '{target.upper()}'"
        elif re.match(r"^\s*\d+", target):
            # Address query: starts with numbers
            addr_words = [w for w in re.split(r"[\s,]+", target) if w]
            ignored = {
                "albuquerque", "nm", "new mexico", "bernalillo", "county",
                "st", "street", "ave", "avenue", "rd", "road", "ln", "lane", "dr", "drive",
                "w", "e", "n", "s", "west", "east", "north", "south", "ne", "nw", "se", "sw"
            }
            clean_words = []
            for w in addr_words:
                if w.lower() in ignored or (w.isdigit() and len(w) == 5):
                    continue
                w_clean = re.sub(r"(?<=\d)(st|nd|rd|th)$", "", w, flags=re.IGNORECASE)
                clean_words.append(w_clean)
            
            clean_addr = " ".join(clean_words) if clean_words else target
            where = f"UPPER(ADDRESS) LIKE '%{clean_addr.upper()}%'"
        else:
            # Owner search
            logger.info("Bernalillo GIS layers do not contain owner names. Skipping owner search.")
            return {"status": "success", "results": []}

        params = {
            "where": where,
            "outFields": "PIN,ADDRESS,LOT,BLOCK,SUBDIVISION,GISACRES",
            "returnGeometry": "false",
            "f": "json",
            "resultRecordCount": "20"
        }

        for url in urls:
            jurisdiction = "City of Albuquerque, NM" if "CABQ" in url else "Bernalillo County, NM"
            logger.info("Querying %s MapServer with: %s", jurisdiction, where)
            try:
                async with session.get(url, params=params, timeout=15) as resp:
                    if resp.status != 200:
                        logger.warning("%s query returned status %d", jurisdiction, resp.status)
                        continue

                    data = await resp.json()
                    features = data.get("features", [])
                    
                    for f in features:
                        attrs = f.get("attributes", {})
                        pin = attrs.get("PIN", "").strip()
                        address = attrs.get("ADDRESS", "").strip()
                        acres = attrs.get("GISACRES")
                        lot = attrs.get("LOT", "").strip()
                        block = attrs.get("BLOCK", "").strip()
                        subdivision = attrs.get("SUBDIVISION", "").strip()

                        # Construct details
                        details = []
                        if lot:
                            details.append(f"Lot: {lot}")
                        if block:
                            details.append(f"Block: {block}")
                        if subdivision:
                            details.append(f"Subdivision: {subdivision}")
                        if acres:
                            details.append(f"Acres: {acres:.4f}")

                        land_use = ", ".join(details)

                        results.append({
                            "parcel_id": pin,
                            "owner": "Unknown Owner",
                            "address": address,
                            "land_use": land_use,
                            "source_jurisdiction": jurisdiction
                        })
            except Exception as exc:
                logger.error("Failed to query %s REST API: %s", jurisdiction, exc)

        return {"status": "success", "results": results}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        if data.get("status") == "unconfigured":
            return f"[Bernco Assessor] Scraper not configured. Skipping municipal property lookup for '{query_label}'."

        results = data.get("results", [])
        if not results:
            return f"[Bernco Assessor] No property parcels found matching: {query_label}"

        lines = [
            f"[Bernco Assessor] Discovered {len(results)} parcel records matching '{query_label}':",
            "  🚨 NOTICE: Property records containing owner names are FCRA-regulated. Gating applies."
        ]
        for r in results:
            details = []
            if r.get('land_use'):
                details.append(f"Land Use: {r.get('land_use')}")
            if r.get('zoning'):
                details.append(f"Zoning: {r.get('zoning')}")

            details_str = " | ".join(details)
            lines.append(
                f"  • Address: {r.get('address')} | Owner: {r.get('owner') or 'N/A'} | "
                f"Parcel ID: {r.get('parcel_id')} | {details_str}"
            )
        return "\n".join(lines)

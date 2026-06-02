# gatekeeperosint/providers/nppes.py
"""CMS NPPES (NPI registry) professional-licensing provider."""

import logging
from typing import Any, Dict, List, Optional
import aiohttp

from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class NppesProvider(BaseProvider):
    """Integrates CMS NPPES API v2.1 to search national healthcare provider licensing database."""

    API_URL = "https://npiregistry.cms.hhs.gov/api/"

    def is_configured(self) -> bool:
        # Public API, no key required
        return True

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Query NPI registry by provider name, company, or NPI registration number.

        Parameters
        ----------
        target : str
            Provider first/last name (e.g., 'Alice Smith'), organization name, or NPI digit code.
        session : aiohttp.ClientSession
            HTTP client session.
        """
        target_clean = target.strip()
        params = {"version": "2.1", "limit": "10"}

        # 1. Check if target is an NPI number (10 digits)
        if target_clean.isdigit() and len(target_clean) == 10:
            params["number"] = target_clean
        else:
            # 2. Check if person name (e.g., "John Doe")
            parts = target_clean.split()
            if len(parts) == 2:
                params["first_name"] = parts[0]
                params["last_name"] = parts[1]
            else:
                # 3. Assume organization name or fallback
                params["organization_name"] = target_clean

        result = {"status": "success", "results": []}

        try:
            logger.info("Querying CMS NPPES NPI Registry with parameters: %s", params)
            async with session.get(self.API_URL, params=params, timeout=10) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    records = data.get("results", [])
                    for record in records:
                        npi = record.get("number")
                        basic = record.get("basic", {})
                        
                        # Determine if individual or organization
                        provider_type = record.get("created_epoch") # or check basic name fields
                        name = ""
                        if basic.get("organization_name"):
                            name = basic.get("organization_name")
                            entity_type = "organization"
                        else:
                            name = f"{basic.get('first_name', '')} {basic.get('last_name', '')}".strip()
                            entity_type = "individual"

                        addresses = []
                        for addr in record.get("addresses", []):
                            address_line = ", ".join(filter(None, [
                                addr.get("address_1"),
                                addr.get("address_2"),
                                addr.get("city"),
                                addr.get("state"),
                                addr.get("postal_code")
                            ]))
                            addresses.append({
                                "purpose": addr.get("address_purpose"),
                                "address": address_line,
                                "telephone": addr.get("telephone_number")
                            })

                        taxonomies = []
                        for tax in record.get("taxonomies", []):
                            taxonomies.append({
                                "code": tax.get("code"),
                                "desc": tax.get("desc"),
                                "license": tax.get("license"),
                                "state": tax.get("state"),
                                "primary": tax.get("primary")
                            })

                        result["results"].append({
                            "npi": npi,
                            "name": name,
                            "entity_type": entity_type,
                            "enumeration_date": basic.get("enumeration_date"),
                            "status": "Active" if not basic.get("deactivation_date") else "Deactivated",
                            "addresses": addresses,
                            "taxonomies": taxonomies,
                        })
                else:
                    logger.warning("CMS NPPES Registry returned HTTP status %d", resp.status)
                    result["status"] = "error"
                    result["error"] = f"CMS NPPES Registry returned status {resp.status}"

            # Fallback check: if we queried organization and got zero results, try searching as person
            if result["status"] == "success" and not result["results"] and "organization_name" in params:
                logger.info("NPI Organization search returned no results. Retrying as first/last name check.")
                retry_params = {"version": "2.1", "limit": "10"}
                parts = target_clean.split()
                if len(parts) >= 2:
                    retry_params["first_name"] = parts[0]
                    retry_params["last_name"] = " ".join(parts[1:])
                    async with session.get(self.API_URL, params=retry_params, timeout=10) as retry_resp:
                        if retry_resp.status == 200:
                            retry_data = await retry_resp.json()
                            retry_records = retry_data.get("results", [])
                            for record in retry_records:
                                # Parse record similarly
                                npi = record.get("number")
                                basic = record.get("basic", {})
                                name = f"{basic.get('first_name', '')} {basic.get('last_name', '')}".strip()
                                
                                result["results"].append({
                                    "npi": npi,
                                    "name": name,
                                    "entity_type": "individual",
                                    "enumeration_date": basic.get("enumeration_date"),
                                    "status": "Active" if not basic.get("deactivation_date") else "Deactivated",
                                    "addresses": [],
                                    "taxonomies": [],
                                })

            return result

        except Exception as exc:
            logger.error("Failed to query CMS NPPES NPI Registry for '%s': %s", target, exc)
            return {"status": "error", "error": str(exc), "results": []}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format NPPES results to human-readable output."""
        if data.get("status") == "error":
            return f"[CMS NPPES] Error querying registry for '{query_label}': {data.get('error')}"

        results = data.get("results", [])
        if not results:
            return f"[CMS NPPES] No healthcare provider registration profiles found matching: {query_label}"

        lines = [f"[CMS NPPES] Discovered {len(results)} healthcare licensing registry records for {query_label}:"]
        for r in results:
            tax_str = ", ".join([f"{t.get('desc')} (Lic: {t.get('license') or 'N/A'})" for t in r.get("taxonomies", [])])
            lines.append(
                f"  • Provider: {r.get('name')} | NPI: {r.get('npi')} | "
                f"Type: {r.get('entity_type')} | Enumerated: {r.get('enumeration_date')} | "
                f"Status: {r.get('status')}"
            )
            if tax_str:
                lines.append(f"    - Specialty: {tax_str}")
            for addr in r.get("addresses", []):
                lines.append(f"    - Address ({addr.get('purpose')}): {addr.get('address')} (Tel: {addr.get('telephone') or 'N/A'})")
        return "\n".join(lines)

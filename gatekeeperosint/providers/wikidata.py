# gatekeeperosint/providers/wikidata.py
"""Wikidata API provider using open SPARQL search to correlate corporate entities."""

import logging
from typing import Any, Dict

import aiohttp

from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class WikidataProvider(BaseProvider):
    """Integrates Wikidata search and SPARQL services to resolve corporate profiles for free."""

    SEARCH_URL = "https://www.wikidata.org/w/api.php"
    SPARQL_URL = "https://query.wikidata.org/sparql"
    USER_AGENT = "GatekeeperOSINT/2.19.0 (https://github.com/OpenOSINT/OpenOSINT)"

    def is_configured(self) -> bool:
        # Public open-source dataset, requires no API key
        return True

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Search Wikidata matching a target company name and fetch founder/officer details.

        Parameters
        ----------
        target : str
            The company name or corporate entity to search for.
        session : aiohttp.ClientSession
            HTTP client session.
        """
        if not self.is_configured():
            return {"status": "unconfigured", "records": []}

        # Step 1: Search Wikidata API for candidates (limiting to top 5)
        search_params = {
            "action": "wbsearchentities",
            "search": target,
            "language": "en",
            "format": "json"
        }
        headers = {"User-Agent": self.USER_AGENT}

        try:
            logger.info("Searching Wikidata entities for target: %s", target)
            async with session.get(self.SEARCH_URL, params=search_params, headers=headers, timeout=10) as resp:
                if resp.status != 200:
                    logger.warning("Wikidata entity search returned status %d", resp.status)
                    return {"status": "success", "records": []}

                data = await resp.json()
                search_results = data.get("search", [])
                if not search_results:
                    return {"status": "success", "records": []}

                # Extract top 3 Q-IDs
                q_ids = [res["id"] for res in search_results[:3] if "id" in res]
                if not q_ids:
                    return {"status": "success", "records": []}

            # Map search items by Q-id to reference labels and descriptions
            q_info = {res["id"]: {"label": res.get("label"), "description": res.get("description")} for res in search_results[:3]}

            # Step 2: Query SPARQL details for all candidate Q-IDs in one batch request
            q_id_binds = " ".join(f"wd:{q_id}" for q_id in q_ids)
            query = f"""
            SELECT ?item ?itemLabel ?founder ?founderLabel ?ceo ?ceoLabel ?parent ?parentLabel ?headquarters ?headquartersLabel ?website WHERE {{
              VALUES ?item {{ {q_id_binds} }}
              OPTIONAL {{ ?item wdt:P112 ?founder. }}
              OPTIONAL {{ ?item wdt:P169 ?ceo. }}
              OPTIONAL {{ ?item wdt:P749 ?parent. }}
              OPTIONAL {{ ?item wdt:P159 ?headquarters. }}
              OPTIONAL {{ ?item wdt:P856 ?website. }}
              SERVICE wikibase:label {{ bd:serviceParam wikibase:language "en". }}
            }}
            """

            logger.info("Executing Wikidata SPARQL details query for Q-ids: %s", q_ids)
            async with session.get(self.SPARQL_URL, params={"query": query, "format": "json"}, headers=headers, timeout=10) as resp:
                if resp.status != 200:
                    # Wikidata SPARQL has some rate limiting; if 429 occurs, handle gracefully
                    if resp.status == 429:
                        logger.warning("Wikidata SPARQL endpoint rate limited (429).")
                    else:
                        logger.warning("Wikidata SPARQL returned status %d", resp.status)
                    return {"status": "success", "records": []}

                sparql_data = await resp.json()
                bindings = sparql_data.get("results", {}).get("bindings", [])

                # Group bindings by item Q-ID
                grouped_data: Dict[str, Dict[str, Any]] = {}
                for bind in bindings:
                    item_uri = bind.get("item", {}).get("value", "")
                    item_qid = item_uri.split("/")[-1] if item_uri else ""
                    if not item_qid or item_qid not in q_info:
                        continue

                    if item_qid not in grouped_data:
                        grouped_data[item_qid] = {
                            "company_name": q_info[item_qid]["label"] or bind.get("itemLabel", {}).get("value") or item_qid,
                            "wikidata_id": item_qid,
                            "description": q_info[item_qid]["description"],
                            "founders": set(),
                            "ceos": set(),
                            "parents": set(),
                            "headquarters": set(),
                            "website": None
                        }

                    record = grouped_data[item_qid]

                    # Extract fields
                    if "founderLabel" in bind:
                        record["founders"].add(bind["founderLabel"]["value"])
                    if "ceoLabel" in bind:
                        record["ceos"].add(bind["ceoLabel"]["value"])
                    if "parentLabel" in bind:
                        record["parents"].add(bind["parentLabel"]["value"])
                    if "headquartersLabel" in bind:
                        record["headquarters"].add(bind["headquartersLabel"]["value"])
                    if "website" in bind and not record["website"]:
                        record["website"] = bind["website"]["value"]

                # Convert sets to sorted lists for JSON serialization
                final_records = []
                for qid in q_ids:
                    # If we found no details in SPARQL, still emit basic search record info
                    if qid not in grouped_data:
                        final_records.append({
                            "company_name": q_info[qid]["label"] or qid,
                            "wikidata_id": qid,
                            "description": q_info[qid]["description"],
                            "founders": [],
                            "ceos": [],
                            "parents": [],
                            "headquarters": [],
                            "website": None
                        })
                    else:
                        rec = grouped_data[qid]
                        final_records.append({
                            "company_name": rec["company_name"],
                            "wikidata_id": rec["wikidata_id"],
                            "description": rec["description"],
                            "founders": sorted(list(rec["founders"])),
                            "ceos": sorted(list(rec["ceos"])),
                            "parents": sorted(list(rec["parents"])),
                            "headquarters": sorted(list(rec["headquarters"])),
                            "website": rec["website"]
                        })

                return {"status": "success", "records": final_records}

        except Exception as exc:
            logger.error("Failed to query Wikidata for '%s': %s", target, exc)
            return {"status": "error", "error": str(exc), "records": []}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format Wikidata results to human-readable output."""
        records = data.get("records", [])
        if not records:
            return f"[Wikidata] No company profiles found matching: {query_label}"

        lines = [f"[Wikidata] Discovered {len(records)} corporate entity profiles matching '{query_label}':"]
        for r in records:
            details = []
            if r.get("founders"):
                details.append(f"Founders: {', '.join(r['founders'])}")
            if r.get("ceos"):
                details.append(f"CEOs/Execs: {', '.join(r['ceos'])}")
            if r.get("parents"):
                details.append(f"Parent Org: {', '.join(r['parents'])}")
            if r.get("headquarters"):
                details.append(f"HQ: {', '.join(r['headquarters'])}")
            if r.get("website"):
                details.append(f"Website: {r['website']}")

            desc = f" ({r['description']})" if r.get("description") else ""
            details_str = " | ".join(details)
            lines.append(
                f"  • {r['company_name']}{desc} [ID: {r['wikidata_id']}]"
            )
            if details_str:
                lines.append(f"    └─ {details_str}")
        return "\n".join(lines)

# gatekeeperosint/providers/edgar.py
"""SEC EDGAR API provider for public-company & securities filings."""

import logging
import re
from typing import Any, Dict, List, Optional
import aiohttp

from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class EdgarProvider(BaseProvider):
    """Integrates SEC EDGAR database to fetch submissions history and financial facts."""

    # SEC requires a descriptive User-Agent
    USER_AGENT = "gatekeeperOSINT admin@yourdomain.com"
    TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"
    SUBMISSIONS_URL_TPL = "https://data.sec.gov/submissions/CIK{cik:0>10}.json"
    FACTS_URL_TPL = "https://data.sec.gov/api/xbrl/companyfacts/CIK{cik:0>10}.json"

    def is_configured(self) -> bool:
        # Public data, no authentication token required
        return True

    async def _resolve_cik(self, target: str, session: aiohttp.ClientSession) -> Optional[str]:
        """Resolve a ticker, company name, or CIK string to a zero-padded CIK."""
        target_clean = target.strip().upper()

        # If it is already a CIK (digits)
        if target_clean.isdigit():
            return f"{target_clean:0>10}"

        headers = {"User-Agent": self.USER_AGENT}
        try:
            logger.info("Fetching SEC tickers mapping to resolve: %s", target_clean)
            async with session.get(self.TICKERS_URL, headers=headers, timeout=10) as resp:
                if resp.status == 200:
                    tickers_data = await resp.json()
                    # format is like: {"0": {"cik_str": 320193, "ticker": "AAPL", "title": "Apple Inc."}}
                    for item in tickers_data.values():
                        cik_str = str(item.get("cik_str", ""))
                        ticker = str(item.get("ticker", "")).upper()
                        title = str(item.get("title", "")).upper()

                        if target_clean == ticker or target_clean == cik_str or target_clean in title:
                            return f"{cik_str:0>10}"
        except Exception as exc:
            logger.warning("Failed to resolve CIK via tickers mapping: %s", exc)

        return None

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Query SEC EDGAR for submissions history and company facts.

        Parameters
        ----------
        target : str
            Company name, stock ticker (e.g. AAPL), or CIK number (e.g. 0000320193).
        session : aiohttp.ClientSession
            HTTP client session.
        """
        cik = await self._resolve_cik(target, session)
        if not cik:
            logger.info("Could not resolve CIK for target: %s", target)
            return {"status": "not_found", "message": f"Could not map target '{target}' to an SEC CIK."}

        headers = {"User-Agent": self.USER_AGENT}
        result = {"status": "success", "cik": cik, "company_name": "", "ticker": "", "filings": [], "facts": {}}

        try:
            # 1. Fetch Submissions
            sub_url = self.SUBMISSIONS_URL_TPL.format(cik=cik)
            logger.info("Querying SEC filings for CIK %s: %s", cik, sub_url)
            async with session.get(sub_url, headers=headers, timeout=10) as resp:
                if resp.status == 200:
                    sub_data = await resp.json()
                    result["company_name"] = sub_data.get("name", "")
                    filings_node = sub_data.get("filings", {}).get("recent", {})
                    if filings_node:
                        # Extract first 10 filings
                        accession_nums = filings_node.get("accessionNumber", [])
                        filing_dates = filings_node.get("filingDate", [])
                        forms = filings_node.get("form", [])
                        descriptions = filings_node.get("primaryDocument", [])
                        
                        for i in range(min(10, len(accession_nums))):
                            result["filings"].append({
                                "accession_number": accession_nums[i],
                                "filing_date": filing_dates[i],
                                "form": forms[i],
                                "document": descriptions[i],
                                "url": f"https://www.sec.gov/Archives/edgar/data/{int(cik)}/{accession_nums[i].replace('-', '')}/{descriptions[i]}"
                            })
                else:
                    logger.warning("SEC submissions endpoint returned status %d for CIK %s", resp.status, cik)

            # 2. Fetch Company Facts (Financials / XBRL)
            facts_url = self.FACTS_URL_TPL.format(cik=cik)
            logger.info("Querying SEC company facts for CIK %s: %s", cik, facts_url)
            async with session.get(facts_url, headers=headers, timeout=10) as resp:
                if resp.status == 200:
                    facts_data = await resp.json()
                    # Extract high-level financial figures (e.g. Assets, Liabilities, Revenue)
                    us_gaap = facts_data.get("facts", {}).get("us-gaap", {})
                    for concept in ("Assets", "Liabilities", "Revenues", "NetIncomeLoss"):
                        if concept in us_gaap:
                            concept_data = us_gaap[concept]
                            units = concept_data.get("units", {})
                            for unit_type, values in units.items():
                                if values:
                                    # Take the most recent value
                                    latest_fact = sorted(values, key=lambda x: x.get("end", "" or x.get("fy", 0)))[-1]
                                    result["facts"][concept] = {
                                        "value": latest_fact.get("val"),
                                        "form": latest_fact.get("form"),
                                        "end": latest_fact.get("end"),
                                        "unit": unit_type
                                    }
                                    break
                else:
                    logger.warning("SEC company facts endpoint returned status %d for CIK %s", resp.status, cik)

            return result

        except Exception as exc:
            logger.error("Failed to query SEC EDGAR for CIK %s: %s", cik, exc)
            return {"status": "error", "error": str(exc)}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format EDGAR results to human-readable output."""
        if data.get("status") == "not_found":
            return f"[SEC EDGAR] Could not find SEC corporate filing record for '{query_label}'."
        if data.get("status") == "error":
            return f"[SEC EDGAR] Error querying database for '{query_label}': {data.get('error')}"

        name = data.get("company_name", "Unknown Company")
        cik = data.get("cik", "")
        lines = [
            f"[SEC EDGAR] Registered Company: {name} (CIK: {cik})",
            "Financial facts (Standardized GAAP summary):"
        ]
        
        facts = data.get("facts", {})
        if facts:
            for concept, val_info in facts.items():
                val = val_info.get("value")
                unit = val_info.get("unit", "")
                date = val_info.get("end", "")
                lines.append(f"  • {concept}: {val:,} {unit} (as of {date})")
        else:
            lines.append("  • No standardized GAAP financial facts extracted.")

        filings = data.get("filings", [])
        if filings:
            lines.append("Recent Securities Filings (SEC filings history):")
            for f in filings[:5]:
                lines.append(f"  • Form {f.get('form')} | Filed: {f.get('filing_date')} | URL: {f.get('url')}")
        else:
            lines.append("No filings history found.")

        return "\n".join(lines)

# gatekeeperosint/providers/juneau_assessor.py
"""City and Borough of Juneau Assessor Database custom connector utilizing Scrapy."""

import asyncio
import json
import logging
import os
import sys
import tempfile
from typing import Any, Dict

import aiohttp

from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class JuneauAssessorProvider(BaseProvider):
    """Custom connector for the City and Borough of Juneau Assessor Database."""

    def is_configured(self) -> bool:
        # Local scraper using Scrapy needs no API keys or cloud credentials
        return True

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Perform lookup on Juneau assessor database via local Scrapy spider.

        Parameters
        ----------
        target : str
            Owner name, address, or parcel ID.
        session : aiohttp.ClientSession
            HTTP client session.
        """
        results = []

        if not self.is_configured():
            return {"status": "unconfigured", "results": []}

        # Locate the spider relative to this file
        spider_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "spiders", "juneau_spider.py")
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "output.json")

            cmd = [
                sys.executable,
                "-m", "scrapy",
                "runspider",
                spider_path,
                "-a", f"target={target}",
                "-o", output_path,
                "--loglevel", "ERROR"
            ]

            logger.info("Invoking Juneau Scrapy spider for target: %s", target)

            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )

                # Wait for execution to finish (timeout of 60s to prevent hanging)
                try:
                    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=60.0)
                except asyncio.TimeoutError:
                    logger.error("Scrapy spider process timed out for target: %s", target)
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                    return {
                        "status": "error",
                        "error": "Scrapy spider timed out after 60 seconds",
                        "results": []
                    }

                if proc.returncode != 0:
                    err_msg = stderr.decode().strip() or f"Process exited with code {proc.returncode}"
                    logger.error("Scrapy spider exited with error: %s", err_msg)
                    return {
                        "status": "error",
                        "error": err_msg,
                        "results": []
                    }

                # Read output JSON file
                if os.path.exists(output_path):
                    with open(output_path, "r", encoding="utf-8") as f:
                        content = f.read().strip()
                        if content:
                            results = json.loads(content)

                if not isinstance(results, list):
                    results = [results] if results else []

                return {"status": "success", "results": results}

            except Exception as exc:
                logger.error("Error running Juneau Assessor spider: %s", exc)
                return {"status": "error", "error": str(exc), "results": []}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format Juneau Assessor results to human-readable output."""
        if data.get("status") == "unconfigured":
            return f"[Juneau Assessor] Scraper not configured. Skipping municipal property lookup for '{query_label}'."

        results = data.get("results", [])
        if not results:
            return f"[Juneau Assessor] No property parcels found matching: {query_label}"

        lines = [
            f"[Juneau Assessor] Discovered {len(results)} parcel records matching '{query_label}':",
            "  🚨 NOTICE: Property records containing owner names are FCRA-regulated. Gating applies."
        ]
        for r in results:
            details = []
            if r.get('acres') is not None:
                details.append(f"Acres: {r.get('acres')}")
            if r.get('land_use'):
                details.append(f"Land Use: {r.get('land_use')}")
            if r.get('zoning'):
                details.append(f"Zoning: {r.get('zoning')}")
            if r.get('year_built'):
                details.append(f"Built: {r.get('year_built')}")
            if r.get('living_area'):
                details.append(f"Sq Ft: {r.get('living_area')}")
            if r.get('bedrooms') or r.get('full_baths'):
                beds = r.get('bedrooms') or '0'
                baths = r.get('full_baths') or '0'
                details.append(f"Layout: {beds}B/{baths}BA")

            details_str = " | ".join(details)
            lines.append(
                f"  • Address: {r.get('address')} | Owner: {r.get('owner') or 'N/A'} | "
                f"Parcel ID: {r.get('parcel_id')} | {details_str}"
            )
        return "\n".join(lines)

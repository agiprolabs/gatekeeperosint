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

class LakeOHAssessorProvider(BaseProvider):
    """Custom connector for the Lake County, OH Assessor Database."""

    def is_configured(self) -> bool:
        return True

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        results = []
        if not self.is_configured():
            return {"status": "unconfigured", "results": []}

        spider_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "spiders", "lake_oh_spider.py")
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

            logger.info("Invoking Lake County, OH Scrapy spider for target: %s", target)
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                try:
                    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=60.0)
                except asyncio.TimeoutError:
                    logger.error("Scrapy spider process timed out for Lake County, OH target: %s", target)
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
                    logger.error("Lake County, OH Scrapy spider exited with error: %s", err_msg)
                    return {
                        "status": "error",
                        "error": err_msg,
                        "results": []
                    }

                if os.path.exists(output_path):
                    with open(output_path, "r", encoding="utf-8") as f:
                        content = f.read().strip()
                        if content:
                            results = json.loads(content)

                if not isinstance(results, list):
                    results = [results] if results else []

                return {"status": "success", "results": results}
            except Exception as exc:
                logger.error("Error running Lake County, OH Assessor spider: %s", exc)
                return {"status": "error", "error": str(exc), "results": []}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        if data.get("status") == "unconfigured":
            return f"[Lake OH Assessor] Scraper not configured. Skipping municipal property lookup for '{query_label}'."

        results = data.get("results", [])
        if not results:
            return f"[Lake OH Assessor] No property parcels found matching: {query_label}"

        lines = [
            f"[Lake OH Assessor] Discovered {len(results)} parcel records matching '{query_label}':",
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

# gatekeeperosint/providers/firecrawl.py
"""Firecrawl scraper provider for robust, anti-bot bypassing web page extraction."""

import logging
from typing import Any, Dict, List, Optional
import aiohttp

from gatekeeperosint.config import Config
from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class FirecrawlProvider(BaseProvider):
    """Integrates Firecrawl's scrape and crawl API to extract clean Markdown from protected websites."""

    def __init__(self) -> None:
        self.api_url = Config.FIRECRAWL_API_URL or "https://api.firecrawl.dev"

    def is_configured(self) -> bool:
        return bool(Config.FIRECRAWL_API_KEY)

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Perform a scrape on the target URL using Firecrawl.

        Parameters
        ----------
        target : str
            The URL to scrape.
        session : aiohttp.ClientSession
            HTTP client session.
        """
        return await self.scrape_url(target, session, **kwargs)

    async def scrape_url(
        self,
        url: str,
        session: aiohttp.ClientSession,
        formats: Optional[List[str]] = None,
        wait_for: int = 1000,
        **kwargs: Any
    ) -> Dict[str, Any]:
        """Scrape a single URL and return markdown/JSON extraction.

        Parameters
        ----------
        url : str
            The target website URL.
        session : aiohttp.ClientSession
            HTTP client session.
        formats : List[str], optional
            Output formats to request, defaults to ["markdown"].
        wait_for : int, default 1000
            Delay in milliseconds to wait for JS rendering.
        """
        if not self.is_configured():
            logger.warning("Firecrawl API key is not set. Returning unconfigured status.")
            return {"status": "unconfigured", "url": url}

        headers = {
            "Authorization": f"Bearer {Config.FIRECRAWL_API_KEY}",
            "Content-Type": "application/json"
        }
        
        payload = {
            "url": url,
            "formats": formats or ["markdown"],
            "waitFor": wait_for
        }

        try:
            scrape_endpoint = f"{self.api_url}/v1/scrape"
            logger.info("Requesting Firecrawl scrape for URL: %s", url)
            async with session.post(scrape_endpoint, headers=headers, json=payload, timeout=45) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    # Firecrawl wraps output under "data" key
                    inner_data = data.get("data", {})
                    return {
                        "status": "success",
                        "url": url,
                        "markdown": inner_data.get("markdown", ""),
                        "metadata": inner_data.get("metadata", {}),
                    }
                else:
                    body = await resp.text()
                    logger.warning("Firecrawl scrape returned status %d: %s", resp.status, body)
                    return {"status": "error", "url": url, "error": f"Firecrawl status {resp.status}: {body}"}
        except Exception as exc:
            logger.error("Failed to scrape URL '%s' via Firecrawl: %s", url, exc)
            return {"status": "error", "url": url, "error": str(exc)}

    async def crawl_url(
        self,
        url: str,
        session: aiohttp.ClientSession,
        limit: int = 10,
        **kwargs: Any
    ) -> Dict[str, Any]:
        """Submit a crawling job to crawl multiple subpages of a website.

        Parameters
        ----------
        url : str
            Base website URL.
        session : aiohttp.ClientSession
            HTTP client session.
        limit : int, default 10
            Maximum pages to crawl.
        """
        if not self.is_configured():
            return {"status": "unconfigured", "url": url}

        headers = {
            "Authorization": f"Bearer {Config.FIRECRAWL_API_KEY}",
            "Content-Type": "application/json"
        }

        payload = {
            "url": url,
            "limit": limit
        }

        try:
            crawl_endpoint = f"{self.api_url}/v1/crawl"
            logger.info("Submitting Firecrawl crawl job for URL: %s", url)
            async with session.post(crawl_endpoint, headers=headers, json=payload, timeout=20) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    return {
                        "status": "submitted",
                        "job_id": data.get("id"),
                        "url": url,
                    }
                else:
                    body = await resp.text()
                    return {"status": "error", "url": url, "error": f"Crawl submission status {resp.status}: {body}"}
        except Exception as exc:
            return {"status": "error", "url": url, "error": str(exc)}

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format Firecrawl extraction results into human-readable representation."""
        status = data.get("status")
        url = data.get("url", query_label)

        if status == "unconfigured":
            return f"[Firecrawl] Scraper API key not configured. Cannot extract page content for: {url}"
        if status == "error":
            return f"[Firecrawl] Extraction error for {url}: {data.get('error')}"
        if status == "submitted":
            return f"[Firecrawl] Crawl job submitted successfully. Job ID: {data.get('job_id')}"

        markdown = data.get("markdown", "")
        # Limit preview snippet to 500 characters
        snippet = markdown[:500] + "\n... (truncated)" if len(markdown) > 500 else markdown
        
        metadata = data.get("metadata", {})
        title = metadata.get("title") or metadata.get("ogTitle") or "No Title"

        return (
            f"[Firecrawl] Successfully scraped page:\n"
            f"  • Title: {title}\n"
            f"  • URL: {url}\n"
            f"  • Content Preview:\n---\n{snippet}\n---"
        )

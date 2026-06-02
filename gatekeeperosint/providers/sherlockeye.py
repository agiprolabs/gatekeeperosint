# gatekeeperosint/providers/sherlockeye.py
"""Sherlockeye provider implementation for consolidated identity lookups."""

import asyncio
import logging
import re
from typing import Any, Dict, Tuple

import aiohttp

from gatekeeperosint.config import Config
from gatekeeperosint.exceptions import ConfigurationError, ProviderError
from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class SherlockeyeProvider(BaseProvider):
    """Integrates the Sherlockeye API for email, phone, name, username, CPF, and CNPJ search."""

    API_BASE = "https://api.sherlockeye.io"
    POLL_INTERVAL = 3
    TERMINAL_STATUSES = {"complete", "completed", "failed", "partial"}

    EXPLICIT_QUERY_RE = re.compile(
        r"^(email|phone|name|domain|ip|username|cpf|cnpj)\s*:\s*(?:\"([^\"]+)\"|(.+))$",
        re.IGNORECASE,
    )
    EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    IP_RE = re.compile(
        r"^("
        r"(\d{1,3}\.){3}\d{1,3}"
        r"|"
        r"([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}"
        r")$"
    )
    DOMAIN_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$")
    PHONE_RE = re.compile(r"^\+?[\d\s().\-]{8,20}$")
    CPF_RE = re.compile(r"^\d{11}$")
    CNPJ_RE = re.compile(r"^\d{14}$")

    def is_configured(self) -> bool:
        return bool(Config.SHERLOCKEYE_API_KEY)

    def parse_query(self, query: str) -> Tuple[str, str]:
        """Parse query string and return (type, value). Auto-infers type if not specified."""
        query = query.strip()
        if not query:
            raise ValueError("Query cannot be empty.")
        match = self.EXPLICIT_QUERY_RE.match(query)
        if match:
            search_type = match.group(1).lower()
            value = (match.group(2) or match.group(3) or "").strip()
            if not value:
                raise ValueError("Query value cannot be empty.")
            return search_type, value
        return self._infer_search_type(query), query

    def _digits_only(self, value: str) -> str:
        return re.sub(r"\D", "", value)

    def _infer_search_type(self, value: str) -> str:
        stripped = value.strip()
        lowered = stripped.lower()
        if self.EMAIL_RE.match(lowered):
            return "email"
        if self.IP_RE.match(stripped):
            return "ip"
        digits = self._digits_only(stripped)
        if self.CPF_RE.match(digits):
            return "cpf"
        if self.CNPJ_RE.match(digits):
            return "cnpj"
        if self.PHONE_RE.match(stripped) and len(digits) >= 8:
            return "phone"
        if self.DOMAIN_RE.match(lowered) and "@" not in lowered:
            return "domain"
        if " " in stripped:
            return "name"
        return "username"

    def _build_headers(self) -> Dict[str, str]:
        if not Config.SHERLOCKEYE_API_KEY:
            raise ConfigurationError(
                "SHERLOCKEYE_API_KEY environment variable is not set. Get a key at https://app.sherlockeye.io/api"
            )
        return {
            "Authorization": f"Bearer {Config.SHERLOCKEYE_API_KEY}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    async def _api_request(
        self,
        session: aiohttp.ClientSession,
        method: str,
        path: str,
        json_payload: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        url = f"{self.API_BASE}{path}"
        try:
            async with session.request(
                method, url, json=json_payload, headers=self._build_headers()
            ) as resp:
                try:
                    body = await resp.json()
                except aiohttp.ContentTypeError:
                    body = None

                if resp.status >= 400:
                    msg = body.get("message") if isinstance(body, dict) else f"HTTP {resp.status}"
                    raise ProviderError(f"Sherlockeye API error: {msg} (HTTP {resp.status})")

                if not isinstance(body, dict):
                    raise ProviderError("Sherlockeye returned an invalid response.")
                return body
        except aiohttp.ClientError as exc:
            raise ProviderError(f"Network error communicating with Sherlockeye: {exc}")

    async def _poll_until_done(
        self, session: aiohttp.ClientSession, search_id: str, deadline: float
    ) -> Dict[str, Any]:
        while True:
            resp = await self._api_request(session, "GET", f"/v1/searches/{search_id}")
            data = resp.get("data", {})
            status = (data.get("status") or "").lower()
            if status in self.TERMINAL_STATUSES:
                return data
            if asyncio.get_running_loop().time() >= deadline:
                return data
            await asyncio.sleep(self.POLL_INTERVAL)

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Perform lookup on Sherlockeye.

        Parameters
        ----------
        target : str
            The target search term (email, phone, name, etc.). Can have explicit 'type:value' syntax.
        session : aiohttp.ClientSession
            HTTP client session.
        kwargs : dict
            deep_research : bool, default False
                Enables digital accounts expansion.
            timeout_seconds : int, default 60
                Maximum execution timeout.
        """
        if not self.is_configured():
            logger.warning("Sherlockeye API key is not configured. Skipping identity search.")
            return {"status": "unconfigured", "results": []}

        try:
            search_type, value = self.parse_query(target)
        except ValueError as exc:
            raise ProviderError(f"Invalid target format: {exc}")

        timeout_sec = kwargs.get("timeout_seconds", 60)
        deep_research = kwargs.get("deep_research", False)

        payload = {"type": search_type, "value": value, "timeoutSeconds": timeout_sec}
        if deep_research:
            payload["additional_modules"] = ["digital_accounts_expansion"]

        deadline = asyncio.get_running_loop().time() + timeout_sec

        # Trigger sync search
        resp = await self._api_request(session, "POST", "/v1/searches/sync", payload)
        data = resp.get("data", {})
        status = (data.get("status") or "").lower()

        # If processing, poll
        if status == "processing" and data.get("searchId"):
            data = await self._poll_until_done(session, data["searchId"], deadline)

        # Fallback to async search if status is still processing or no results returned
        if status == "processing" and not data.get("results"):
            async_payload = {k: v for k, v in payload.items() if k != "timeoutSeconds"}
            created_resp = await self._api_request(session, "POST", "/v1/searches", async_payload)
            created_data = created_resp.get("data", {})
            search_id = created_data.get("searchId")
            if search_id:
                data = await self._poll_until_done(session, search_id, deadline)

        return data

    def format_text(self, data: Dict[str, Any], query_label: str) -> str:
        """Format the raw Sherlockeye JSON data into a clean, human-readable text block."""
        if data.get("status") == "unconfigured":
            return f"[Sherlockeye] API key not configured. Skipping digital footprint search for '{query_label}'."

        status = data.get("status", "unknown")
        search_type = data.get("type", "unknown")
        value = data.get("value", query_label)
        search_id = data.get("searchId", "")
        progress = data.get("progress")
        results = data.get("results") or []

        lines = [
            f"[Sherlockeye] Query: {value}",
            f"[Sherlockeye] Type: {search_type}",
            f"[Sherlockeye] Status: {status}",
        ]
        if search_id:
            lines.append(f"[Sherlockeye] Search ID: {search_id}")
        if progress is not None:
            lines.append(f"[Sherlockeye] Progress: {progress}%")

        if status in ("failed",):
            lines.append("[Sherlockeye] Search failed — no results returned.")
            return "\n".join(lines)

        if not results:
            if status in ("processing",):
                lines.append("[Sherlockeye] Search still processing — try again later.")
            else:
                lines.append("[Sherlockeye] No results found.")
            return "\n".join(lines)

        lines.append(f"\n[Sherlockeye] Results ({len(results)} item(s)):")
        for idx, item in enumerate(results[:50], start=1):
            if isinstance(item, dict):
                source = item.get("source", "unknown")
                attributes = item.get("attributes") or {}
                lines.append(f"  [{idx}] Source: {source}")
                if attributes:
                    for key, val in list(attributes.items())[:12]:
                        lines.append(f"      {key}: {val}")

        if len(results) > 50:
            lines.append(f"  … and {len(results) - 50} more result(s) truncated.")
        return "\n".join(lines)

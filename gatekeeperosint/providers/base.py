# gatekeeperosint/providers/base.py
"""Abstract base class for OpenOSINT providers."""

from abc import ABC, abstractmethod
from typing import Any

import aiohttp


class BaseProvider(ABC):
    """Base interface for all OSINT API/intelligence providers."""

    @abstractmethod
    def is_configured(self) -> bool:
        """Check if the provider is configured (e.g. required environment variables are set)."""
        pass

    @abstractmethod
    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Any:
        """Perform a lookup query on the provider.

        Parameters
        ----------
        target : str
            The search target (IP, Domain, Email, etc.)
        session : aiohttp.ClientSession
            The shared aiohttp ClientSession for HTTP connections.
        """
        pass

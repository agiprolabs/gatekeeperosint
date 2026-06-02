# gatekeeperosint/config.py
"""Configuration management and API key loading."""

import os

from dotenv import load_dotenv

# Pre-emptively load environment variables from .env
load_dotenv()

class Config:
    """Global configuration settings for OpenOSINT."""

    SHERLOCKEYE_API_KEY: str = os.getenv("SHERLOCKEYE_API_KEY", "")
    CENSYS_API_ID: str = os.getenv("CENSYS_API_ID", "")
    CENSYS_SECRET: str = os.getenv("CENSYS_SECRET", "")
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")
    GITHUB_TOKEN: str = os.getenv("GITHUB_TOKEN", "")
    ANTHROPIC_API_KEY: str = os.getenv("ANTHROPIC_API_KEY", "")
    HIBP_API_KEY: str = os.getenv("HIBP_API_KEY", "")
    DOSSIER_API_KEY: str = os.getenv("DOSSIER_API_KEY", "gatekeeper_dev_key_99")

    # Legal / Licensed providers configuration
    COURTLISTENER_API_KEY: str = os.getenv("COURTLISTENER_API_KEY", "")
    OPENCORPORATES_API_KEY: str = os.getenv("OPENCORPORATES_API_KEY", "")
    REGRID_API_KEY: str = os.getenv("REGRID_API_KEY", "")
    ATTOM_API_KEY: str = os.getenv("ATTOM_API_KEY", "")

    # Firecrawl configuration
    FIRECRAWL_API_KEY: str = os.getenv("FIRECRAWL_API_KEY", "")
    FIRECRAWL_API_URL: str = os.getenv("FIRECRAWL_API_URL", "")

    # FEC (Federal Election Commission) configuration
    FEC_API_KEY: str = os.getenv("FEC_API_KEY", "DEMO_KEY")


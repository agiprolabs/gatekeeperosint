# openosint/config.py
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

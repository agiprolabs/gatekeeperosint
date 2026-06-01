# openosint/exceptions.py
"""Custom domain exceptions for OpenOSINT."""

class OpenOSINTError(Exception):
    """Base exception for all OpenOSINT errors."""

class ProviderError(OpenOSINTError):
    """Raised when an external API provider encounters an error or returns a failure."""

class ConfigurationError(OpenOSINTError):
    """Raised when a required configuration value or API key is missing."""

class TargetParseError(OpenOSINTError):
    """Raised when an input target cannot be parsed or is of an invalid type."""

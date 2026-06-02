# gatekeeperosint/models.py
"""Pydantic data models for structured OpenOSINT findings."""

from typing import Any, Dict, List

from pydantic import BaseModel, Field


class IdentityReport(BaseModel):
    """Structured report representing identity findings (email, username, phone, name)."""

    target: str
    target_type: str  # "email", "phone", "username", "name", "cpf", "cnpj"
    status: str       # "complete", "failed", "no_results"
    results: List[Dict[str, Any]] = Field(default_factory=list)
    raw_output: str

class InfrastructureReport(BaseModel):
    """Structured report representing technical infrastructure findings (domain, host, port, certificate)."""

    target: str
    target_type: str  # "domain", "ip"
    dns_records: Dict[str, List[str]] = Field(default_factory=dict)
    email_security: Dict[str, Any] = Field(default_factory=dict)
    open_ports: List[Dict[str, Any]] = Field(default_factory=list)
    certificates: List[Dict[str, Any]] = Field(default_factory=list)
    subdomains: List[str] = Field(default_factory=list)
    raw_output: str

class ExposureReport(BaseModel):
    """Structured report representing exposure findings (compromises, leaks, pastes)."""

    target: str
    target_type: str
    breach_count: int
    breaches: List[Dict[str, Any]] = Field(default_factory=list)
    paste_count: int
    pastes: List[Dict[str, Any]] = Field(default_factory=list)
    raw_output: str

class ReputationReport(BaseModel):
    """Structured report representing reputation findings (threat score, indicators, malware votes)."""

    target: str
    target_type: str  # "ip", "url", "hash", "domain"
    abuse_score: int  # 0 to 100
    is_malicious: bool
    malicious_votes: int
    total_votes: int
    threat_details: Dict[str, Any] = Field(default_factory=dict)
    raw_output: str

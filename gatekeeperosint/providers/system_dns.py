# gatekeeperosint/providers/system_dns.py
"""System DNS lookup provider using dnspython."""

import asyncio
import logging
from typing import Any, Dict, List, Tuple

import aiohttp
import dns.exception
import dns.resolver

from gatekeeperosint.exceptions import ProviderError
from gatekeeperosint.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class SystemDNSProvider(BaseProvider):
    """Enumerates DNS records and analyzes email security (SPF, DMARC, DKIM)."""

    DKIM_SELECTORS = [
        "default",
        "google",
        "mail",
        "dkim",
        "s1",
        "s2",
        "selector1",
        "selector2",
        "k1",
    ]
    WEAK_SPF_MECHANISMS = ("+all", "~all")

    def is_configured(self) -> bool:
        return True  # Local resolving, no API keys needed

    def _query(self, resolver: dns.resolver.Resolver, domain: str, rdtype: str) -> List[str]:
        try:
            return [str(r) for r in resolver.resolve(domain, rdtype)]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return []
        except dns.exception.Timeout:
            return []
        except Exception:
            return []

    def _probe_dkim(self, resolver: dns.resolver.Resolver, domain: str) -> List[str]:
        found = []
        for selector in self.DKIM_SELECTORS:
            try:
                answers = resolver.resolve(f"{selector}._domainkey.{domain}", "TXT")
                for r in answers:
                    txt = str(r).strip('"')
                    if any(tag in txt for tag in ("v=DKIM1", "k=rsa", "p=")):
                        found.append(f"{selector}: {txt[:80]}")
            except Exception:
                pass
        return found

    def _analyze_spf(self, txt_records: List[str]) -> Tuple[str | None, List[str]]:
        spf = next(
            (r.strip('"') for r in txt_records if "v=spf1" in r.lower()),
            None,
        )
        if spf is None:
            return None, ["[!] No SPF record found — anyone can spoof email from this domain."]
        warnings = [
            f"[!] SPF uses {m} — emails may not be rejected by receivers."
            for m in self.WEAK_SPF_MECHANISMS
            if m in spf
        ]
        return spf, warnings

    def _analyze_dmarc(self, dmarc_records: List[str]) -> List[str]:
        if not dmarc_records:
            return ["[!] No DMARC policy found — no enforcement of SPF/DKIM failures."]
        dmarc = dmarc_records[0].strip('"')
        if "p=none" in dmarc:
            return ["[!] DMARC policy is p=none — monitoring only, no email rejection."]
        if "p=quarantine" in dmarc:
            return ["[~] DMARC policy is p=quarantine — suspicious mail goes to spam, not rejected."]
        return []

    async def query(self, target: str, session: aiohttp.ClientSession, **kwargs: Any) -> Dict[str, Any]:
        """Query DNS records.

        Parameters
        ----------
        target : str
            The domain name.
        session : aiohttp.ClientSession
            HTTP ClientSession (unused by this provider since we resolve DNS).
        kwargs : dict
            timeout_seconds : int, default 10
        """
        domain = target.strip().lower().rstrip(".")
        if not domain:
            raise ValueError("Domain cannot be empty.")

        timeout_sec = kwargs.get("timeout_seconds", 10)
        resolver = dns.resolver.Resolver()
        resolver.timeout = min(timeout_sec, 5)
        resolver.lifetime = float(timeout_sec)

        try:
            # Domain existence probe
            try:
                resolver.resolve(domain, "A")
            except dns.resolver.NXDOMAIN:
                raise ValueError(f"Domain '{domain}' does not exist.")
            except Exception:
                pass

            loop = asyncio.get_running_loop()

            def _collect() -> Dict[str, Any]:
                a_rec = self._query(resolver, domain, "A")
                aaaa_rec = self._query(resolver, domain, "AAAA")
                mx_rec = self._query(resolver, domain, "MX")
                ns_rec = self._query(resolver, domain, "NS")
                txt_rec = self._query(resolver, domain, "TXT")
                cname_rec = self._query(resolver, domain, "CNAME")
                soa_rec = self._query(resolver, domain, "SOA")
                dmarc_rec = self._query(resolver, f"_dmarc.{domain}", "TXT")
                dkim_found = self._probe_dkim(resolver, domain)
                return {
                    "a": a_rec,
                    "aaaa": aaaa_rec,
                    "mx": mx_rec,
                    "ns": ns_rec,
                    "txt": txt_rec,
                    "cname": cname_rec,
                    "soa": soa_rec,
                    "dmarc": dmarc_rec,
                    "dkim_found": dkim_found,
                }

            records = await loop.run_in_executor(None, _collect)
            return records

        except dns.exception.Timeout:
            raise ProviderError(f"DNS query timed out after {timeout_sec}s.")
        except Exception as exc:
            logger.exception("Unexpected error during system DNS resolution.")
            raise ProviderError(f"System DNS lookup error: {exc}")

    def format_text(self, data: Dict[str, Any], domain: str) -> str:
        """Format resolved DNS data into text."""
        lines: List[str] = [f"[DNS] Domain: {domain}"]

        for label, key in (
            ("A", "a"),
            ("AAAA", "aaaa"),
            ("CNAME", "cname"),
            ("NS", "ns"),
        ):
            records = data.get(key)
            if records:
                lines.append(f"[DNS] {label}: {', '.join(records)}")

        soa = data.get("soa")
        if soa:
            lines.append(f"[DNS] SOA: {soa[0]}")

        mx = data.get("mx")
        if mx:
            lines.append("[DNS] MX records:")
            for rec in mx:
                lines.append(f"  • {rec}")

        txt = data.get("txt", [])
        spf, spf_warnings = self._analyze_spf(txt)
        if spf:
            lines.append(f"[DNS] SPF: {spf[:120]}")
        lines.extend(spf_warnings)

        other_txt = [r for r in txt if "v=spf1" not in r.lower()]
        if other_txt:
            lines.append("[DNS] TXT (other):")
            for rec in other_txt[:5]:
                lines.append(f"  • {rec[:100]}")

        dmarc = data.get("dmarc", [])
        dmarc_warnings = self._analyze_dmarc(dmarc)
        if dmarc:
            lines.append(f"[DNS] DMARC: {dmarc[0][:120]}")
        lines.extend(dmarc_warnings)

        dkim_found = data.get("dkim_found", [])
        if dkim_found:
            lines.append("[DNS] DKIM selectors found:")
            for rec in dkim_found:
                lines.append(f"  • {rec}")
        else:
            lines.append("[!] No DKIM records found for common selectors.")

        return "\n".join(lines)

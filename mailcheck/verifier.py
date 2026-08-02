from __future__ import annotations

import asyncio
import re
import secrets
from dataclasses import dataclass
from urllib.parse import urlsplit

import dns.exception
import dns.resolver

from .domains import (
    DISPOSABLE_DOMAINS,
    FREE_EMAIL_DOMAINS,
    PLACEHOLDER_DOMAINS,
    PLACEHOLDER_LOCAL_PARTS,
    ROLE_PREFIXES,
)

EMAIL_REGEX = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)

_MX_CACHE: dict[str, str] = {}
_SMTP_CACHE: dict[str, bool] = {}


def _normalize_domain(value: str | None) -> str | None:
    if not value:
        return None
    if "//" not in value:
        value = "//" + value
    hostname = urlsplit(value).hostname
    if not hostname:
        return None
    normalized = hostname.lower().strip("www.").strip(".")
    return normalized or None


def _resolve_mx_host(domain: str) -> str | None:
    try:
        answer = dns.resolver.resolve(domain, "MX", lifetime=5.0)
        if len(answer) > 0:
            return str(answer[0].exchange).rstrip(".")
        return None
    except Exception:
        return None


def clear_dns_cache() -> None:
    _MX_CACHE.clear()
    _SMTP_CACHE.clear()


@dataclass
class VerificationResult:
    email: str
    status: str
    reason: str
    score: int
    catch_all: bool = False


class EmailVerifier:
    def __init__(self, *, check_smtp: bool = True, b2b: bool = True):
        self.check_smtp = check_smtp
        self.b2b = b2b

    async def verify(
        self,
        email: str,
        *,
        company_domain: str | None = None,
        website: str | None = None,
    ) -> VerificationResult:
        email = (email or "").strip()
        if not email or not EMAIL_REGEX.match(email):
            return VerificationResult(email, "invalid", "invalid_format", 0)

        local = email.split("@", 1)[0].lower()
        domain = email.split("@", 1)[1].lower()

        if domain in DISPOSABLE_DOMAINS:
            return VerificationResult(email, "invalid", "disposable", 5)

        if local in PLACEHOLDER_LOCAL_PARTS or domain in PLACEHOLDER_DOMAINS:
            return VerificationResult(email, "invalid", "placeholder", 10)

        mx = _MX_CACHE.get(domain) or await asyncio.to_thread(self._resolve_mx, domain)
        _MX_CACHE[domain] = mx

        if mx == "no_mx":
            return VerificationResult(email, "invalid", "missing_mx", 0)

        catch_all = False
        if self.check_smtp and mx == "has_mx":
            catch_all = await self._smtp_catch_all(domain)

        if self.b2b and domain in FREE_EMAIL_DOMAINS:
            return VerificationResult(email, "risky", "free_email_domain", 65, catch_all)

        if local in ROLE_PREFIXES:
            matched = _normalize_domain(company_domain) == domain or _normalize_domain(
                website
            ) == domain
            if matched:
                return VerificationResult(
                    email, "valid", "role_account_on_company_domain", 90, catch_all
                )
            return VerificationResult(
                email, "risky", "role_account_without_domain_match", 40, catch_all
            )

        return VerificationResult(email, "valid", "ok", 100, catch_all)

    def _resolve_mx(self, domain: str) -> str:
        try:
            answer = dns.resolver.resolve(domain, "MX", lifetime=5.0, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return "no_mx"
        except dns.resolver.NoAnswer:
            return "no_mx"
        except Exception:
            return "error"
        return "has_mx" if len(answer) > 0 else "no_mx"

    async def _smtp_catch_all(self, domain: str) -> bool:
        if domain in _SMTP_CACHE:
            return _SMTP_CACHE[domain]
        try:
            mx_host = await asyncio.to_thread(_resolve_mx_host, domain)
            if mx_host is None:
                _SMTP_CACHE[domain] = False
                return False
            result = await asyncio.wait_for(self._probe_catch_all(domain, mx_host), timeout=10)
        except Exception:
            result = False
        _SMTP_CACHE[domain] = result
        return result

    async def _probe_catch_all(self, domain: str, mx_host: str) -> bool:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(mx_host, 25), timeout=5)
            try:
                greeting = await asyncio.wait_for(reader.readline(), timeout=5)
                if not greeting.startswith(b"220"):
                    return False

                writer.write(b"EHLO mailcheck.local\r\n")
                await writer.drain()
                while True:
                    line = await asyncio.wait_for(reader.readline(), timeout=5)
                    if not line or not line.startswith(b"250"):
                        return False
                    if line[3:4] != b"-":
                        break

                writer.write(b"MAIL FROM:<probe@mailcheck.invalid>\r\n")
                await writer.drain()
                while True:
                    line = await asyncio.wait_for(reader.readline(), timeout=5)
                    if not line or not line.startswith(b"250"):
                        return False
                    if line[3:4] != b"-":
                        break

                writer.write(f"RCPT TO:<mc-{secrets.token_hex(4)}@{domain}>\r\n".encode())
                await writer.drain()
                line = await asyncio.wait_for(reader.readline(), timeout=5)
                if not line:
                    return False
                try:
                    code = int(line.split()[0])
                except (ValueError, IndexError):
                    return False
                return code == 250
            finally:
                try:
                    writer.write(b"QUIT\r\n")
                    await writer.drain()
                except Exception:
                    pass
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        except Exception:
            return False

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
    DOMAIN_TYPOS,
    FREE_EMAIL_DOMAINS,
    PLACEHOLDER_DOMAINS,
    PLACEHOLDER_LOCAL_PARTS,
    ROLE_PREFIXES,
    TYPO_TARGET_DOMAINS,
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
    normalized = hostname.lower().strip(".")
    # removeprefix, no strip(): strip("www.") borra cualquier 'w' o '.' de los
    # extremos ("web.empresa.es" -> "eb.empresa.es", "wow.com" -> "ow.com").
    normalized = normalized.removeprefix("www.")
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


def _edit_distance_leq_1(a: str, b: str) -> bool:
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la > lb:
        a, b, la, lb = b, a, lb, la
    i = j = 0
    edited = False
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
            continue
        if edited:
            return False
        edited = True
        if la == lb:
            i += 1
        j += 1
    return True


def _is_disposable(domain: str) -> bool:
    parts = domain.split(".")
    return any(".".join(parts[i:]) in DISPOSABLE_DOMAINS for i in range(len(parts)))


def _looks_random(local: str) -> bool:
    # Cuenta alternancias letra<->dígito: los buzones tecleados al azar
    # ("a8f3k2j9x7q1") alternan mucho; "juan.perez2024" apenas.
    runs = 0
    prev = None
    for ch in local:
        kind = "d" if ch.isdigit() else "a" if ch.isalpha() else None
        if kind and prev and kind != prev:
            runs += 1
        prev = kind or prev
    return runs >= 5


def _suggest_domain(domain: str) -> str | None:
    if domain in DOMAIN_TYPOS:
        return DOMAIN_TYPOS[domain]
    if domain in FREE_EMAIL_DOMAINS or domain in DISPOSABLE_DOMAINS:
        return None
    for target in TYPO_TARGET_DOMAINS:
        if _edit_distance_leq_1(domain, target):
            return target
    return None


@dataclass
class VerificationResult:
    email: str
    status: str
    reason: str
    score: int
    catch_all: bool = False
    suggestion: str | None = None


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

        # Límites RFC 5321: local-part <= 64, dominio <= 255; sin puntos
        # consecutivos ni en los extremos del local part.
        if len(local) > 64 or len(domain) > 255:
            return VerificationResult(email, "invalid", "invalid_format", 0)
        if ".." in local or local.startswith(".") or local.endswith("."):
            return VerificationResult(email, "invalid", "invalid_format", 0)

        suggested = _suggest_domain(domain)
        if suggested:
            return VerificationResult(
                email, "risky", "domain_typo", 15, suggestion=f"{local}@{suggested}"
            )

        if _is_disposable(domain):
            return VerificationResult(email, "invalid", "disposable", 5)

        if local in PLACEHOLDER_LOCAL_PARTS or domain in PLACEHOLDER_DOMAINS:
            return VerificationResult(email, "invalid", "placeholder", 10)

        mx = _MX_CACHE.get(domain) or await asyncio.to_thread(self._resolve_mx, domain)
        # No cachear errores: un timeout puntual no debe contaminar el resto del lote.
        if mx != "error":
            _MX_CACHE[domain] = mx

        if mx == "no_mx":
            return VerificationResult(email, "invalid", "missing_mx", 0)

        if mx == "error":
            return VerificationResult(email, "risky", "dns_error", 60)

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

        if _looks_random(local):
            return VerificationResult(email, "risky", "suspicious_local_part", 50, catch_all)

        # En dominios catch-all el servidor acepta cualquier buzón: no podemos
        # confirmar que este exista, así que el score baja.
        return VerificationResult(email, "valid", "ok", 80 if catch_all else 100, catch_all)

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

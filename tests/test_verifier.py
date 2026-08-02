import pytest

from mailcheck.verifier import EmailVerifier, clear_dns_cache


@pytest.fixture(autouse=True)
def clear_cache():
    clear_dns_cache()
    yield
    clear_dns_cache()


async def test_invalid_format():
    result = await EmailVerifier(check_smtp=False).verify("no-es-un-email")
    assert result.status == "invalid"
    assert result.reason == "invalid_format"
    assert result.score == 0

    result = await EmailVerifier(check_smtp=False).verify("usuario@dominio")
    assert result.status == "invalid"
    assert result.reason == "invalid_format"


async def test_placeholder(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(check_smtp=False).verify("noreply@domain.com")
    assert result.status == "invalid"
    assert result.reason == "placeholder"


async def test_disposable(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(check_smtp=False).verify("test@mailinator.com")
    assert result.status == "invalid"
    assert result.reason == "disposable"
    assert result.score == 5


async def test_missing_mx(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "no_mx")
    result = await EmailVerifier(check_smtp=False).verify("juan@empresa-sin-mx.com")
    assert result.status == "invalid"
    assert result.reason == "missing_mx"
    assert result.score == 0


async def test_mx_error_is_risky(monkeypatch):
    # Un fallo DNS (timeout, SERVFAIL) no confirma nada: risky, no valid.
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "error")
    result = await EmailVerifier(check_smtp=False).verify("juan@empresa.com")
    assert result.status == "risky"
    assert result.reason == "dns_error"
    assert result.score == 60


async def test_role_without_website(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(check_smtp=False).verify("info@empresa.com")
    assert result.status == "risky"
    assert result.reason == "role_account_without_domain_match"
    assert result.score == 40


async def test_role_with_website(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(check_smtp=False).verify(
        "info@empresa.com", website="https://www.empresa.com"
    )
    assert result.status == "valid"
    assert result.reason == "role_account_on_company_domain"
    assert result.score == 90


async def test_role_with_company_domain(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(check_smtp=False).verify(
        "compras@empresa.com", company_domain="empresa.com"
    )
    assert result.status == "valid"
    assert result.reason == "role_account_on_company_domain"


async def test_free_email_b2b(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(check_smtp=False).verify("usuario@gmail.com")
    assert result.status == "risky"
    assert result.reason == "free_email_domain"
    assert result.score == 65


async def test_free_email_b2c(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    verifier = EmailVerifier(b2b=False, check_smtp=False)
    result = await verifier.verify("usuario@gmail.com")
    assert result.status == "valid"
    assert result.reason == "ok"


async def test_catch_all_flag(monkeypatch):
    async def fake(self, domain):
        return True

    monkeypatch.setattr(EmailVerifier, "_smtp_catch_all", fake)
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    verifier = EmailVerifier(check_smtp=True, b2b=False)
    result = await verifier.verify("juan@empresa.com")
    assert result.status == "valid"
    assert result.reason == "ok"
    assert result.catch_all is True


async def test_valid_ok(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(check_smtp=False).verify("juan@empresa.com")
    assert result.status == "valid"
    assert result.reason == "ok"
    assert result.score == 100


async def test_domain_typo_static(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(check_smtp=False).verify("juan@gmial.com")
    assert result.status == "risky"
    assert result.reason == "domain_typo"
    assert result.score == 15
    assert result.suggestion == "juan@gmail.com"


async def test_domain_typo_edit_distance(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(check_smtp=False).verify("ana@hotmaill.com")
    assert result.status == "risky"
    assert result.reason == "domain_typo"
    assert result.suggestion == "ana@hotmail.com"


async def test_no_typo_for_known_free_domain(monkeypatch):
    # mail.com está a distancia 1 de gmail.com pero es un proveedor real
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(b2b=False, check_smtp=False).verify("juan@mail.com")
    assert result.reason == "ok"
    assert result.suggestion is None


async def test_catch_all_lowers_score(monkeypatch):
    async def fake(self, domain):
        return True

    monkeypatch.setattr(EmailVerifier, "_smtp_catch_all", fake)
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(check_smtp=True, b2b=False).verify("juan@empresa.com")
    assert result.status == "valid"
    assert result.reason == "ok"
    assert result.catch_all is True
    assert result.score == 80


async def test_disposable_subdomain(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(check_smtp=False).verify("test@sub.mailinator.com")
    assert result.status == "invalid"
    assert result.reason == "disposable"


async def test_suspicious_local_part(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(check_smtp=False).verify("a8f3k2j9x7q1@empresa.com")
    assert result.status == "risky"
    assert result.reason == "suspicious_local_part"
    assert result.score == 50


async def test_normal_local_part_with_digits_ok(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "has_mx")
    result = await EmailVerifier(check_smtp=False).verify("juan.perez2024@empresa.com")
    assert result.status == "valid"
    assert result.reason == "ok"


async def test_dot_rules_in_local_part():
    for bad in ("juan..perez@empresa.com", ".juan@empresa.com", "juan.@empresa.com"):
        result = await EmailVerifier(check_smtp=False).verify(bad)
        assert result.status == "invalid", bad
        assert result.reason == "invalid_format", bad


async def test_dns_error_not_cached(monkeypatch):
    calls = {"n": 0}

    def fake_resolve(self, domain):
        calls["n"] += 1
        return "error" if calls["n"] == 1 else "has_mx"

    monkeypatch.setattr(EmailVerifier, "_resolve_mx", fake_resolve)
    verifier = EmailVerifier(check_smtp=False)
    first = await verifier.verify("juan@empresa.com")
    assert first.reason == "dns_error"
    second = await verifier.verify("juan@empresa.com")
    assert second.reason == "ok"
    assert calls["n"] == 2


async def test_rfc_length_limits():
    long_local = "a" * 65
    result = await EmailVerifier(check_smtp=False).verify(f"{long_local}@empresa.com")
    assert result.status == "invalid"
    assert result.reason == "invalid_format"

    long_domain = ("a" * 60 + ".") * 5 + "com"
    result = await EmailVerifier(check_smtp=False).verify(f"juan@{long_domain}")
    assert result.status == "invalid"
    assert result.reason == "invalid_format"

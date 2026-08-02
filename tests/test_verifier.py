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


async def test_mx_fail_open(monkeypatch):
    monkeypatch.setattr(EmailVerifier, "_resolve_mx", lambda self, domain: "error")
    result = await EmailVerifier(check_smtp=False).verify("juan@empresa.com")
    assert result.status == "valid"
    assert result.reason == "ok"
    assert result.score == 100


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

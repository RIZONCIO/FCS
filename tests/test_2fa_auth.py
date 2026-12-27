import sys

import pyotp
import pytest
from urllib.parse import parse_qs, unquote, urlparse

from core.authentication_service import verify_totp_code
from ui.qt.vault_page import build_totp_provisioning_uri


class MemoryKeyring:
    priority = 10
    values = {}

    @classmethod
    def get_keyring(cls):
        return cls

    @classmethod
    def set_password(cls, service, account, secret):
        cls.values[(service, account)] = secret

    @classmethod
    def get_password(cls, service, account):
        return cls.values.get((service, account))

    @classmethod
    def delete_password(cls, service, account):
        cls.values.pop((service, account), None)


@pytest.fixture
def memory_keyring(monkeypatch):
    MemoryKeyring.values = {}
    monkeypatch.setitem(sys.modules, "keyring", MemoryKeyring)


def test_totp_code_sanitization_and_verification(memory_keyring):
    secret = pyotp.random_base32()
    code = pyotp.TOTP(secret).now()
    formatted = f" {code[:3]} {code[3:]} "
    assert verify_totp_code(secret, formatted) is True
    assert verify_totp_code(secret, "000000") is False


def test_totp_secret_is_not_written_to_plaintext_file(monkeypatch, tmp_path, memory_keyring):
    from core.authentication_service import get_or_create_totp_secret

    secret_path = tmp_path / "chave_2fa.txt"
    secret = get_or_create_totp_secret(str(secret_path), lambda: True)
    assert len(secret) >= 32
    assert not secret_path.exists()


@pytest.mark.parametrize(
    "account_name",
    [
        "Cofre Pessoal",
        "Lucas Minhas Senhas",
        "Cofre Familiar",
        "José & Maria - Arquivos",
        "Dados 2026! @ Casa",
    ],
)
def test_totp_uri_uses_fixed_issuer_and_custom_account(account_name):
    secret = pyotp.random_base32()
    uri = build_totp_provisioning_uri(secret, account_name)
    parsed = urlparse(uri)

    assert parsed.scheme == "otpauth"
    assert parsed.netloc == "totp"
    assert unquote(parsed.path.lstrip("/")) == f"FortiCore Sentinel:{account_name}"
    assert parse_qs(parsed.query)["issuer"] == ["FortiCore Sentinel"]
    assert parse_qs(parsed.query)["secret"] == [secret]


def test_totp_uri_uses_safe_default_and_does_not_reuse_issuer_as_account():
    secret = pyotp.random_base32()
    uri = build_totp_provisioning_uri(secret, "")

    parsed = urlparse(uri)
    assert unquote(parsed.path.lstrip("/")) == "FortiCore Sentinel:Cofre Pessoal"
    assert parse_qs(parsed.query)["issuer"] == ["FortiCore Sentinel"]

import os
from pathlib import Path
import sys

from core.authentication_service import get_or_create_totp_secret
from core.security_state import SecurityState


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


def test_totp_exposed_file_is_removed_and_replaced(monkeypatch, tmp_path):
    legacy = tmp_path / "chave_2fa.txt"
    legacy.write_text("LEGACYCOMPROMISEDSEED", encoding="utf-8")
    memory = MemoryKeyring
    memory.values = {}
    monkeypatch.setitem(sys.modules, "keyring", memory)

    secret = get_or_create_totp_secret(
        str(legacy),
        lambda: False,
    )

    assert not legacy.exists()
    assert len(secret) >= 32


def test_security_state_key_is_not_persisted_in_vault_directory(monkeypatch, tmp_path):
    memory = MemoryKeyring
    memory.values = {}
    monkeypatch.setitem(sys.modules, "keyring", memory)

    state = SecurityState(str(tmp_path))
    state.save()

    assert not (tmp_path / ".authentication_security.key").exists()

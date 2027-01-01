import os
from pathlib import Path
import sys
import secrets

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


def test_secure_store_rejects_failed_write_without_silent_success():
    class FailingKeyring:
        priority = 10

        @classmethod
        def get_keyring(cls):
            return cls

        @classmethod
        def set_password(cls, service, account, secret):
            raise OSError("simulated write failure")

        @classmethod
        def get_password(cls, service, account):
            return None

        @classmethod
        def delete_password(cls, service, account):
            return None

    from utils.secure_secret_store import SecureSecretStore, SecureSecretStoreError

    store = SecureSecretStore(FailingKeyring)
    try:
        store.set("synthetic-account", "synthetic-secret")
    except SecureSecretStoreError:
        pass
    else:
        raise AssertionError("Uma falha de gravação não pode ser sinalizada como sucesso.")


def test_security_state_unavailable_is_fail_closed_not_real_corruption(monkeypatch, tmp_path):
    class FailingKeyring:
        priority = 10

        @classmethod
        def get_keyring(cls):
            return cls

        @classmethod
        def set_password(cls, service, account, secret):
            raise OSError("Credential Manager unavailable")

        @classmethod
        def get_password(cls, service, account):
            return None

        @classmethod
        def delete_password(cls, service, account):
            return None

    monkeypatch.setitem(sys.modules, "keyring", FailingKeyring)
    state = SecurityState(str(tmp_path))
    assert not state.integrity_valid
    assert state.load_failure["exception_type"] in {
        "SecurityStateUnavailable",
        "SecureSecretStoreError",
    }

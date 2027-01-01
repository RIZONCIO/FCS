import hashlib
import os
import sys
from unittest.mock import patch
import pytest

from core.authentication_service import hash_master_password, verify_master_password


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


@pytest.fixture(autouse=True)
def isolate_secret_store(monkeypatch):
    MemoryKeyring.values = {}
    monkeypatch.setitem(sys.modules, "keyring", MemoryKeyring)


def test_hash_senha_argon2id():
    password = "MinhaSenhaForte@2026"
    first = hash_master_password(password)
    second = hash_master_password(password)
    assert first.startswith("$argon2id$")
    assert first != second


def test_verificar_senha_argon2id(tmp_path):
    password = "SenhaArgon2@Correta"
    hash_file = tmp_path / "senha_mestre.txt"
    hash_file.write_text(hash_master_password(password), encoding="utf-8")
    assert verify_master_password(password, str(hash_file), str(tmp_path / "senha_mestre.txt.bak"))
    assert not verify_master_password(
        "SenhaErrada@123",
        str(hash_file),
        str(tmp_path / "senha_mestre.txt.bak"),
    )


def test_legacy_sha256_migrates_atomically(tmp_path):
    password = "SenhaLegada@SHA256"
    hash_file = tmp_path / "senha_mestre.txt"
    backup_file = tmp_path / "senha_mestre.txt.bak"
    legacy = hashlib.sha256(password.encode()).hexdigest()
    hash_file.write_text(legacy, encoding="utf-8")

    assert not verify_master_password("SenhaIncorreta", str(hash_file), str(backup_file))
    assert not backup_file.exists()

    assert verify_master_password(password, str(hash_file), str(backup_file))
    migrated = hash_file.read_text(encoding="utf-8").strip()
    assert migrated.startswith("$argon2id$")
    assert backup_file.read_text(encoding="utf-8").strip() == legacy
    assert verify_master_password(password, str(hash_file), str(backup_file))


def test_failed_active_hash_replace_preserves_legacy_hash(tmp_path):
    password = "SenhaLegada@SHA256"
    hash_file = tmp_path / "senha_mestre.txt"
    backup_file = tmp_path / "senha_mestre.txt.bak"
    legacy = hashlib.sha256(password.encode()).hexdigest()
    hash_file.write_text(legacy, encoding="utf-8")

    with patch("core.authentication_service.os.replace", side_effect=OSError("disk failure")):
        assert not verify_master_password(password, str(hash_file), str(backup_file))

    assert hash_file.read_text(encoding="utf-8").strip() == legacy
    assert not backup_file.exists()

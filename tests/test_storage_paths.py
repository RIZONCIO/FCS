import hashlib
import hmac
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

from utils import caminhos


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


def test_first_initialization_creates_fixed_windows_vault_directory(tmp_path):
    local_app_data = tmp_path / "Local"
    local_app_data.mkdir()

    with patch.dict(os.environ, {"LOCALAPPDATA": str(local_app_data)}, clear=False):
        with patch("utils.caminhos.get_legacy_vault_directory", return_value=tmp_path / "missing-old"):
            first = Path(caminhos.get_pasta_cofre())
            second = Path(caminhos.get_pasta_cofre())

    assert first == second
    assert first == local_app_data / "FortiCoreSentinel" / "Cofre"
    assert first.is_dir()


def test_python_execution_also_uses_local_app_data(tmp_path):
    local_app_data = tmp_path / "Local"
    local_app_data.mkdir()
    with patch.dict(os.environ, {"LOCALAPPDATA": str(local_app_data)}, clear=False), patch(
        "utils.caminhos.is_installed_application", return_value=False
    ), patch("utils.caminhos.get_legacy_vault_directory", return_value=tmp_path / "missing-old"):
        first = Path(caminhos.get_pasta_cofre())

    assert first == local_app_data / "FortiCoreSentinel" / "Cofre"
    assert not (tmp_path / "GGS" / "cofre").exists()


def test_two_windows_accounts_use_separate_vault_directories(tmp_path):
    account_one = tmp_path / "AccountOne"
    account_two = tmp_path / "AccountTwo"
    account_one.mkdir()
    account_two.mkdir()

    with patch.dict(os.environ, {"LOCALAPPDATA": str(account_one)}, clear=False), patch(
        "utils.caminhos.get_legacy_vault_directory", return_value=tmp_path / "missing-old"
    ):
        first = Path(caminhos.get_pasta_cofre())

    with patch.dict(os.environ, {"LOCALAPPDATA": str(account_two)}, clear=False), patch(
        "utils.caminhos.get_legacy_vault_directory", return_value=tmp_path / "missing-old"
    ):
        second = Path(caminhos.get_pasta_cofre())

    assert first != second
    assert first.parent.parent == account_one
    assert second.parent.parent == account_two


def test_legacy_migration_is_copy_only_and_preserves_source(tmp_path, monkeypatch):
    MemoryKeyring.values = {}
    monkeypatch.setitem(sys.modules, "keyring", MemoryKeyring)
    source = tmp_path / "legacy"
    destination = tmp_path / "Vault123456"
    source.mkdir()
    destination.mkdir()
    database = source / "forticore.kdbx"
    database.write_bytes(b"valid-looking-kdbx")
    key = b"K" * 32
    (source / ".hmac_key").write_bytes(key)
    (source / "forticore.kdbx.hmac").write_text(
        hmac.new(key, database.read_bytes(), hashlib.sha256).hexdigest(),
        encoding="utf-8",
    )
    (source / "senha_mestre.txt").write_text("$argon2id$synthetic", encoding="utf-8")
    from core.security_state import SecurityState

    state = SecurityState(str(source))
    state.save()
    (source / "backups").mkdir()
    (source / "backups" / "saved.kdbx").write_bytes(b"backup")

    assert caminhos.migrate_legacy_directory(source, destination)
    assert database.exists()
    assert (destination / "forticore.kdbx").read_bytes() == database.read_bytes()
    assert (destination / "backups" / "saved.kdbx").exists()
    assert (destination / ".migration-backup" / "forticore.kdbx").exists()
    assert json.loads((destination / "migration.json").read_text())["status"] == "completed"


def test_migration_failure_preserves_source(tmp_path):
    source = tmp_path / "legacy"
    destination = tmp_path / "Vault123456"
    source.mkdir()
    destination.mkdir()
    (source / "forticore.kdbx").write_bytes(b"corrupt")
    (source / "forticore.kdbx.hmac").write_text("0" * 64, encoding="utf-8")
    (source / ".hmac_key").write_bytes(b"K" * 32)

    assert not caminhos.migrate_legacy_directory(source, destination)
    assert (source / "forticore.kdbx").exists()
    assert json.loads((destination / "migration.json").read_text())["status"] == "failed"


def test_existing_destination_with_different_data_is_not_overwritten(tmp_path):
    source = tmp_path / "legacy"
    destination = tmp_path / "Vault123456"
    source.mkdir()
    destination.mkdir()
    (source / "app_config.json").write_text("source", encoding="utf-8")
    (destination / "app_config.json").write_text("destination", encoding="utf-8")

    assert not caminhos.migrate_legacy_directory(source, destination)
    assert (source / "app_config.json").read_text() == "source"
    assert (destination / "app_config.json").read_text() == "destination"

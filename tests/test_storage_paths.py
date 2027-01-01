import hashlib
import hmac
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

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
    assert first == local_app_data / "FortiCore Sentinel" / "Vault176235"
    assert first.is_dir()


def test_python_execution_also_uses_local_app_data(tmp_path):
    local_app_data = tmp_path / "Local"
    local_app_data.mkdir()
    with patch.dict(os.environ, {"LOCALAPPDATA": str(local_app_data)}, clear=False), patch(
        "utils.caminhos.is_installed_application", return_value=False
    ), patch("utils.caminhos.get_legacy_vault_directory", return_value=tmp_path / "missing-old"):
        first = Path(caminhos.get_pasta_cofre())

    assert first == local_app_data / "FortiCore Sentinel" / "Vault176235"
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
    assert (destination / ".hmac_key").exists() is False
    assert (source / ".hmac_key").exists()
    assert json.loads((destination / "migration.json").read_text())["status"] == "completed"


def test_vault_path_migrates_existing_local_app_data_without_empty_fallback(
    tmp_path, monkeypatch
):
    local_app_data = tmp_path / "Local"
    old_vault = local_app_data / "FortiCoreSentinel" / "Cofre"
    old_vault.mkdir(parents=True)
    database = old_vault / "forticore.kdbx"
    database.write_bytes(b"synthetic-database")
    key = b"K" * 32
    (old_vault / ".hmac_key").write_bytes(key)
    (old_vault / "forticore.kdbx.hmac").write_text(
        hmac.new(key, database.read_bytes(), hashlib.sha256).hexdigest(),
        encoding="utf-8",
    )
    (old_vault / "senha_mestre.txt").write_text("$argon2id$synthetic")
    monkeypatch.setitem(sys.modules, "keyring", MemoryKeyring)
    MemoryKeyring.values = {}
    from core.security_state import SecurityState

    SecurityState(str(old_vault)).save()

    with patch.dict(os.environ, {"LOCALAPPDATA": str(local_app_data)}, clear=False):
        with patch(
            "utils.caminhos.get_legacy_vault_directory",
            return_value=tmp_path / "missing-install-vault",
        ):
            migrated = Path(caminhos.get_pasta_cofre())

    assert migrated == local_app_data / "FortiCore Sentinel" / "Vault176235"
    assert (migrated / "forticore.kdbx").read_bytes() == database.read_bytes()
    assert database.exists()


def test_failed_discovery_does_not_return_an_empty_new_vault(tmp_path):
    local_app_data = tmp_path / "Local"
    old_vault = local_app_data / "FortiCoreSentinel" / "Cofre"
    old_vault.mkdir(parents=True)
    (old_vault / "forticore.kdbx").write_bytes(b"existing-vault")

    with patch.dict(os.environ, {"LOCALAPPDATA": str(local_app_data)}, clear=False):
        with patch(
            "utils.caminhos.get_legacy_vault_directory",
            return_value=old_vault,
        ):
            with pytest.raises(OSError, match="migração do cofre existente falhou"):
                caminhos.get_pasta_cofre()

    assert (old_vault / "forticore.kdbx").exists()
    assert not (local_app_data / "FortiCore Sentinel" / "Vault176235" / "forticore.kdbx").exists()


def test_python_interpreter_sibling_cofre_is_not_treated_as_user_data(tmp_path):
    local_app_data = tmp_path / "Local"
    local_app_data.mkdir()
    interpreter_directory = tmp_path / "Python" / "Lib" / "site-packages" / "pytest"
    interpreter_vault = interpreter_directory / "cofre"
    interpreter_vault.mkdir(parents=True)
    (interpreter_vault / "app_config.json").write_text(
        '{"environment": "unrelated"}', encoding="utf-8"
    )
    with patch.dict(
        os.environ,
        {"LOCALAPPDATA": str(local_app_data), "FORTICORE_USER_DATA": ""},
        clear=False,
    ), patch.object(
        sys, "argv", [str(interpreter_directory / "pytest.exe")]
    ), patch(
        "utils.caminhos.get_legacy_vault_directory",
        return_value=tmp_path / "missing-legacy",
    ):
        resolved = Path(caminhos.get_pasta_cofre())

    assert resolved == local_app_data / "FortiCore Sentinel" / "Vault176235"
    assert not (resolved / "app_config.json").exists()
    assert (interpreter_vault / "app_config.json").exists()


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


def test_failed_secret_migration_leaves_no_plaintext_key_in_destination(
    tmp_path, monkeypatch
):
    class UnavailableKeyring:
        priority = 0

        @classmethod
        def get_keyring(cls):
            return cls

    source = tmp_path / "legacy"
    destination = tmp_path / "Vault176235"
    source.mkdir()
    destination.mkdir()
    database = source / "forticore.kdbx"
    database.write_bytes(b"synthetic-database")
    key = b"K" * 32
    (source / ".hmac_key").write_bytes(key)
    (source / "forticore.kdbx.hmac").write_text(
        hmac.new(key, database.read_bytes(), hashlib.sha256).hexdigest(),
        encoding="utf-8",
    )
    monkeypatch.setitem(sys.modules, "keyring", UnavailableKeyring)

    assert not caminhos.migrate_legacy_directory(source, destination)
    assert not (destination / "forticore.kdbx").exists()
    assert not (destination / ".hmac_key").exists()
    assert (source / ".hmac_key").exists()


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

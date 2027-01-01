import os
import hashlib
import hmac
import json
import shutil
import sys
import pytest
import pyotp
from unittest.mock import patch
from core.keepass_manager import KeePassManager
from core.authentication_service import AuthenticationService
from utils.secure_secret_store import SecureSecretStore


class TestKeyring:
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
    TestKeyring.values = {}
    monkeypatch.setitem(sys.modules, "keyring", TestKeyring)


@pytest.fixture
def temp_vault_dir(tmp_path):
    """Cria um diretório temporário isolado para testes de cofre."""
    vault_dir = tmp_path / "temp_cofre"
    vault_dir.mkdir()
    return str(vault_dir)


def test_create_and_verify_valid_vault(temp_vault_dir):
    """Testa criação legítima e integridade de novo cofre."""
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("tkinter.messagebox.showinfo"), \
         patch("tkinter.messagebox.showerror"), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"):
        
        manager = KeePassManager()
        assert manager.create_database() is True
        assert os.path.exists(manager.db_path)
        assert not os.path.exists(manager.hmac_key_path)
        assert len(manager._get_hmac_key()) >= 32
        assert os.path.exists(manager.db_path + ".hmac")

        # Verifica integridade
        assert manager._verify_database_integrity() is True


def test_create_does_not_overwrite_an_existing_vault(temp_vault_dir):
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"), \
         patch("core.keepass_manager.KeePassManager._auto_backup_enabled", return_value=False), \
         patch("core.keepass_manager.KeePassManager._notify"):
        manager = KeePassManager()
        assert manager.create_database()
        with open(manager.db_path, "rb") as database_file:
            original_database = database_file.read()
        with open(manager.db_path + ".hmac", "rb") as hmac_file:
            original_hmac = hmac_file.read()

        assert manager.create_database() is False
        with open(manager.db_path, "rb") as database_file:
            assert database_file.read() == original_database
        with open(manager.db_path + ".hmac", "rb") as hmac_file:
            assert hmac_file.read() == original_hmac


def test_creation_failure_removes_staged_vault_and_new_hmac_key(temp_vault_dir):
    account = SecureSecretStore.account("database-hmac", temp_vault_dir)
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"), \
         patch("core.keepass_manager.KeePassManager._auto_backup_enabled", return_value=False), \
         patch("core.keepass_manager.KeePassManager._close_auth_session", return_value=True), \
         patch("core.keepass_manager.KeePassManager._notify"), \
         patch("pykeepass.create_database", side_effect=OSError("simulated write failure")):
        manager = KeePassManager()
        assert manager.create_database() is False

    assert not os.path.exists(manager.db_path)
    assert not os.path.exists(manager.db_path + ".hmac")
    assert SecureSecretStore().get(account) is None
    assert not os.path.exists(os.path.join(temp_vault_dir, ".vault-create.lock"))


def test_hmac_protection_failure_fails_closed_without_creating_database(
    temp_vault_dir, monkeypatch
):
    class FailingWriteKeyring:
        priority = 10

        @classmethod
        def get_keyring(cls):
            return cls

        @classmethod
        def get_password(cls, service, account):
            return None

        @classmethod
        def set_password(cls, service, account, secret):
            error = OSError(8, "simulated Credential Manager resource error")
            error.winerror = 8
            raise error

        @classmethod
        def delete_password(cls, service, account):
            return None

    monkeypatch.setitem(sys.modules, "keyring", FailingWriteKeyring)
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"), \
         patch("core.keepass_manager.KeePassManager._auto_backup_enabled", return_value=False), \
         patch("core.keepass_manager.KeePassManager._close_auth_session", return_value=True), \
         patch("core.keepass_manager.KeePassManager._notify"):
        manager = KeePassManager()
        assert manager.create_database() is False

    assert not os.path.exists(manager.db_path)
    assert not os.path.exists(manager.db_path + ".hmac")
    assert not os.path.exists(manager.hmac_key_path)
    assert not os.path.exists(os.path.join(temp_vault_dir, ".vault-create.lock"))


def test_post_commit_notification_failure_keeps_validated_vault(temp_vault_dir):
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"), \
         patch("core.keepass_manager.KeePassManager._auto_backup_enabled", return_value=False), \
         patch("core.keepass_manager.KeePassManager._close_auth_session", return_value=True), \
         patch("core.keepass_manager.KeePassManager._notify"), \
         patch(
             "core.keepass_manager.KeePassManager._notify_database_opened",
             side_effect=RuntimeError("simulated notification error"),
         ):
        manager = KeePassManager()
        assert manager.create_database() is False

    assert os.path.exists(manager.db_path)
    assert os.path.exists(manager.db_path + ".hmac")
    assert manager._verify_database_integrity()


def test_stale_creation_journal_removes_only_matching_partial_files(
    temp_vault_dir
):
    database = os.path.join(temp_vault_dir, "forticore.kdbx")
    signature = database + ".hmac"
    database_bytes = b"partial synthetic KDBX"
    with open(database, "wb") as file:
        file.write(database_bytes)
    journal_path = os.path.join(temp_vault_dir, ".vault-create.lock")
    with open(journal_path, "w", encoding="utf-8") as file:
        json.dump(
            {
                "version": 1,
                "pid": 99999999,
                "state": "ready",
                "created_hmac_key": False,
                "database_sha256": hashlib.sha256(database_bytes).hexdigest(),
                "hmac_sha256": hashlib.sha256(b"signature").hexdigest(),
            },
            file,
        )

    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("core.keepass_manager.os.kill", side_effect=ProcessLookupError):
        KeePassManager()

    assert not os.path.exists(database)
    assert not os.path.exists(signature)
    assert not os.path.exists(journal_path)


def test_stale_creation_journal_preserves_unrecognized_files(temp_vault_dir):
    database = os.path.join(temp_vault_dir, "forticore.kdbx")
    database_bytes = b"file not matching the interrupted transaction"
    with open(database, "wb") as file:
        file.write(database_bytes)
    journal_path = os.path.join(temp_vault_dir, ".vault-create.lock")
    with open(journal_path, "w", encoding="utf-8") as file:
        json.dump(
            {
                "version": 1,
                "pid": 99999999,
                "state": "ready",
                "created_hmac_key": False,
                "database_sha256": hashlib.sha256(b"different file").hexdigest(),
                "hmac_sha256": hashlib.sha256(b"signature").hexdigest(),
            },
            file,
        )

    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("core.keepass_manager.os.kill", side_effect=ProcessLookupError):
        with pytest.raises(RuntimeError, match="não o removerá"):
            KeePassManager()

    with open(database, "rb") as file:
        assert file.read() == database_bytes
    assert os.path.exists(journal_path)


def test_stale_journal_never_deletes_complete_vault_when_key_store_is_unavailable(
    temp_vault_dir, monkeypatch
):
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"), \
         patch("core.keepass_manager.KeePassManager._auto_backup_enabled", return_value=False), \
         patch("core.keepass_manager.KeePassManager._notify"):
        manager = KeePassManager()
        assert manager.create_database()

    account = SecureSecretStore.account("database-hmac", temp_vault_dir)
    key = bytes.fromhex(SecureSecretStore().get(account))
    with open(manager.db_path, "rb") as file:
        database_bytes = file.read()
    with open(manager.db_path + ".hmac", "rb") as file:
        signature_bytes = file.read()
    journal_path = os.path.join(temp_vault_dir, ".vault-create.lock")
    with open(journal_path, "w", encoding="utf-8") as file:
        json.dump(
            {
                "version": 1,
                "pid": 99999999,
                "state": "ready",
                "created_hmac_key": True,
                "key_fingerprint": hashlib.sha256(key).hexdigest(),
                "database_sha256": hashlib.sha256(database_bytes).hexdigest(),
                "hmac_sha256": hashlib.sha256(signature_bytes).hexdigest(),
            },
            file,
        )

    class UnavailableKeyring:
        priority = 0

        @classmethod
        def get_keyring(cls):
            return cls

    monkeypatch.setitem(sys.modules, "keyring", UnavailableKeyring)
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("core.keepass_manager.os.kill", side_effect=ProcessLookupError):
        with pytest.raises(RuntimeError, match="dados foram preservados"):
            KeePassManager()

    with open(manager.db_path, "rb") as file:
        assert file.read() == database_bytes
    with open(manager.db_path + ".hmac", "rb") as file:
        assert file.read() == signature_bytes
    assert os.path.exists(journal_path)


def test_tampered_vault_integrity_failure(temp_vault_dir):
    """Testa que arquivo de cofre adulterado é rejeitado e HMAC NÃO é regenerado."""
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("tkinter.messagebox.showinfo"), \
         patch("tkinter.messagebox.showerror"), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"):
        
        manager = KeePassManager()
        assert manager.create_database() is True
        manager.close_database()

        # Salva o HMAC legítimo original
        hmac_path = manager.db_path + ".hmac"
        with open(hmac_path, "r") as f:
            original_hmac = f.read().strip()

        # Adulterar o arquivo .kdbx
        with open(manager.db_path, "ab") as f:
            f.write(b"TAMPERED_BYTES_ADDED")

        # Verificar integridade estrita
        assert manager._verify_database_integrity() is False

        # Tentar abrir deve falhar e NÃO deve sobrescrever o HMAC original
        opened = manager.open_database()
        assert opened is False
        assert manager.db is None

        with open(hmac_path, "r") as f:
            current_hmac = f.read().strip()
        assert current_hmac == original_hmac  # HMAC não foi regenerado sobre dados adulterados!


def test_missing_hmac_file_on_existing_vault(temp_vault_dir):
    """Testa que cofre existente com HMAC ausente não é aceito automaticamente nem assinado."""
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("tkinter.messagebox.showinfo"), \
         patch("tkinter.messagebox.showerror"), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"):
        
        manager = KeePassManager()
        assert manager.create_database() is True
        manager.close_database()

        # Deletar arquivo HMAC
        hmac_path = manager.db_path + ".hmac"
        os.remove(hmac_path)
        assert not os.path.exists(hmac_path)

        # Deve falhar na verificação de integridade
        assert manager._verify_database_integrity() is False

        # Tentativa de abertura deve ser bloqueada e NÃO criar novo HMAC
        opened = manager.open_database()
        assert opened is False
        assert manager.db is None
        assert not os.path.exists(hmac_path)  # Não regenerou automaticamente


def test_corrupted_hmac_file_rejected(temp_vault_dir):
    """Testa que arquivo HMAC corrompido, vazio ou ilegível é rejeitado."""
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("tkinter.messagebox.showinfo"), \
         patch("tkinter.messagebox.showerror"), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"):
        
        manager = KeePassManager()
        assert manager.create_database() is True
        manager.close_database()

        hmac_path = manager.db_path + ".hmac"
        tmp_hmac = hmac_path + ".test"
        
        # Teste com HMAC vazio
        with open(tmp_hmac, "w") as f:
            f.write("")
        os.replace(tmp_hmac, hmac_path)
        assert manager._verify_database_integrity() is False
        assert manager.open_database() is False

        # Teste com HMAC de tamanho incorreto/inválido
        with open(tmp_hmac, "w") as f:
            f.write("corrupted_short_hmac")
        os.replace(tmp_hmac, hmac_path)
        assert manager._verify_database_integrity() is False
        assert manager.open_database() is False


def test_missing_hmac_key_on_existing_vault(temp_vault_dir):
    """Testa que cofre existente sem chave HMAC não gera nova chave silenciosamente."""
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("tkinter.messagebox.showinfo"), \
         patch("tkinter.messagebox.showerror"), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"):
        
        manager = KeePassManager()
        assert manager.create_database() is True
        manager.close_database()

        # Remover a chave protegida do cofre seguro
        account = SecureSecretStore.account("database-hmac", temp_vault_dir)
        SecureSecretStore().delete(account)

        # Nova instância do manager
        manager2 = KeePassManager()
        assert manager2._verify_database_integrity() is False
        with pytest.raises(FileNotFoundError):
            manager2._ensure_hmac_key(creating_new=False)
        assert not os.path.exists(manager2.hmac_key_path)


def test_restore_database_procedure(temp_vault_dir, tmp_path):
    """Testa procedimento legítimo de recuperação/restauração de backup."""
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    backup_file = str(backup_dir / "vault_backup.kdbx")

    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("tkinter.messagebox.showinfo"), \
         patch("tkinter.messagebox.showerror"), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"):
        
        manager = KeePassManager()
        assert manager.create_database() is True
        authentication = AuthenticationService(temp_vault_dir)
        secret = authentication.get_or_create_totp_secret()
        authentication.configure_vault(
            "Cofre de Teste",
            "SenhaSegura@12345",
            "SenhaSegura@12345",
            pyotp.TOTP(secret).now(),
        )
        
        # Criar backup válido
        assert manager.backup_database(backup_file) is True
        assert os.path.exists(backup_file)
        assert os.path.exists(backup_file + ".hmac")
        assert os.path.exists(backup_file + ".recovery")

        # Corromper cofre principal
        with open(manager.db_path, "wb") as f:
            f.write(b"CORRUPTED_PRIMARY_VAULT")
        assert manager._verify_database_integrity() is False

        # Restaurar backup legítimo
        assert manager.restore_database(
            backup_file,
            master_password="SenhaSegura@12345",
            totp_code=pyotp.TOTP(secret).now(),
        ) is True
        assert manager._verify_database_integrity() is True

        tampered_backup = str(backup_dir / "tampered_backup.kdbx")
        for suffix in ("", ".hmac"):
            shutil.copy2(backup_file + suffix, tampered_backup + suffix)
        with open(tampered_backup, "ab") as f:
            f.write(b"TAMPERED_BACKUP")
        with open(manager.db_path, "rb") as f:
            current_database = f.read()

        assert manager.restore_database(tampered_backup) is False
        with open(manager.db_path, "rb") as f:
            assert f.read() == current_database


def test_incomplete_recovery_package_is_rejected(temp_vault_dir, tmp_path):
    backup_file = str(tmp_path / "incomplete.kdbx")
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("tkinter.messagebox.showinfo"), \
         patch("tkinter.messagebox.showerror"), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"):
        manager = KeePassManager()
        assert manager.create_database()
        authentication = AuthenticationService(temp_vault_dir)
        secret = authentication.get_or_create_totp_secret()
        authentication.configure_vault(
            "Cofre de Teste",
            "SenhaSegura@12345",
            "SenhaSegura@12345",
            pyotp.TOTP(secret).now(),
        )
        assert manager.backup_database(backup_file)
        os.remove(backup_file + ".recovery")
        assert manager.restore_database(
            backup_file,
            master_password="SenhaSegura@12345",
            totp_code=pyotp.TOTP(secret).now(),
        ) is False


def test_wrong_recovery_password_is_rejected(temp_vault_dir, tmp_path):
    backup_file = str(tmp_path / "wrong-password.kdbx")
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("tkinter.messagebox.showinfo"), \
         patch("tkinter.messagebox.showerror"), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"):
        manager = KeePassManager()
        assert manager.create_database()
        authentication = AuthenticationService(temp_vault_dir)
        secret = authentication.get_or_create_totp_secret()
        authentication.configure_vault(
            "Cofre de Teste",
            "SenhaSegura@12345",
            "SenhaSegura@12345",
            pyotp.TOTP(secret).now(),
        )
        assert manager.backup_database(backup_file)
        assert manager.restore_database(
            backup_file,
            master_password="SenhaIncorreta@123",
            totp_code=pyotp.TOTP(secret).now(),
        ) is False


def test_wrong_totp_is_rejected(temp_vault_dir, tmp_path):
    backup_file = str(tmp_path / "wrong-totp.kdbx")
    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("tkinter.messagebox.showinfo"), \
         patch("tkinter.messagebox.showerror"), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"):
        manager = KeePassManager()
        assert manager.create_database()
        authentication = AuthenticationService(temp_vault_dir)
        secret = authentication.get_or_create_totp_secret()
        authentication.configure_vault(
            "Cofre de Teste",
            "SenhaSegura@12345",
            "SenhaSegura@12345",
            pyotp.TOTP(secret).now(),
        )
        assert manager.backup_database(backup_file)
        assert manager.restore_database(
            backup_file,
            master_password="SenhaSegura@12345",
            totp_code="000000",
        ) is False


def test_automatic_backup_contains_database_and_integrity_sidecars(temp_vault_dir):
    class BackupConfig:
        @staticmethod
        def get(key, default=None):
            return True if key == "auto_backup" else default

    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("tkinter.messagebox.showinfo"), \
         patch("tkinter.messagebox.showerror"), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"):
        manager = KeePassManager(config_manager=BackupConfig())
        assert manager.create_database() is True

        backup_dir = os.path.join(temp_vault_dir, "backups")
        backups = [name for name in os.listdir(backup_dir) if name.endswith(".fcbak")]
        assert len(backups) == 1
        backup_path = os.path.join(backup_dir, backups[0])
        assert os.path.isfile(backup_path)
        assert os.path.getsize(backup_path) > 0


def test_backup_copy_never_overwrites_existing_files(temp_vault_dir, tmp_path):
    backup_path = tmp_path / "existing.kdbx"
    backup_path.write_bytes(b"keep existing contents")
    (tmp_path / "existing.kdbx.hmac").write_bytes(b"existing signature")

    with patch("core.keepass_manager.get_pasta_cofre", return_value=temp_vault_dir), \
         patch("tkinter.messagebox.showinfo"), \
         patch("tkinter.messagebox.showerror"), \
         patch("core.keepass_manager.KeePassManager._get_master_password", return_value="SenhaSegura@12345"):
        manager = KeePassManager()
        assert manager.create_database() is True
        assert manager.backup_database(str(backup_path)) is False

    assert backup_path.read_bytes() == b"keep existing contents"
    assert (tmp_path / "existing.kdbx.hmac").read_bytes() == b"existing signature"

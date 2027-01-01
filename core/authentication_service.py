"""Authentication primitives shared by the Qt and legacy interfaces."""

import base64
import hashlib
import hmac
import os
import tempfile
from typing import Callable, Dict, Optional

import argon2
import pyotp

from utils.caminhos import get_pasta_cofre
from utils.secure_secret_store import SecureSecretStore, SecureSecretStoreError


_HASHER = argon2.PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    type=argon2.Type.ID,
)


def _password_integrity_key(vault_directory: str) -> bytes:
    account = SecureSecretStore.account("master-password-hmac", vault_directory)
    store = SecureSecretStore()
    protected = store.get(account)
    if protected:
        try:
            key = bytes.fromhex(protected)
            if len(key) >= 32:
                return key
        except ValueError:
            pass
    key = os.urandom(32)
    store.set(account, key.hex())
    return key


def _ensure_password_integrity(password_hash: str, hash_path: str) -> None:
    vault_directory = os.path.dirname(os.path.abspath(hash_path))
    key = _password_integrity_key(vault_directory)
    integrity_path = hash_path + ".integrity"
    envelope = {
        "version": 1,
        "algorithm": "argon2id",
        "hash": password_hash,
        "hmac": hmac.new(
            key,
            f"v1:argon2id:{password_hash}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest(),
    }
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=vault_directory,
            prefix=".senha-mestre-integrity-",
            suffix=".tmp",
            delete=False,
        ) as file:
            temp_path = file.name
            import json
            json.dump(envelope, file, sort_keys=True)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp_path, integrity_path)
        temp_path = None
    finally:
        if temp_path:
            try:
                os.unlink(temp_path)
            except OSError:
                pass


def hash_master_password(password: str) -> str:
    return _HASHER.hash(password)


def verify_master_password(password: str, hash_path: str, backup_path: str) -> bool:
    if not os.path.exists(hash_path):
        return False

    try:
        with open(hash_path, "r", encoding="utf-8") as file:
            stored_hash = file.read().strip()
    except OSError:
        return False

    if not stored_hash:
        return False
    if stored_hash.startswith("$argon2"):
        try:
            if not _HASHER.verify(stored_hash, password):
                return False
            try:
                _ensure_password_integrity(stored_hash, hash_path)
            except (OSError, SecureSecretStoreError):
                pass
            return True
        except Exception:
            return False

    try:
        store = SecureSecretStore()
        format_account = SecureSecretStore.account(
            "master-password-format", os.path.dirname(os.path.abspath(hash_path))
        )
        if store.get(format_account) == "argon2id":
            return False
    except SecureSecretStoreError:
        pass

    integrity_path = hash_path + ".integrity"
    if os.path.exists(integrity_path):
        return False

    legacy_hash = hashlib.sha256(password.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(legacy_hash, stored_hash.lower()):
        return False

    migrated_hash = hash_master_password(password)
    hash_directory = os.path.dirname(os.path.abspath(hash_path))
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=hash_directory,
            prefix=".senha-mestre-",
            suffix=".tmp",
            delete=False,
        ) as file:
            temp_path = file.name
            file.write(migrated_hash)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp_path, hash_path)
        temp_path = None
        if os.name != "nt":
            os.chmod(hash_path, 0o600)
        _ensure_password_integrity(migrated_hash, hash_path)
        store = SecureSecretStore()
        format_account = SecureSecretStore.account(
            "master-password-format", os.path.dirname(os.path.abspath(hash_path))
        )
        store.set(format_account, "argon2id")
    except (OSError, SecureSecretStoreError) as error:
        print(f"Aviso: Não foi possível migrar hash para Argon2id: {error}")
        if temp_path:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
        return False

    try:
        if not os.path.exists(backup_path):
            with open(backup_path, "x", encoding="utf-8") as backup:
                backup.write(stored_hash)
            if os.name != "nt":
                os.chmod(backup_path, 0o600)
    except OSError as error:
        print(f"Aviso: Hash legado migrado, mas backup reversível não pôde ser criado: {error}")
    return True


def get_or_create_totp_secret(
    secret_path: str, is_first_setup: Callable[[], bool]
) -> str:
    vault_directory = os.path.dirname(os.path.abspath(secret_path))
    account = SecureSecretStore.account("totp-secret", vault_directory)
    store = SecureSecretStore()
    protected = store.get(account)
    if protected:
        try:
            base64.b32decode(protected, casefold=True)
            return protected
        except Exception as error:
            raise ValueError("Chave 2FA protegida corrompida.") from error

    if os.path.exists(secret_path):
        try:
            os.unlink(secret_path)
        except OSError as error:
            raise SecureSecretStoreError(
                "Não foi possível remover a chave 2FA exposta."
            ) from error

    if not is_first_setup() and not os.path.exists(secret_path):
        # Generate a replacement only after setup re-enrollment is performed.
        # Until a valid code is verified, no authentication fallback is created.
        secret = pyotp.random_base32()
        try:
            store.set(account, secret)
        except SecureSecretStoreError:
            raise
        return secret

    secret = pyotp.random_base32()
    store.set(account, secret)
    return secret


def verify_totp_code(secret: str, code: str) -> bool:
    normalized_code = "".join(character for character in str(code) if character.isdigit())
    return len(normalized_code) == 6 and pyotp.TOTP(secret).verify(
        normalized_code, valid_window=1
    )


def read_vault_configuration(config_path: str) -> Dict[str, str]:
    if not os.path.exists(config_path):
        return {}
    config = {}
    with open(config_path, "r", encoding="utf-8") as file:
        for line in file:
            if "=" in line:
                key, value = line.strip().split("=", 1)
                config[key] = value
    return config


def save_vault_configuration(
    config_path: str,
    password_path: str,
    vault_name: str,
    password_hash: Optional[str] = None,
) -> None:
    with open(config_path, "w", encoding="utf-8") as file:
        file.write(f"nome_cofre={vault_name}\nconfigurado=true")
    if password_hash:
        directory = os.path.dirname(os.path.abspath(password_path))
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                dir=directory,
                prefix=".senha-mestre-",
                suffix=".tmp",
                delete=False,
            ) as file:
                temp_path = file.name
                file.write(password_hash)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp_path, password_path)
            temp_path = None
            if os.name != "nt":
                os.chmod(password_path, 0o600)
            _ensure_password_integrity(password_hash, password_path)
            store = SecureSecretStore()
            format_account = SecureSecretStore.account(
                "master-password-format", directory
            )
            store.set(format_account, "argon2id")
        except Exception:
            if temp_path:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass
            raise


def is_first_setup(config_path: str, database_path: str) -> bool:
    if os.path.exists(database_path):
        return False
    return read_vault_configuration(config_path).get("configurado") != "true"


class AuthenticationService:
    """Owns the existing Argon2id/TOTP state without a GUI dependency."""

    def __init__(self, vault_directory=None):
        self.vault_directory = vault_directory or get_pasta_cofre()
        self.database_path = os.path.join(self.vault_directory, "forticore.kdbx")
        self.secret_path = os.path.join(self.vault_directory, "chave_2fa.txt")
        self.config_path = os.path.join(self.vault_directory, "config_cofre.txt")
        self.password_path = os.path.join(self.vault_directory, "senha_mestre.txt")
        self.password_backup_path = self.password_path + ".bak"
        self.session_active = False
        from core.authentication_guard import AuthenticationGuard

        self.guard = AuthenticationGuard(
            self.vault_directory,
            self.verify_master_password_unguarded,
            self.verify_totp,
        )
        self.recovery_key = None

    def verify_master_password_unguarded(self, password: str) -> bool:
        return verify_master_password(
            password, self.password_path, self.password_backup_path
        )

    def is_first_setup(self) -> bool:
        return is_first_setup(self.config_path, self.database_path)

    def get_or_create_totp_secret(self) -> str:
        return get_or_create_totp_secret(self.secret_path, self.is_first_setup)

    def totp_status(self) -> str:
        account = SecureSecretStore.account("totp-secret", self.vault_directory)
        try:
            secret = SecureSecretStore().get(account)
        except SecureSecretStoreError:
            return "unavailable"
        if not secret:
            if os.path.exists(self.secret_path):
                return "requires_reenrollment"
            return "missing"
        try:
            base64.b32decode(secret, casefold=True)
        except Exception:
            return "invalid"
        return "configured"

    def password_hash_status(self) -> str:
        if not os.path.exists(self.password_path):
            return "missing"
        try:
            with open(self.password_path, "r", encoding="utf-8") as file:
                password_hash = file.read().strip()
        except OSError:
            return "unreadable"
        if password_hash.startswith("$argon2id$"):
            return "argon2id"
        if len(password_hash) == 64 and all(
            character in "0123456789abcdefABCDEF" for character in password_hash
        ):
            return "legacy_sha256"
        return "invalid"

    def verify_totp(self, code: str, activate_session: bool = True) -> bool:
        account = SecureSecretStore.account("totp-secret", self.vault_directory)
        try:
            secret = SecureSecretStore().get(account)
        except SecureSecretStoreError:
            return False
        if not secret:
            return False
        verified = verify_totp_code(secret, code)
        if verified and activate_session:
            self.session_active = True
        return verified

    def verify_master_password(self, password: str) -> bool:
        return self.guard.verify_password(password)

    def get_authentication_status(self):
        return self.guard.status()

    def ensure_captcha(self):
        return self.guard.ensure_captcha()

    def verify_captcha(self, answer: str) -> bool:
        return self.guard.verify_captcha(answer)

    def generate_pow_challenge(self):
        return self.guard.generate_pow()

    def verify_pow_solution(self, challenge: str, nonce: str) -> bool:
        return self.guard.verify_pow(challenge, nonce)

    def verify_complete_authentication(
        self, password: str, totp_code: str, activate_session: bool = True
    ) -> bool:
        status = self.guard.status()
        if not status.allowed:
            return False
        if not self.verify_totp(totp_code, activate_session=False):
            return False
        if not self.guard.verify_password(password):
            return False
        if activate_session:
            self.session_active = True
        return True

    def generate_recovery_key(self) -> str:
        self.recovery_key = self.guard.generate_recovery_key()
        return self.recovery_key

    def recovery_key_status(self) -> str:
        return self.guard.recovery_key_status()

    def recover_authentication(self, key: str) -> bool:
        return self.guard.recover(key)

    def configure_vault(
        self, vault_name: str, password: str, confirmation: str, code: str
    ) -> None:
        if len(vault_name.strip()) < 3:
            raise ValueError("O nome do cofre deve ter pelo menos 3 caracteres.")
        if len(password) < 8:
            raise ValueError("A senha mestra deve ter pelo menos 8 caracteres.")
        if password != confirmation:
            raise ValueError("As senhas mestras não coincidem.")

        secret = self.get_or_create_totp_secret()
        if not verify_totp_code(secret, code):
            raise ValueError("Código TOTP inválido ou expirado.")
        save_vault_configuration(
            self.config_path,
            self.password_path,
            vault_name.strip(),
            hash_master_password(password),
        )
        if self.guard.recovery_key_status() == "missing":
            self.generate_recovery_key()
        self.session_active = True

    def update_master_password_hash(self, password: str) -> None:
        config = read_vault_configuration(self.config_path)
        save_vault_configuration(
            self.config_path,
            self.password_path,
            config.get("nome_cofre", "FortiCore"),
            hash_master_password(password),
        )

    def close_session(self) -> None:
        self.session_active = False

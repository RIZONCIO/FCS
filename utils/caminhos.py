"""Central resolution and migration of FortiCore user-data paths."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path


USER_DATA_DIRECTORY_NAME = "FortiCoreSentinel"


def is_installed_application() -> bool:
    if getattr(sys, "frozen", False):
        return True
    executable = Path(sys.argv[0]).resolve() if sys.argv else Path.cwd()
    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files")).resolve()
    try:
        executable.relative_to(program_files)
        return True
    except ValueError:
        return False


def get_local_app_data() -> Path:
    override = os.environ.get("FORTICORE_USER_DATA")
    if override:
        return Path(override).expanduser().resolve()
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data).expanduser().resolve()
    return Path.home() / "AppData" / "Local"


def get_development_vault_directory() -> Path:
    executable_directory = Path(sys.argv[0]).resolve().parent if sys.argv else Path.cwd()
    if Path(sys.argv[0]).name.lower().endswith(".pyw") if sys.argv else False:
        return executable_directory / "cofre"
    return Path.cwd() / "cofre"


def get_legacy_vault_directory() -> Path:
    if is_installed_application():
        executable_directory = Path(sys.argv[0]).resolve().parent if sys.argv else Path.cwd()
        return executable_directory / "cofre"
    return get_development_vault_directory()


def get_personal_data_root() -> Path:
    return get_local_app_data() / USER_DATA_DIRECTORY_NAME


def get_vault_directory() -> Path:
    return get_personal_data_root() / "Cofre"


def get_install_directory() -> Path:
    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    return program_files / "FortiCoreSentinel"


SENSITIVE_NAMES = (
    "forticore.kdbx",
    "forticore.kdbx.hmac",
    ".hmac_key",
    "authentication_security.json",
    ".authentication_security.key",
    "chave_2fa.txt",
    "senha_mestre.txt",
    "senha_mestre.txt.bak",
    "config_cofre.txt",
    "app_config.json",
    "theme_config.txt",
    "cofre_status.json",
    "qrcode_ja_mostrado.flag",
)


def migrate_legacy_directory(source: Path, destination: Path) -> bool:
    """Copy legacy data without deleting or overwriting destination files."""
    if not source.exists() or source.resolve() == destination.resolve():
        return True
    destination.mkdir(parents=True, exist_ok=True)
    marker = destination / "migration.json"
    backup_directory = destination / ".migration-backup"
    if not backup_directory.exists():
        try:
            shutil.copytree(source, backup_directory, dirs_exist_ok=False)
        except Exception:
            try:
                marker.write_text(
                    json.dumps({"status": "failed", "reason": "backup_creation_failed"}, indent=2),
                    encoding="utf-8",
                )
            except OSError:
                pass
            return False
    if marker.exists():
        try:
            marker_data = json.loads(marker.read_text(encoding="utf-8"))
            if marker_data.get("status") == "completed":
                return True
        except (OSError, json.JSONDecodeError):
            pass

    copied: list[tuple[str, str]] = []
    try:
        source_database = source / "forticore.kdbx"
        source_hmac = source / "forticore.kdbx.hmac"
        if source_database.exists():
            if not source_database.is_file() or source_database.stat().st_size == 0:
                raise ValueError("Arquivo KDBX antigo inválido ou vazio.")
            if not source_hmac.exists():
                raise ValueError("Assinatura HMAC do cofre antigo ausente.")
            digest = source_hmac.read_text(encoding="utf-8").strip()
            if len(digest) != 64:
                raise ValueError("Assinatura HMAC antiga inválida.")

        for name in SENSITIVE_NAMES:
            source_file = source / name
            destination_file = destination / name
            if not source_file.is_file():
                continue
            if destination_file.exists():
                if source_file.read_bytes() == destination_file.read_bytes():
                    continue
                raise FileExistsError(f"Destino já existente e diferente: {destination_file.name}")
            destination_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source_file, destination_file)
            copied.append((str(source_file), str(destination_file)))

        for directory_name in ("backups", "environment_reports", "exports"):
            source_directory = source / directory_name
            destination_directory = destination / directory_name
            if not source_directory.is_dir():
                continue
            destination_directory.mkdir(parents=True, exist_ok=True)
            for source_file in source_directory.rglob("*"):
                if not source_file.is_file():
                    continue
                relative = source_file.relative_to(source_directory)
                destination_file = destination_directory / relative
                destination_file.parent.mkdir(parents=True, exist_ok=True)
                if destination_file.exists():
                    if source_file.read_bytes() == destination_file.read_bytes():
                        continue
                    raise FileExistsError(
                        f"Destino já existente e diferente: {destination_file}"
                    )
                shutil.copy2(source_file, destination_file)
                copied.append((str(source_file), str(destination_file)))

        try:
            from utils.secure_secret_store import SecureSecretStore, SecureSecretStoreError
        except ImportError:
            pass
        else:
            try:
                store = SecureSecretStore()
                for namespace in (
                    "database-hmac",
                    "security-state-hmac",
                    "totp-secret",
                    "environment-report-aes256",
                ):
                    old_account = SecureSecretStore.account(namespace, str(source))
                    new_account = SecureSecretStore.account(namespace, str(destination))
                    secret = store.get(old_account)
                    if secret:
                        store.set(new_account, secret)

                legacy_hmac_key = destination / ".hmac_key"
                if legacy_hmac_key.is_file():
                    raw_key = legacy_hmac_key.read_bytes()
                    if len(raw_key) == 64:
                        try:
                            key_hex = raw_key.decode("ascii").strip()
                            bytes.fromhex(key_hex)
                        except ValueError:
                            key_hex = ""
                    elif len(raw_key) >= 32:
                        key_hex = raw_key.hex()
                    else:
                        key_hex = ""
                    if key_hex:
                        store.set(
                            SecureSecretStore.account("database-hmac", str(destination)),
                            key_hex,
                        )
                    legacy_hmac_key.unlink()

                legacy_security_key = destination / ".authentication_security.key"
                if legacy_security_key.is_file():
                    raw_key = legacy_security_key.read_bytes()
                    if len(raw_key) == 64:
                        try:
                            key_hex = raw_key.decode("ascii").strip()
                            bytes.fromhex(key_hex)
                        except ValueError:
                            key_hex = ""
                    elif len(raw_key) >= 32:
                        key_hex = raw_key.hex()
                    else:
                        key_hex = ""
                    if key_hex:
                        store.set(
                            SecureSecretStore.account(
                                "security-state-hmac", str(destination)
                            ),
                            key_hex,
                        )
                    legacy_security_key.unlink()

                legacy_totp = destination / "chave_2fa.txt"
                if legacy_totp.is_file():
                    secret = legacy_totp.read_text(encoding="ascii").strip()
                    if secret:
                        store.set(
                            SecureSecretStore.account("totp-secret", str(destination)),
                            secret,
                        )
                    legacy_totp.unlink()
            except SecureSecretStoreError:
                pass

        destination_database = destination / "forticore.kdbx"
        destination_hmac = destination / "forticore.kdbx.hmac"
        if destination_database.exists():
            key = None
            try:
                from utils.secure_secret_store import SecureSecretStore

                protected = SecureSecretStore().get(
                    SecureSecretStore.account("database-hmac", str(destination))
                )
                if protected:
                    key = bytes.fromhex(protected)
            except Exception:
                key = None
            if key is None:
                key_file = destination / ".hmac_key"
                if key_file.exists():
                    key = key_file.read_bytes()
            if key is None or len(key) < 32:
                raise ValueError("Chave HMAC não pôde ser validada durante a migração.")
            import hashlib
            import hmac

            expected = destination_hmac.read_text(encoding="utf-8").strip()
            calculated = hmac.new(
                key,
                destination_database.read_bytes(),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(calculated, expected):
                raise ValueError("Cofre migrado falhou na verificação HMAC.")

            required_authentication_files = (
                "senha_mestre.txt",
                "authentication_security.json",
            )
            missing_authentication_files = [
                name
                for name in required_authentication_files
                if not (destination / name).is_file()
            ]
            if missing_authentication_files:
                raise ValueError(
                    "Componentes de autenticação ausentes na instalação antiga."
                )
            try:
                from core.security_state import SecurityState

                security_state = SecurityState(str(destination))
                if not security_state.integrity_valid:
                    raise ValueError(
                        "Estado de autenticação migrado falhou na validação."
                    )
            except (ImportError, OSError, ValueError, RuntimeError) as error:
                raise ValueError(
                    "Estado de autenticação não pôde ser validado durante a migração."
                ) from error

        marker_temp = destination / ".migration.tmp"
        marker_temp.write_text(
            json.dumps(
                {
                    "status": "completed",
                    "source": str(source),
                    "destination": str(destination),
                    "copied_files": len(copied),
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        os.replace(marker_temp, marker)
        return True
    except Exception:
        marker.write_text(
            json.dumps(
                {
                    "status": "failed",
                    "source": str(source),
                    "destination": str(destination),
                    "copied_files": len(copied),
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        return False


def get_pasta_cofre() -> str:
    root = get_personal_data_root()
    root.mkdir(parents=True, exist_ok=True)
    vault_directory = get_vault_directory()
    vault_directory.mkdir(parents=True, exist_ok=True)

    legacy = get_legacy_vault_directory()
    if legacy.exists():
        migrate_legacy_directory(legacy, vault_directory)

    return str(vault_directory)

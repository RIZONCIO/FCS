"""Central resolution and migration of FortiCore user-data paths."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path


USER_DATA_DIRECTORY_NAME = "FortiCoreSentinel"
VAULT_DIRECTORY_NAME = "Vault176235"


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
    return get_local_app_data() / "FortiCore Sentinel"


def get_vault_directory() -> Path:
    return get_personal_data_root() / VAULT_DIRECTORY_NAME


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
    if marker.exists():
        try:
            marker_data = json.loads(marker.read_text(encoding="utf-8"))
            if marker_data.get("status") == "completed":
                if _validate_vault_components(destination):
                    return True
        except (OSError, json.JSONDecodeError):
            pass

    copied: list[tuple[str, str]] = []
    created_accounts: list[str] = []
    store = None
    try:
        source_database = source / "forticore.kdbx"
        source_hmac = source / "forticore.kdbx.hmac"
        if source_hmac.exists() and not source_database.exists():
            raise ValueError("A assinatura HMAC antiga não possui um KDBX correspondente.")
        if source_database.exists():
            if not source_database.is_file() or source_database.stat().st_size == 0:
                raise ValueError("Arquivo KDBX antigo inválido ou vazio.")
            if not source_hmac.exists():
                raise ValueError("Assinatura HMAC do cofre antigo ausente.")
            digest = source_hmac.read_text(encoding="utf-8").strip()
            if len(digest) != 64:
                raise ValueError("Assinatura HMAC antiga inválida.")

        for name in SENSITIVE_NAMES:
            if name in {
                ".hmac_key",
                ".authentication_security.key",
                "chave_2fa.txt",
            }:
                continue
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

                def store_migrated_secret(account: str, secret: str) -> None:
                    existing = store.get(account)
                    if existing is not None:
                        if existing != secret:
                            raise SecureSecretStoreError(
                                "O destino já possui um segredo protegido diferente."
                            )
                        return
                    store.set(account, secret)
                    if store.get(account) != secret:
                        raise SecureSecretStoreError(
                            "O segredo migrado não pôde ser validado."
                        )
                    created_accounts.append(account)

                def migrate_legacy_key(name: str, namespace: str) -> None:
                    account = SecureSecretStore.account(namespace, str(destination))
                    for key_file in (source / name, destination / name):
                        if not key_file.is_file():
                            continue
                        raw_key = key_file.read_bytes()
                        key_hex = _legacy_key_hex(raw_key)
                        if not key_hex or len(bytes.fromhex(key_hex)) < 32:
                            raise ValueError(f"A chave legada {name} está inválida.")
                        store_migrated_secret(account, key_hex)
                        if key_file.parent == destination:
                            key_file.unlink()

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
                        store_migrated_secret(new_account, secret)

                migrate_legacy_key(".hmac_key", "database-hmac")
                migrate_legacy_key(
                    ".authentication_security.key", "security-state-hmac"
                )
                for legacy_totp in (
                    source / "chave_2fa.txt",
                    destination / "chave_2fa.txt",
                ):
                    if not legacy_totp.is_file():
                        continue
                    secret = legacy_totp.read_text(encoding="ascii").strip()
                    if not secret:
                        raise ValueError("O segredo TOTP legado está vazio.")
                    account = SecureSecretStore.account(
                        "totp-secret", str(destination)
                    )
                    store_migrated_secret(account, secret)
                    if legacy_totp.parent == destination:
                        legacy_totp.unlink()
            except SecureSecretStoreError as error:
                print(
                    "Falha ao proteger segredos da migração "
                    f"({type(error).__name__})."
                )

        if not _validate_vault_components(destination):
            raise ValueError("Os componentes migrados não passaram na validação.")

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
    except Exception as error:
        for account in reversed(created_accounts):
            try:
                store.delete(account)
            except Exception as cleanup_error:
                print(
                    "Falha ao remover segredo parcialmente migrado "
                    f"({type(cleanup_error).__name__})."
                )
        for _source_file, destination_file in reversed(copied):
            try:
                Path(destination_file).unlink(missing_ok=True)
            except OSError as cleanup_error:
                print(
                    "Falha ao remover cópia parcial de migração "
                    f"({type(cleanup_error).__name__})."
                )
        marker.write_text(
            json.dumps(
                {
                    "status": "failed",
                    "reason": type(error).__name__,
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
    vault_directory = get_vault_directory()
    candidates = _legacy_vault_directories(vault_directory)
    for legacy in candidates:
        if not _contains_legacy_data(legacy):
            continue
        if not migrate_legacy_directory(legacy, vault_directory):
            raise OSError(
                "A migração do cofre existente falhou; os dados de origem foram "
                "preservados e um cofre vazio não será criado."
            )

    vault_directory.mkdir(parents=True, exist_ok=True)
    return str(vault_directory)


def _legacy_vault_directories(destination: Path) -> list[Path]:
    local_app_data = get_local_app_data()
    candidates = (
        get_legacy_vault_directory(),
        local_app_data / USER_DATA_DIRECTORY_NAME / "Cofre",
        local_app_data / USER_DATA_DIRECTORY_NAME / VAULT_DIRECTORY_NAME,
        local_app_data / "FortiCore Sentinel" / "Cofre",
        Path.cwd() / "cofre",
        get_install_directory() / "cofre",
    )
    unique = []
    seen = {destination.resolve()}
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(resolved)
    return unique


def _contains_legacy_data(directory: Path) -> bool:
    if not directory.is_dir():
        return False
    for name in SENSITIVE_NAMES:
        if (directory / name).is_file():
            return True
    return any(
        (directory / name).is_dir()
        for name in ("backups", "environment_reports", "exports")
    )


def _legacy_key_hex(raw_key: bytes) -> str:
    try:
        key_text = raw_key.decode("ascii").strip()
        if len(key_text) >= 64:
            decoded = bytes.fromhex(key_text)
            if len(decoded) >= 32:
                return decoded.hex()
    except (UnicodeDecodeError, ValueError):
        pass
    return raw_key.hex() if len(raw_key) >= 32 else ""


def _validate_vault_components(directory: Path) -> bool:
    database = directory / "forticore.kdbx"
    signature = directory / "forticore.kdbx.hmac"
    if not database.exists():
        return not signature.exists()
    if not database.is_file() or not signature.is_file():
        return False
    try:
        from utils.secure_secret_store import SecureSecretStore

        protected = SecureSecretStore().get(
            SecureSecretStore.account("database-hmac", str(directory))
        )
        key = bytes.fromhex(protected) if protected else None
        if key is None or len(key) < 32 or (directory / ".hmac_key").exists():
            return False
        import hashlib
        import hmac

        expected = signature.read_text(encoding="utf-8").strip()
        actual = hmac.new(key, database.read_bytes(), hashlib.sha256).hexdigest()
        if len(expected) != 64 or not hmac.compare_digest(actual, expected):
            return False

        if not (directory / "senha_mestre.txt").is_file():
            return False
        if not (directory / "authentication_security.json").is_file():
            return False
        from core.security_state import SecurityState

        state = SecurityState(str(directory))
        return state.integrity_valid
    except (OSError, ValueError, RuntimeError):
        return False

"""Optional persistence for Environment Inspector reports."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.environment_inspector.models import InspectorReport
from utils.secure_secret_store import SecureSecretStore, SecureSecretStoreError


class ReportStorageError(OSError):
    pass


class EnvironmentReportManager:
    def __init__(self, vault_directory: str, retention_limit: int = 10):
        self.report_directory = Path(vault_directory) / "environment_reports"
        self.retention_limit = retention_limit
        self._key_account = SecureSecretStore.account("environment-report-aes256", vault_directory)

    def _prune(self) -> None:
        if self.retention_limit < 1:
            raise ReportStorageError("O limite de retenção deve ser positivo.")
        reports = sorted(
            self.report_directory.glob("environment-report-*.json.enc"),
            key=lambda item: item.stat().st_mtime,
            reverse=True,
        )
        for old_report in reports[self.retention_limit:]:
            old_report.unlink(missing_ok=True)

    def list_reports(self) -> list[Path]:
        return sorted(
            self.report_directory.glob("environment-report-*.json.enc"),
            key=lambda item: item.stat().st_mtime,
            reverse=True,
        )

    def delete(self, path: str) -> None:
        report_path = Path(path).resolve()
        directory = self.report_directory.resolve()
        if report_path.parent != directory:
            raise ReportStorageError("Caminho de relatório fora do diretório permitido.")
        report_path.unlink(missing_ok=True)

    def load(self, path: str) -> dict:
        report_path = Path(path).resolve()
        directory = self.report_directory.resolve()
        if report_path.parent != directory:
            raise ReportStorageError("Caminho de relatório fora do diretório permitido.")
        try:
            protected_key = SecureSecretStore().get(self._key_account)
            if not protected_key:
                raise ReportStorageError("Chave do relatório protegida não encontrada.")
            key = bytes.fromhex(protected_key)
            data = report_path.read_bytes()
            nonce = data[:12]
            plaintext = AESGCM(key).decrypt(
                nonce,
                data[12:],
                b"FortiCore-Environment-Report-v1",
            )
            return json.loads(plaintext.decode("utf-8"))
        except SecureSecretStoreError as error:
            raise ReportStorageError("Não foi possível acessar o relatório protegido.") from error
        except Exception as error:
            raise ReportStorageError("Não foi possível descriptografar o relatório.") from error

    def save(self, report: InspectorReport) -> str:
        try:
            self.report_directory.mkdir(parents=True, exist_ok=True)
            store = SecureSecretStore()
            protected_key = store.get(self._key_account)
            if protected_key:
                key = bytes.fromhex(protected_key)
            else:
                key = AESGCM.generate_key(bit_length=256)
                store.set(self._key_account, key.hex())
            if len(key) != 32:
                raise ReportStorageError("Chave de relatório protegida inválida.")

            timestamp = report.generated_at.replace(":", "-").replace(".", "-")
            path = self.report_directory / f"environment-report-{timestamp}.json.enc"
            nonce = os.urandom(12)
            plaintext = json.dumps(
                report.to_dict(), ensure_ascii=False, indent=2
            ).encode("utf-8")
            ciphertext = nonce + AESGCM(key).encrypt(nonce, plaintext, b"FortiCore-Environment-Report-v1")
            temp_path = None
            with tempfile.NamedTemporaryFile(
                "wb",
                dir=str(self.report_directory),
                prefix=".environment-report-",
                suffix=".tmp",
                delete=False,
            ) as file:
                temp_path = file.name
                file.write(ciphertext)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp_path, str(path))
            if os.name != "nt":
                os.chmod(str(path), 0o600)
            self._prune()
            return str(path)
        except SecureSecretStoreError as error:
            raise ReportStorageError(
                "Não foi possível proteger o relatório com o cofre seguro do sistema."
            ) from error
        except Exception as error:
            if "temp_path" in locals() and temp_path:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass
            raise ReportStorageError(f"Não foi possível salvar o relatório: {error}") from error

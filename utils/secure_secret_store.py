"""Secure OS-backed storage for FortiCore secrets."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Optional


class SecureSecretStoreError(RuntimeError):
    pass


class SecureSecretStore:
    SERVICE = "FortiCore"

    def __init__(self, keyring_module=None):
        if keyring_module is None:
            try:
                import keyring as keyring_module
            except ImportError as error:
                raise SecureSecretStoreError(
                    "O armazenamento seguro do sistema operacional não está disponível."
                ) from error
        self._keyring = keyring_module

    def _require_backend(self) -> None:
        try:
            priority = self._keyring.get_keyring().priority
        except Exception as error:
            raise SecureSecretStoreError(
                "Não foi possível acessar o cofre seguro do sistema operacional."
            ) from error
        if not isinstance(priority, (int, float)) or priority <= 0:
            raise SecureSecretStoreError(
                "Nenhum cofre seguro compatível está disponível."
            )

    @staticmethod
    def account(namespace: str, vault_directory: str) -> str:
        normalized = str(Path(vault_directory).resolve()).casefold()
        fingerprint = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:24]
        return f"{namespace}:{fingerprint}"

    def get(self, account: str) -> Optional[str]:
        self._require_backend()
        try:
            return self._keyring.get_password(self.SERVICE, account)
        except Exception as error:
            raise SecureSecretStoreError(
                "Não foi possível ler o segredo protegido pelo sistema."
            ) from error

    def set(self, account: str, secret: str) -> None:
        self._require_backend()
        try:
            self._keyring.set_password(self.SERVICE, account, secret)
        except Exception as error:
            raise SecureSecretStoreError(
                "Não foi possível salvar o segredo no cofre seguro do sistema."
            ) from error

    def delete(self, account: str) -> None:
        self._require_backend()
        try:
            self._keyring.delete_password(self.SERVICE, account)
        except Exception:
            pass

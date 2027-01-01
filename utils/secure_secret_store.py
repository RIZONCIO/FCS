"""Secure OS-backed storage for FortiCore secrets."""

from __future__ import annotations

import hashlib
import ctypes
from ctypes import wintypes
import json
import os
import time
import uuid
from pathlib import Path
from typing import Optional


class SecureSecretStoreError(RuntimeError):
    pass


class WinFILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class WinCredentialAttribute(ctypes.Structure):
    _fields_ = [
        ("Keyword", wintypes.LPWSTR),
        ("Flags", wintypes.DWORD),
        ("ValueSize", wintypes.DWORD),
        ("Value", ctypes.POINTER(wintypes.BYTE)),
    ]


class SecureSecretStore:
    SERVICE = "FortiCore"
    CRED_TYPE_GENERIC = 1
    CRED_PERSIST_LOCAL_MACHINE = 2
    ERROR_NOT_FOUND = 1168
    CRYPTPROTECT_UI_FORBIDDEN = 0x1

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(wintypes.BYTE)),
        ]

    class CREDENTIAL(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR),
            ("LastWritten", WinFILETIME),
            ("CredentialBlobSize", wintypes.DWORD),
            ("CredentialBlob", ctypes.POINTER(wintypes.BYTE)),
            ("Persist", wintypes.DWORD),
            ("AttributeCount", wintypes.DWORD),
            ("Attributes", ctypes.POINTER(WinCredentialAttribute)),
            ("TargetAlias", wintypes.LPWSTR),
            ("UserName", wintypes.LPWSTR),
        ]

    def __init__(self, keyring_module=None):
        self._keyring = None
        self._external_backend = keyring_module is not None
        self.last_operation = None
        if keyring_module is None:
            try:
                import keyring as candidate_keyring
            except ImportError:
                candidate_keyring = None
            if candidate_keyring is not None and getattr(candidate_keyring, "__name__", "") != "keyring":
                keyring_module = candidate_keyring
            if os.name == "nt":
                if keyring_module is None:
                    self._advapi32 = ctypes.WinDLL("advapi32.dll", use_last_error=True)
                    self._kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
                    self._configure_windows_api()
                    return
            if keyring_module is None:
                try:
                    import keyring as keyring_module
                except ImportError as error:
                    raise SecureSecretStoreError(
                        "O armazenamento seguro do sistema operacional não está disponível."
                    ) from error
        self._keyring = keyring_module

    def _configure_windows_api(self) -> None:
        self._kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        self._kernel32.LocalFree.restype = ctypes.c_void_p
        self._advapi32.CredWriteW.argtypes = [
            ctypes.POINTER(self.CREDENTIAL),
            wintypes.DWORD,
        ]
        self._advapi32.CredWriteW.restype = wintypes.BOOL
        self._advapi32.CredReadW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.POINTER(self.CREDENTIAL)),
        ]
        self._advapi32.CredReadW.restype = wintypes.BOOL
        self._advapi32.CredFree.argtypes = [ctypes.c_void_p]
        self._advapi32.CredFree.restype = None
        self._advapi32.CredDeleteW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        self._advapi32.CredDeleteW.restype = wintypes.BOOL
        self._crypt32 = ctypes.WinDLL("crypt32.dll", use_last_error=True)
        self._crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(self.DATA_BLOB),
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(self.DATA_BLOB),
        ]
        self._crypt32.CryptProtectData.restype = wintypes.BOOL
        self._crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(self.DATA_BLOB),
            ctypes.POINTER(wintypes.LPWSTR),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(self.DATA_BLOB),
        ]
        self._crypt32.CryptUnprotectData.restype = wintypes.BOOL

    def _windows_error(self, operation: str) -> SecureSecretStoreError:
        code = ctypes.get_last_error()
        messages = {
            8: "ERROR_NOT_ENOUGH_MEMORY",
            13: "ERROR_INVALID_DATA",
            87: "ERROR_INVALID_PARAMETER",
            1168: "ERROR_NOT_FOUND",
            1314: "ERROR_PRIVILEGE_NOT_HELD",
        }
        name = messages.get(code, f"WIN32_{code}")
        error = SecureSecretStoreError(
            f"{operation} falhou no Windows Credential Manager "
            f"(código {code}, {name})."
        )
        self.last_operation = {
            "operation": operation,
            "component": "Windows Credential Manager",
            "win32_error": code,
            "win32_name": name,
            "occurrence_id": uuid.uuid4().hex,
        }
        return error

    def _target_name(self, account: str) -> str:
        return f"{self.SERVICE}:{account}"

    def _dpapi_directory(self) -> Path:
        base = os.environ.get("LOCALAPPDATA")
        if not base:
            base = str(Path.home() / "AppData" / "Local")
        directory = Path(base) / "FortiCoreSentinel" / "SecureStore"
        directory.mkdir(parents=True, exist_ok=True)
        return directory

    def _dpapi_path(self, account: str) -> Path:
        fingerprint = hashlib.sha256(account.encode("utf-8")).hexdigest()
        return self._dpapi_directory() / f"{fingerprint}.secret"

    def _dpapi_get(self, account: str) -> Optional[str]:
        path = self._dpapi_path(account)
        if not path.is_file():
            return None
        protected = path.read_bytes()
        input_buffer = (wintypes.BYTE * len(protected)).from_buffer_copy(protected)
        input_blob = self.DATA_BLOB(
            cbData=len(protected),
            pbData=ctypes.cast(input_buffer, ctypes.POINTER(wintypes.BYTE)),
        )
        output_blob = self.DATA_BLOB()
        if not self._crypt32.CryptUnprotectData(
            ctypes.byref(input_blob),
            None,
            None,
            None,
            None,
            wintypes.DWORD(self.CRYPTPROTECT_UI_FORBIDDEN),
            ctypes.byref(output_blob),
        ):
            code = ctypes.get_last_error()
            raise SecureSecretStoreError(
                f"DPAPI CryptUnprotectData falhou (código {code})."
            )
        try:
            raw = ctypes.string_at(output_blob.pbData, int(output_blob.cbData))
            return raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise SecureSecretStoreError("O segredo DPAPI possui codificação inválida.") from error
        finally:
            if output_blob.pbData:
                self._kernel32.LocalFree(ctypes.cast(output_blob.pbData, ctypes.c_void_p))

    def _dpapi_set(self, account: str, secret: str) -> None:
        blob = secret.encode("utf-8")
        input_buffer = (wintypes.BYTE * len(blob)).from_buffer_copy(blob)
        input_blob = self.DATA_BLOB(
            cbData=len(blob),
            pbData=ctypes.cast(input_buffer, ctypes.POINTER(wintypes.BYTE)),
        )
        output_blob = self.DATA_BLOB()
        description = ctypes.create_unicode_buffer("FortiCore Sentinel secret")
        if not self._crypt32.CryptProtectData(
            ctypes.byref(input_blob),
            description,
            None,
            None,
            None,
            wintypes.DWORD(self.CRYPTPROTECT_UI_FORBIDDEN),
            ctypes.byref(output_blob),
        ):
            code = ctypes.get_last_error()
            raise SecureSecretStoreError(
                f"DPAPI CryptProtectData falhou (código {code})."
            )
        try:
            protected = ctypes.string_at(output_blob.pbData, int(output_blob.cbData))
        finally:
            if output_blob.pbData:
                self._kernel32.LocalFree(ctypes.cast(output_blob.pbData, ctypes.c_void_p))
        path = self._dpapi_path(account)
        temp_path = path.with_suffix(".tmp")
        try:
            temp_path.write_bytes(protected)
            os.replace(temp_path, path)
            if os.name == "nt":
                FILE_ATTRIBUTE_HIDDEN = 0x2
                ctypes.windll.kernel32.SetFileAttributesW(
                    wintypes.LPCWSTR(str(path)),
                    wintypes.DWORD(FILE_ATTRIBUTE_HIDDEN),
                )
        finally:
            if temp_path.exists():
                temp_path.unlink()

    def _require_backend(self) -> None:
        if os.name == "nt" and hasattr(self, "_advapi32"):
            return
        if self._keyring is None:
            raise SecureSecretStoreError(
                "Nenhum cofre seguro compatível está disponível."
            )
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
        if os.name == "nt" and hasattr(self, "_advapi32"):
            target = self._target_name(account)
            credential_pointer = ctypes.POINTER(self.CREDENTIAL)()
            ok = self._advapi32.CredReadW(
                wintypes.LPCWSTR(target),
                wintypes.DWORD(self.CRED_TYPE_GENERIC),
                wintypes.DWORD(0),
                ctypes.byref(credential_pointer),
            )
            if not ok:
                code = ctypes.get_last_error()
                if code == self.ERROR_NOT_FOUND:
                    return self._dpapi_get(account)
                raise self._windows_error("CredRead")
            try:
                credential = credential_pointer.contents
                size = int(credential.CredentialBlobSize)
                if size <= 0:
                    return None
                blob = ctypes.string_at(credential.CredentialBlob, size)
                return blob.decode("utf-8")
            except UnicodeDecodeError as error:
                raise SecureSecretStoreError(
                    "O segredo protegido possui codificação inválida."
                ) from error
            finally:
                self._advapi32.CredFree(ctypes.cast(credential_pointer, ctypes.c_void_p))
        try:
            return self._keyring.get_password(self.SERVICE, account)
        except Exception as error:
            raise SecureSecretStoreError(
                "Não foi possível ler o segredo protegido pelo sistema."
            ) from error

    def set(self, account: str, secret: str) -> None:
        self._require_backend()
        if os.name == "nt" and hasattr(self, "_advapi32"):
            if not isinstance(secret, str):
                raise SecureSecretStoreError("O segredo deve ser uma string UTF-8.")
            blob = secret.encode("utf-8")
            if len(blob) > 5120:
                raise SecureSecretStoreError("O segredo excede o limite seguro suportado.")
            buffer = (wintypes.BYTE * len(blob)).from_buffer_copy(blob)
            target = self._target_name(account)
            credential = self.CREDENTIAL(
                Flags=0,
                Type=self.CRED_TYPE_GENERIC,
                TargetName=target,
                Comment="Stored by FortiCore Sentinel",
                LastWritten=WinFILETIME(),
                CredentialBlobSize=len(blob),
                CredentialBlob=ctypes.cast(buffer, ctypes.POINTER(wintypes.BYTE)),
                Persist=self.CRED_PERSIST_LOCAL_MACHINE,
                AttributeCount=0,
                Attributes=None,
                TargetAlias=None,
                UserName="FortiCore Sentinel",
            )
            if not self._advapi32.CredWriteW(
                ctypes.byref(credential),
                wintypes.DWORD(0),
            ):
                credential_error = self._windows_error("CredWrite")
                try:
                    self._dpapi_set(account, secret)
                except SecureSecretStoreError as dpapi_error:
                    raise SecureSecretStoreError(
                        f"{credential_error} A proteção DPAPI alternativa também falhou: {dpapi_error}"
                    ) from dpapi_error
                if self._dpapi_get(account) != secret:
                    raise SecureSecretStoreError(
                        "O segredo foi protegido por DPAPI, mas não pôde ser validado pela leitura."
                    )
                try:
                    from utils.system_logger import system_logger
                    system_logger.log(
                        "warning",
                        "secure_storage",
                        "CredWrite indisponível; segredo protegido com DPAPI e validado.",
                        {
                            "operation": "CredWrite",
                            "win32_error": 8,
                            "occurrence_id": (
                                self.last_operation or {}
                            ).get("occurrence_id"),
                        },
                    )
                except Exception:
                    pass
                return

            current = self.get(account)
            if current != secret:
                raise SecureSecretStoreError(
                    "CredWrite concluiu, mas o segredo não pôde ser validado pela leitura."
                )
            return
        try:
            self._keyring.set_password(self.SERVICE, account, secret)
        except Exception as error:
            raise SecureSecretStoreError(
                "Não foi possível salvar o segredo no cofre seguro do sistema."
            ) from error

    def delete(self, account: str) -> None:
        self._require_backend()
        if os.name == "nt" and hasattr(self, "_advapi32"):
            target = self._target_name(account)
            ok = self._advapi32.CredDeleteW(
                wintypes.LPCWSTR(target),
                wintypes.DWORD(self.CRED_TYPE_GENERIC),
                wintypes.DWORD(0),
            )
            if not ok:
                code = ctypes.get_last_error()
                if code == self.ERROR_NOT_FOUND:
                    pass
                else:
                    raise self._windows_error("CredDelete")
            dpapi_path = self._dpapi_path(account)
            if dpapi_path.exists():
                dpapi_path.unlink()
            return
        try:
            self._keyring.delete_password(self.SERVICE, account)
        except Exception as error:
            raise SecureSecretStoreError(
                "Não foi possível remover o segredo protegido pelo sistema."
            ) from error

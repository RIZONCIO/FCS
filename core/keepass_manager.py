import os
import hmac
import shutil
import json
import errno
import base64
import tempfile
import threading
from datetime import datetime
from typing import List, Dict, Optional
import secrets
import time
import ctypes
from ctypes import wintypes
from utils.backup_package import create_package, read_package
from utils.system_logger import system_logger
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2.low_level import hash_secret_raw, Type as Argon2Type
import argon2


from utils.caminhos import get_pasta_cofre
from utils.secure_secret_store import SecureSecretStore, SecureSecretStoreError
from utils.version import NAME, VERSION


_VAULT_IO_LOCK = threading.RLock()


class KeePassManager:
    def __init__(
        self,
        config_manager=None,
        credential_provider=None,
        notification_handler=None,
        session_closer=None,
    ):
        """Inicializa o gerenciador KeePass - SEM OPERAÇÕES AUTOMÁTICAS"""
        self.pasta_cofre = get_pasta_cofre()
        self.db_path = os.path.join(self.pasta_cofre, "forticore.kdbx")
        self.hmac_key_path = os.path.join(self.pasta_cofre, ".hmac_key")
        self.db = None
        self.master_password = None
        self._initialized = False
        self._pending_save = False  # NOVO: Flag para controlar salvamentos pendentes
        self._auto_backup_in_progress = False
        self.on_database_opened = None
        self.config_manager = config_manager
        self.credential_provider = credential_provider
        self.notification_handler = notification_handler
        self.session_closer = session_closer
        self._vault_access_lock_fd = None
        canonical_database = os.path.realpath(os.path.abspath(self.db_path))
        lock_identity = hashlib.sha256(
            canonical_database.casefold().encode("utf-8")
            if os.name == "nt"
            else canonical_database.encode("utf-8")
        ).hexdigest()[:24]
        self._vault_access_lock_path = os.path.join(
            self.pasta_cofre, f".vault-access-{lock_identity}.lock"
        )

        # Criar pasta se não existir - OPERAÇÃO SEGURA
        if not os.path.exists(self.pasta_cofre):
            os.makedirs(self.pasta_cofre)
        self._recover_interrupted_creation()

    def _acquire_vault_access_lock(self) -> bool:
        if self._vault_access_lock_fd is not None:
            return True
        os.makedirs(self.pasta_cofre, exist_ok=True)
        fd = os.open(
            self._vault_access_lock_path,
            os.O_CREAT | os.O_RDWR,
            0o600,
        )
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            if os.read(fd, 1) == b"":
                os.write(fd, b"\0")
                os.fsync(fd)
            os.lseek(fd, 0, os.SEEK_SET)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._vault_access_lock_fd = fd
            return True
        except (OSError, BlockingIOError):
            os.close(fd)
            return False

    def _release_vault_access_lock(self) -> None:
        fd = self._vault_access_lock_fd
        if fd is None:
            return
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            os.close(fd)
            self._vault_access_lock_fd = None

    @staticmethod
    def _write_creation_journal(lock_fd: int, journal: Dict) -> None:
        payload = json.dumps(journal, sort_keys=True).encode("utf-8")
        os.lseek(lock_fd, 0, os.SEEK_SET)
        os.ftruncate(lock_fd, 0)
        written = 0
        while written < len(payload):
            count = os.write(lock_fd, payload[written:])
            if count <= 0:
                raise OSError("Não foi possível registrar a transação do cofre.")
            written += count
        os.fsync(lock_fd)

    def _recover_interrupted_creation(self) -> None:
        lock_path = os.path.join(self.pasta_cofre, ".vault-create.lock")
        if not os.path.isfile(lock_path):
            return
        try:
            with open(lock_path, "r", encoding="utf-8") as lock_file:
                journal = json.load(lock_file)
            pid = journal["pid"]
            if not isinstance(pid, int) or pid <= 0:
                raise ValueError("Identificador de processo inválido.")
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
            raise RuntimeError(
                "A trava de criação do cofre está ilegível; a recuperação foi bloqueada."
            ) from error

        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            pass
        except PermissionError as error:
            raise RuntimeError(
                "Outra instância ainda está criando o cofre."
            ) from error
        except OSError as error:
            if error.errno != errno.ESRCH:
                raise RuntimeError(
                    "Não foi possível determinar se a criação anterior ainda está ativa."
                ) from error
        else:
            raise RuntimeError("Outra instância ainda está criando o cofre.")

        expected_hashes = {
            self.db_path: journal.get("database_sha256"),
            self.db_path + ".hmac": journal.get("hmac_sha256"),
        }
        actual_hashes = {}
        for path, expected in expected_hashes.items():
            if not os.path.lexists(path):
                actual_hashes[path] = None
                continue
            if not os.path.isfile(path) or not expected:
                raise RuntimeError(
                    "A criação anterior deixou arquivos sem validação; "
                    "os dados foram preservados."
                )
            with open(path, "rb") as file:
                actual_hashes[path] = hashlib.sha256(file.read()).hexdigest()
            if actual_hashes[path] != expected:
                raise RuntimeError(
                    "Um arquivo mudou desde a criação interrompida; "
                    "a recuperação não o removerá."
                )

        database_exists = actual_hashes[self.db_path] is not None
        signature_exists = actual_hashes[self.db_path + ".hmac"] is not None
        if database_exists and signature_exists:
            if self._verify_database_integrity():
                os.unlink(lock_path)
                return
            raise RuntimeError(
                "O KDBX e sua assinatura existem, mas não puderam ser validados; "
                "os dados foram preservados."
            )

        for path in (self.db_path + ".hmac", self.db_path):
            if actual_hashes[path] is not None:
                os.unlink(path)

        if journal.get("created_hmac_key") and journal.get("key_fingerprint"):
            store = SecureSecretStore()
            account = SecureSecretStore.account("database-hmac", self.pasta_cofre)
            protected = store.get(account)
            if protected:
                try:
                    fingerprint = hashlib.sha256(bytes.fromhex(protected)).hexdigest()
                except ValueError as error:
                    raise RuntimeError(
                        "A chave da criação interrompida não pôde ser validada."
                    ) from error
                if fingerprint == journal["key_fingerprint"]:
                    store.delete(account)
        os.unlink(lock_path)

    @staticmethod
    def _set_hidden_attribute(path: str) -> None:
        if os.name != "nt":
            return
        FILE_ATTRIBUTE_HIDDEN = 0x2
        current = ctypes.windll.kernel32.GetFileAttributesW(wintypes.LPCWSTR(path))
        if current == -1:
            raise OSError("Não foi possível consultar os atributos do arquivo.")
        if not ctypes.windll.kernel32.SetFileAttributesW(
            wintypes.LPCWSTR(path),
            wintypes.DWORD(current | FILE_ATTRIBUTE_HIDDEN),
        ):
            raise OSError("Não foi possível definir o atributo oculto do arquivo.")

    def _notify(self, level: str, title: str, message: str):
        if self.notification_handler is not None:
            return self.notification_handler(level, title, message)
        try:
            if level == "info":
                from utils.notifications import show_info
                return show_info(title, message)
            from utils.notifications import messagebox
            return getattr(messagebox, f"show{level}")(title, message)
        except ImportError:
            import tkinter.messagebox
            function = (
                tkinter.messagebox.showinfo
                if level == "info"
                else getattr(tkinter.messagebox, f"show{level}", tkinter.messagebox.showerror)
            )
            return function(title, message)

    def _close_auth_session(self) -> bool:
        try:
            if self.session_closer is not None:
                self.session_closer()
            else:
                from core.authentication_service import AuthenticationService
                AuthenticationService(self.pasta_cofre).close_session()
            return True
        except Exception as error:
            self._notify(
                "error", "Falha ao encerrar sessão", f"Não foi possível encerrar: {error}"
            )
            return False

    def _lazy_init(self, creating_new: bool = False):
        """Inicialização lazy - só executa quando necessário"""
        if not self._initialized:
            self._ensure_hmac_key(creating_new=creating_new)
            self._initialized = True

    def _ensure_hmac_key(self, creating_new: bool = False):
        """Garante que existe uma chave HMAC para cofre novo ou valida chave existente"""
        account = SecureSecretStore.account("database-hmac", self.pasta_cofre)
        store = SecureSecretStore()
        protected = store.get(account)
        if protected:
            try:
                key = bytes.fromhex(protected)
            except ValueError as error:
                raise ValueError("Chave HMAC protegida corrompida.") from error
            if len(key) < 32:
                raise ValueError("Chave HMAC protegida corrompida ou incompleta.")
            return
        if os.path.exists(self.hmac_key_path):
            with open(self.hmac_key_path, "rb") as file:
                hmac_key = file.read()
            if len(hmac_key) < 32:
                raise ValueError("Chave HMAC corrompida ou incompleta.")
            try:
                store.set(account, hmac_key.hex())
                if store.get(account) != hmac_key.hex():
                    raise SecureSecretStoreError(
                        "A chave HMAC protegida não pôde ser validada após a gravação."
                    )
                os.unlink(self.hmac_key_path)
                return
            except (OSError, SecureSecretStoreError) as error:
                raise ValueError(
                    "Não foi possível migrar a chave HMAC para armazenamento seguro."
                ) from error
        if self.database_exists() and not creating_new:
            raise FileNotFoundError(
                "Chave HMAC protegida não encontrada para o cofre existente. "
                "Assinaturas não podem ser verificadas nem regeneradas sobre dados não verificados."
            )
        hmac_key = secrets.token_bytes(32)
        try:
            store.set(account, hmac_key.hex())
            if store.get(account) != hmac_key.hex():
                raise SecureSecretStoreError(
                    "A chave HMAC protegida não pôde ser validada após a gravação."
                )
        except SecureSecretStoreError as error:
            raise ValueError(
                "Não foi possível criar a chave HMAC protegida."
            ) from error

    def _get_hmac_key(self) -> bytes:
        """Obtém a chave HMAC"""
        account = SecureSecretStore.account("database-hmac", self.pasta_cofre)
        protected = SecureSecretStore().get(account)
        if protected:
            try:
                key = bytes.fromhex(protected)
            except ValueError as error:
                raise ValueError("Chave HMAC protegida corrompida.") from error
        else:
            self._lazy_init(creating_new=False)
            protected = SecureSecretStore().get(account)
            if not protected:
                raise FileNotFoundError("Chave HMAC protegida não existe.")
            try:
                key = bytes.fromhex(protected)
            except ValueError as error:
                raise ValueError("Chave HMAC protegida corrompida.") from error
        if len(key) < 32:
            raise ValueError("Chave HMAC corrompida ou incompleta.")
        return key

    def _calculate_hmac(self, data: bytes) -> str:
        """Calcula HMAC-SHA256 dos dados"""
        key = self._get_hmac_key()
        return hmac.new(key, data, hashlib.sha256).hexdigest()

    def _verify_hmac(self, data: bytes, expected_hmac: str) -> bool:
        """Verifica integridade dos dados usando HMAC"""
        calculated_hmac = self._calculate_hmac(data)
        return hmac.compare_digest(calculated_hmac, expected_hmac)

    def _get_master_password(self) -> Optional[str]:
        """Obtém a senha mestra do usuário através da interface 2FA unificada"""
        if self.master_password:
            return self.master_password

        if self.credential_provider is not None:
            password = self.credential_provider()
        else:
            return None

        if password:
            self.master_password = password

        return password

    def get_database_path(self) -> str:
        """Retorna o caminho do banco de dados"""
        return self.db_path

    def database_exists(self) -> bool:
        """Verifica se o banco de dados existe"""
        return os.path.exists(self.db_path)

    def _safe_save_with_hmac(self):
        with _VAULT_IO_LOCK:
            return self._safe_save_with_hmac_locked()

    def _safe_save_with_hmac_locked(self):
        """NOVO: Salva o banco e atualiza HMAC de forma segura"""
        if not self.db:
            return False
        if self._vault_access_lock_fd is None:
            if not self._acquire_vault_access_lock():
                print("O cofre está aberto em outra instância.")
                return False

        try:
            # 1. Salvar o banco primeiro
            self.db.save()

            # 2. Confirmar a gravação síncrona antes de atualizar os dados de integridade.
            if not os.path.exists(self.db_path):
                return False

            # 3. Somente agora calcular e salvar o HMAC.
            if not self._save_database_hmac():
                return False

            if not self._verify_database_integrity():
                raise OSError("A integridade do cofre não foi confirmada após salvar.")

            if self._auto_backup_enabled():
                self._create_automatic_backup()

            self._pending_save = False
            return True

        except Exception as e:
            print(f"Erro ao salvar com HMAC: {e}")
            return False

    def create_database(self) -> bool:
        """Cria um novo banco de dados KeePass - VERSÃO CORRIGIDA SEM DUPLICAÇÃO DE INTERFACE"""
        if not self._acquire_vault_access_lock():
            self._notify(
                "error",
                "Cofre já aberto",
                "Este cofre já está aberto em outra instância.",
            )
            return False
        lock_path = os.path.join(self.pasta_cofre, ".vault-create.lock")
        lock_fd = None
        account = SecureSecretStore.account("database-hmac", self.pasta_cofre)
        store = None
        created_hmac_key = False
        committed_paths = []
        existing_vault_detected = False
        creation_committed = False
        try:
            from pykeepass import create_database, PyKeePass

            os.makedirs(self.pasta_cofre, exist_ok=True)
            if os.path.lexists(self.db_path) or os.path.lexists(self.db_path + ".hmac"):
                existing_vault_detected = True
                raise FileExistsError(
                    "Já existe um KDBX ou uma assinatura neste diretório; "
                    "a criação não substituirá arquivos existentes."
                )
            lock_fd = os.open(
                lock_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
            journal = {
                "version": 1,
                "pid": os.getpid(),
                "state": "preparing",
                "created_hmac_key": False,
            }
            self._write_creation_journal(lock_fd, journal)

            password = self._get_master_password()
            if not password:
                return False

            store = SecureSecretStore()
            had_protected_key = store.get(account) is not None
            had_legacy_key = os.path.isfile(self.hmac_key_path)
            created_hmac_key = not had_protected_key and not had_legacy_key
            self._ensure_hmac_key(creating_new=True)
            hmac_key = self._get_hmac_key()
            journal.update(
                created_hmac_key=created_hmac_key,
                key_fingerprint=hashlib.sha256(hmac_key).hexdigest(),
            )
            self._write_creation_journal(lock_fd, journal)
            self._initialized = True

            with _VAULT_IO_LOCK:
                with tempfile.TemporaryDirectory(
                    prefix=".vault-create-",
                    dir=self.pasta_cofre,
                ) as staging_directory:
                    staged_database_path = os.path.join(
                        staging_directory, "forticore.kdbx"
                    )
                    create_database(staged_database_path, password=password)
                    staged_database = PyKeePass(
                        staged_database_path, password=password
                    )
                    main_group = staged_database.add_group(
                        staged_database.root_group, "FortiCore Senhas"
                    )
                    metadata = (
                        f"Criado em: {datetime.now().isoformat()}\n"
                        f"Versão: {NAME} {VERSION}"
                    )
                    staged_database.add_entry(
                        main_group,
                        title="📋 Metadados do Cofre",
                        username="system",
                        password="",
                        notes=metadata,
                    )
                    staged_database.save()
                    PyKeePass(staged_database_path, password=password)

                    with open(staged_database_path, "rb") as database_file:
                        database_data = database_file.read()
                    signature = hmac.new(
                        hmac_key, database_data, hashlib.sha256
                    ).hexdigest()
                    staged_hmac_path = staged_database_path + ".hmac"
                    with open(staged_hmac_path, "xb") as hmac_file:
                        hmac_file.write(signature.encode("ascii"))
                        hmac_file.flush()
                        os.fsync(hmac_file.fileno())
                    if not hmac.compare_digest(
                        hmac.new(
                            hmac_key, database_data, hashlib.sha256
                        ).hexdigest(),
                        signature,
                    ):
                        raise OSError("A validação HMAC do KDBX temporário falhou.")

                    journal.update(
                        state="ready",
                        database_sha256=hashlib.sha256(database_data).hexdigest(),
                        hmac_sha256=hashlib.sha256(
                            signature.encode("ascii")
                        ).hexdigest(),
                    )
                    self._write_creation_journal(lock_fd, journal)

                    for staged_path, destination in (
                        (staged_database_path, self.db_path),
                        (staged_hmac_path, self.db_path + ".hmac"),
                    ):
                        if os.name == "nt":
                            os.rename(staged_path, destination)
                        else:
                            os.link(staged_path, destination)
                        committed_paths.append(destination)

                    self.db = PyKeePass(self.db_path, password=password)
                    self.master_password = password
                    if not self._verify_database_integrity():
                        raise OSError(
                            "A integridade do KDBX final não foi confirmada."
                        )
                    creation_committed = True

            if self._auto_backup_enabled():
                try:
                    self._create_automatic_backup()
                except Exception as backup_error:
                    print(
                        "Aviso: cofre íntegro, mas o backup inicial falhou "
                        f"({type(backup_error).__name__})."
                    )
            self._notify_database_opened()
            self._notify("info", "Sucesso", "Cofre KeePass criado com sucesso!")
            return True

        except Exception as e:
            self.db = None
            self.master_password = None
            for path in (
                reversed(committed_paths) if not creation_committed else ()
            ):
                try:
                    expected = (
                        journal.get("database_sha256")
                        if path == self.db_path
                        else journal.get("hmac_sha256")
                    )
                    with open(path, "rb") as file:
                        actual = hashlib.sha256(file.read()).hexdigest()
                    if expected and actual == expected:
                        os.unlink(path)
                    else:
                        print(
                            "Arquivo do cofre mudou durante a falha; "
                            "o arquivo foi preservado."
                        )
                except OSError as cleanup_error:
                    print(
                        "Erro ao remover arquivo parcial do cofre "
                        f"({type(cleanup_error).__name__})."
                    )
            if created_hmac_key and store is not None and not creation_committed:
                try:
                    protected = store.get(account)
                    fingerprint = (
                        hashlib.sha256(bytes.fromhex(protected)).hexdigest()
                        if protected
                        else None
                    )
                    if not journal.get("key_fingerprint") or fingerprint == journal.get(
                        "key_fingerprint"
                    ):
                        store.delete(account)
                except (SecureSecretStoreError, ValueError) as cleanup_error:
                    print(
                        "Erro ao remover chave HMAC órfã "
                        f"({type(cleanup_error).__name__})."
                    )
            if not existing_vault_detected:
                self._close_auth_session()
            self._notify("error", "Erro", f"Erro ao criar cofre: {str(e)}")
            return False
        finally:
            if lock_fd is not None:
                os.close(lock_fd)
                try:
                    os.unlink(lock_path)
                except OSError as error:
                    print(
                        "Erro ao remover trava temporária de criação "
                        f"({type(error).__name__})."
                    )

    def open_database(self) -> bool:
        """Abre o banco de dados KeePass com verificação estrita de integridade HMAC"""
        try:
            if not self._acquire_vault_access_lock():
                self._notify(
                    "error",
                    "Cofre já aberto",
                    "Este cofre já está aberto em outra instância.\n\n"
                    "Não abra ou modifique o banco simultaneamente.",
                )
                return False
            # Import dinâmico
            from pykeepass import PyKeePass
            from pykeepass.exceptions import CredentialsError

            # Se o banco não existe, redirecionar para criação
            if not self.database_exists():
                return self.create_database()

            # 1. VERIFICAÇÃO ESTRITA DE INTEGRIDADE ANTES DE ABRIR OU DESCRIPTOGRAFAR
            if not self._verify_database_integrity():
                self._notify(
                    "error",
                    "Falha de Integridade",
                    "A integridade do cofre falhou!\n\n"
                    "A assinatura HMAC é inválida, ausente ou ilegível.\n"
                    "O cofre NÃO será aberto e a assinatura NÃO foi regenerada sobre dados não verificados.\n\n"
                    "Utilize o procedimento de restauração de backup para recuperar seu cofre.",
                )
                self.db = None
                self.master_password = None
                self._close_auth_session()
                return False

            password = self._get_master_password()
            if not password:
                self.db = None
                self.master_password = None
                self._close_auth_session()
                return False

            try:
                self.db = PyKeePass(self.db_path, password=password)
                self.master_password = password
                self._notify_database_opened()
                return True
            except CredentialsError:
                self._notify("error", "Erro", "Senha incorreta!")
                self.master_password = None
                self.db = None
                self._close_auth_session()
                return False

        except FileNotFoundError:
            # Banco não existe, criar novo
            return self.create_database()
        except Exception as e:
            self.db = None
            self.master_password = None
            self._close_auth_session()
            self._notify("error", "Erro", f"Erro ao abrir cofre: {str(e)}")
            return False

    def _save_database_hmac(self) -> bool:
        """Salva o HMAC do banco de dados - VERSÃO CORRIGIDA"""
        if not os.path.exists(self.db_path):
            return False

        try:
            # CORREÇÃO 1: Aguardar para garantir que o arquivo está disponível
            max_attempts = 3
            for attempt in range(max_attempts):
                try:
                    with open(self.db_path, "rb") as f:
                        db_data = f.read()
                    break
                except (OSError, IOError) as e:
                    if attempt == max_attempts - 1:
                        print(
                            f"Erro ao ler arquivo para HMAC após {max_attempts} tentativas: {e}"
                        )
                        return False
                    time.sleep(0.2)  # Aguardar 200ms antes de tentar novamente

            hmac_value = self._calculate_hmac(db_data)
            hmac_file = self.db_path + ".hmac"
            for attempt in range(max_attempts):
                hmac_tmp = None
                try:
                    with tempfile.NamedTemporaryFile(
                        "w",
                        encoding="ascii",
                        dir=os.path.dirname(os.path.abspath(hmac_file)),
                        prefix=".forticore-hmac-",
                        suffix=".tmp",
                        delete=False,
                    ) as f:
                        hmac_tmp = f.name
                        f.write(hmac_value)
                        f.flush()
                        os.fsync(f.fileno())
                    os.replace(hmac_tmp, hmac_file)
                    hmac_tmp = None
                    break
                except (OSError, IOError) as e:
                    if hmac_tmp and os.path.exists(hmac_tmp):
                        os.unlink(hmac_tmp)
                    if attempt == max_attempts - 1:
                        print(
                            f"Erro ao salvar HMAC após {max_attempts} tentativas: {e}"
                        )
                        return False
                    time.sleep(0.2)

            if os.name == "nt":
                try:
                    self._set_hidden_attribute(hmac_file)
                except OSError:
                    pass

            return True

        except Exception as e:
            print(f"Erro ao salvar HMAC: {e}")
            return False

    def _auto_backup_enabled(self) -> bool:
        if self.config_manager is None:
            from utils.config_manager import ConfigManager

            self.config_manager = ConfigManager.get_instance()
        return self.config_manager.get("auto_backup", True) is True

    def _recovery_password(self) -> Optional[str]:
        if self.master_password:
            return self.master_password
        if self.credential_provider is not None:
            password = self.credential_provider()
            if password:
                self.master_password = password
                return password
        return self._get_master_password()

    @staticmethod
    def _derive_recovery_key(password: str, salt: bytes) -> bytes:
        return hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=salt,
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
            hash_len=32,
            type=Argon2Type.ID,
        )

    def _create_recovery_package(self, kdbx_path: str, recovery_path: str) -> None:
        password = self._recovery_password()
        if not password:
            raise ValueError("A senha mestra não está disponível para proteger o backup.")

        hmac_key = self._get_hmac_key()
        totp_account = SecureSecretStore.account("totp-secret", self.pasta_cofre)
        security_account = SecureSecretStore.account("security-state-hmac", self.pasta_cofre)
        store = SecureSecretStore()
        totp_secret = store.get(totp_account)
        security_key = store.get(security_account)
        if not totp_secret:
            totp_secret = None
        if not security_key:
            security_key = None

        optional_files = {}
        for name in (
            "senha_mestre.txt",
            "senha_mestre.txt.bak",
            "config_cofre.txt",
            "authentication_security.json",
            "app_config.json",
        ):
            path = os.path.join(self.pasta_cofre, name)
            if os.path.exists(path):
                with open(path, "rb") as file:
                    optional_files[name] = file.read()

        package = {
            "format": "FortiCoreRecovery",
            "version": 1,
            "totp_secret": totp_secret,
            "hmac_key": hmac_key.hex(),
            "security_state_key": security_key,
            "files": {
                name: base64.b64encode(content).decode("ascii")
                for name, content in optional_files.items()
            },
        }
        plaintext = json.dumps(package, sort_keys=True, ensure_ascii=False).encode("utf-8")
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        key = self._derive_recovery_key(password, salt)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, b"FortiCore-Recovery-v1")

        with open(kdbx_path, "rb") as file:
            kdbx_sha256 = hashlib.sha256(file.read()).hexdigest()
        with open(kdbx_path + ".hmac", "r", encoding="utf-8") as file:
            kdbx_hmac = file.read().strip()

        envelope = {
            "format": "FortiCoreRecovery",
            "version": 1,
            "kdbx_sha256": kdbx_sha256,
            "kdbx_hmac": kdbx_hmac,
            "salt": base64.b64encode(salt).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }

        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                dir=os.path.dirname(os.path.abspath(recovery_path)),
                prefix=".forticore-recovery-",
                suffix=".tmp",
                delete=False,
            ) as file:
                temp_path = file.name
                json.dump(envelope, file, ensure_ascii=False, sort_keys=True)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp_path, recovery_path)
            temp_path = None
        except Exception:
            if temp_path:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass
            raise

    def _collect_backup_auxiliary(self) -> dict:
        auxiliary = {}
        for name in (
            "senha_mestre.txt",
            "senha_mestre.txt.bak",
            "config_cofre.txt",
            "authentication_security.json",
            "app_config.json",
        ):
            path = os.path.join(self.pasta_cofre, name)
            if os.path.isfile(path):
                if os.path.getsize(path) > 2 * 1024 * 1024:
                    continue
                with open(path, "rb") as file:
                    auxiliary[name] = file.read()
        return auxiliary

    def _create_automatic_backup(self):
        if self._auto_backup_in_progress:
            return

        backup_dir = os.path.join(self.pasta_cofre, "backups")
        os.makedirs(backup_dir, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        backup_path = os.path.join(backup_dir, f"forticore-{timestamp}.fcbak")
        self._auto_backup_in_progress = True
        try:
            recovery_password = self.master_password
            if not recovery_password or len(recovery_password) < 12:
                return
            create_package(
                backup_path,
                self.db_path,
                self.db_path + ".hmac",
                self._get_hmac_key(),
                recovery_password,
                self._collect_backup_auxiliary(),
                SecureSecretStore().get(
                    SecureSecretStore.account("totp-secret", self.pasta_cofre)
                ),
                SecureSecretStore().get(
                    SecureSecretStore.account("security-state-hmac", self.pasta_cofre)
                ),
            )
        finally:
            self._auto_backup_in_progress = False

    def _copy_verified_backup(self, backup_path: str):
        if not self.database_exists():
            raise FileNotFoundError("O arquivo do cofre não existe.")
        os.makedirs(os.path.dirname(os.path.abspath(backup_path)), exist_ok=True)
        destinations = (
            backup_path,
            backup_path + ".hmac",
            backup_path + ".recovery",
        )
        for destination in destinations:
            if os.path.exists(destination):
                raise FileExistsError(
                    f"O arquivo de backup já existe: {destination}"
                )
        try:
            self._get_hmac_key()
        except (FileNotFoundError, ValueError, SecureSecretStoreError):
            raise FileNotFoundError("A chave HMAC do cofre não existe.")
        if not self._verify_database_integrity():
            raise ValueError("O cofre não passou na verificação de integridade.")

        recovery_path = backup_path + ".recovery"
        self._create_recovery_package(self.db_path, recovery_path)
        files = (
            (self.db_path, backup_path),
            (self.db_path + ".hmac", backup_path + ".hmac"),
        )
        created_files = [recovery_path]
        try:
            for source, destination in files:
                if os.path.exists(destination):
                    raise FileExistsError(
                        f"O arquivo de backup já existe: {destination}"
                    )
                with open(source, "rb") as source_file, open(
                    destination, "xb"
                ) as destination_file:
                    created_files.append(destination)
                    shutil.copyfileobj(source_file, destination_file)
                    destination_file.flush()
                    os.fsync(destination_file.fileno())
                shutil.copystat(source, destination)
        except Exception:
            for created_file in created_files:
                if os.path.exists(created_file):
                    os.remove(created_file)
            raise

    def _notify_database_opened(self):
        if self.on_database_opened is not None:
            self.on_database_opened()

    def _verify_database_integrity(self) -> bool:
        """Verifica a integridade do banco de dados de forma estrita"""
        if not os.path.exists(self.db_path):
            return True  # Não existe ainda (cofre novo em criação)

        # Para cofres existentes, verificar se a chave HMAC protegida existe
        try:
            self._get_hmac_key()
        except (FileNotFoundError, ValueError, SecureSecretStoreError):
            print("Erro de integridade: Chave HMAC ausente para cofre existente.")
            return False

        hmac_file = self.db_path + ".hmac"
        if not os.path.exists(hmac_file):
            print("Erro de integridade: Assinatura HMAC ausente para cofre existente.")
            return False

        try:
            max_attempts = 3
            expected_hmac = None

            for attempt in range(max_attempts):
                try:
                    with open(hmac_file, "r") as f:
                        expected_hmac = f.read().strip()
                    break
                except (OSError, IOError) as e:
                    if attempt == max_attempts - 1:
                        print(f"Erro ao ler arquivo HMAC após {max_attempts} tentativas: {e}")
                        return False
                    time.sleep(0.1)

            if not expected_hmac or len(expected_hmac) != 64:
                print("Erro de integridade: Assinatura HMAC inválida ou ilegível.")
                return False

            current_data = None
            for attempt in range(max_attempts):
                try:
                    with open(self.db_path, "rb") as f:
                        current_data = f.read()
                    break
                except (OSError, IOError) as e:
                    if attempt == max_attempts - 1:
                        print(f"Erro ao ler cofre para HMAC após {max_attempts} tentativas: {e}")
                        return False
                    time.sleep(0.1)

            if current_data is None:
                return False

            # Verificar integridade com hmac.compare_digest
            return self._verify_hmac(current_data, expected_hmac)

        except Exception as e:
            print(f"Erro ao verificar integridade: {e}")
            return False

    def ensure_open(self) -> bool:
        """Garante que o banco está aberto"""
        if self.db is None:
            return self.open_database()
        return True

    def add_entry(
        self,
        title: str,
        username: str = "",
        password: str = "",
        url: str = "",
        notes: str = "",
        custom_properties: Optional[Dict[str, str]] = None,
        protected_properties: Optional[List[str]] = None,
        group_name: str = "FortiCore Senhas",
    ) -> bool:
        """Adiciona uma nova entrada ao cofre com suporte a campos personalizados e proteção"""
        try:
            if not self.ensure_open():
                return False

            main_group = self._get_or_create_group(group_name)

            # Adicionar metadados às notas
            timestamp = datetime.now().isoformat()
            enhanced_notes = (
                f"{notes}\n\n--- Metadados ---\nCriado: {timestamp}\n"
                f"{NAME} {VERSION}"
            )

            # Adicionar entrada
            entry = self.db.add_entry(
                main_group,
                title=title,
                username=username,
                password=password,
                url=url,
                notes=enhanced_notes,
            )

            # Adicionar campos personalizados se fornecidos
            if custom_properties and hasattr(entry, "set_custom_property"):
                for k, v in custom_properties.items():
                    if k and str(v).strip():
                        is_prot = bool(protected_properties and k in protected_properties)
                        entry.set_custom_property(k, str(v), protect=is_prot)

            # CORREÇÃO: Usar salvamento seguro
            return self._safe_save_with_hmac()

        except Exception as e:
            self._notify("error", "Erro", f"Erro ao adicionar entrada: {str(e)}")
            return False

    def _get_or_create_group(self, group_path: str):
        if not group_path or any(not part.strip() for part in group_path.split("/")):
            raise ValueError("O caminho do grupo KeePass é inválido.")
        parent = self.db.root_group
        for segment in group_path.split("/"):
            group = next(
                (child for child in parent.subgroups if child.name == segment),
                None,
            )
            parent = (
                group if group is not None else self.db.add_group(parent, segment)
            )
        return parent

    @staticmethod
    def _normalize_gallery_folder(folder_path: str) -> str:
        parts = [segment.strip() for segment in folder_path.split("/")]
        if not parts or any(not part or part in {".", ".."} for part in parts):
            raise ValueError("O caminho da pasta da galeria é inválido.")
        if any(any(ord(character) < 32 for character in part) for part in parts):
            raise ValueError("O nome da pasta contém caracteres inválidos.")
        return "/".join(parts)

    @staticmethod
    def _unique_gallery_title(group, title: str, excluded_entry=None) -> str:
        base = title.strip() or "Imagem"
        occupied = {
            entry.title.casefold()
            for entry in group.entries
            if entry is not excluded_entry
        }
        if base.casefold() not in occupied:
            return base
        counter = 2
        while f"{base} ({counter})".casefold() in occupied:
            counter += 1
        return f"{base} ({counter})"

    def create_gallery_folder(self, folder_path: str) -> bool:
        """Create a protected KeePass group for an image-gallery folder."""
        if not self.ensure_open():
            return False
        path = self._normalize_gallery_folder(folder_path)
        self._get_or_create_group(f"FortiCore Imagens/{path}")
        if not self._safe_save_with_hmac():
            raise OSError("Não foi possível salvar a nova pasta no cofre.")
        return True

    def get_gallery_folders(self) -> List[str]:
        if not self.ensure_open():
            return []
        root = next(
            (group for group in self.db.root_group.subgroups if group.name == "FortiCore Imagens"),
            None,
        )
        if root is None:
            return []

        folders = []

        def visit(group, prefix):
            for child in group.subgroups:
                path = f"{prefix}/{child.name}" if prefix else child.name
                folders.append(path)
                visit(child, path)

        visit(root, "")
        return folders

    def add_gallery_image(
        self,
        title: str,
        filename: str,
        image_data: bytes,
        metadata: Dict[str, str],
        original_data: Optional[bytes] = None,
    ):
        """Store image versions and protected metadata as KeePass attachments."""
        if not self.ensure_open():
            return None
        if not image_data:
            raise ValueError("A imagem selecionada está vazia.")
        if not filename or any(ord(character) < 32 for character in filename):
            raise ValueError("O nome do arquivo da imagem é inválido.")
        folder = metadata.get("gallery_folder", "").strip()
        group_path = "FortiCore Imagens"
        if folder:
            group_path += "/" + self._normalize_gallery_folder(folder)
        group = self._get_or_create_group(group_path)
        image_id = str(metadata.get("gallery_id") or secrets.token_hex(16))
        properties = {
            "forticore_kind": "image",
            "gallery_id": image_id,
            "gallery_filename": filename,
            "gallery_optimized_filename": filename,
            "gallery_original_filename": "",
            **metadata,
        }
        for key, value in properties.items():
            if value is not None:
                properties[key] = str(value)
        if original_data is not None and original_data != image_data:
            stem, extension = os.path.splitext(filename)
            properties["gallery_original_filename"] = f"{stem}.original{extension}"

        binary_ids = []
        entry = None
        try:
            optimized_binary = self.db.add_binary(
                image_data, compressed=True, protected=True
            )
            binary_ids.append(optimized_binary)
            original_binary = None
            if original_data is not None and original_data != image_data:
                original_binary = self.db.add_binary(
                    original_data, compressed=True, protected=True
                )
                binary_ids.append(original_binary)
            entry = self.db.add_entry(
                group,
                title=self._unique_gallery_title(group, title or filename),
                username="",
                password="",
                notes="",
            )
            for key, value in properties.items():
                if key and str(value).strip():
                    entry.set_custom_property(key, str(value), protect=True)
            entry.add_attachment(optimized_binary, filename)
            if original_binary is not None:
                entry.add_attachment(
                    original_binary, properties["gallery_original_filename"]
                )
            if not self._safe_save_with_hmac():
                raise OSError("Não foi possível salvar a imagem no cofre.")
            if self.read_gallery_image(entry, filename) != image_data:
                raise OSError(
                    "A imagem otimizada armazenada não passou pela verificação."
                )
            original_filename = properties["gallery_original_filename"]
            if original_filename and self.read_gallery_image(entry, original_filename) != original_data:
                raise OSError(
                    "A imagem original armazenada não passou pela verificação."
                )
            return entry
        except Exception:
            if entry is not None:
                self.db.delete_entry(entry)
            for binary_id in binary_ids:
                if not self.db.find_attachments(id=binary_id, first=True):
                    self.db.delete_binary(binary_id)
            self._safe_save_with_hmac()
            raise

    def get_gallery_images(self):
        if not self.ensure_open():
            return []
        images = []
        for entry in self.db.entries:
            properties = entry.custom_properties or {}
            if properties.get("forticore_kind") != "image":
                continue
            attachments = list(entry.attachments)
            if not attachments:
                continue
            optimized_filename = properties.get("gallery_optimized_filename", "")
            attachment = next(
                (
                    candidate
                    for candidate in attachments
                    if candidate.filename == optimized_filename
                ),
                attachments[0],
            )
            images.append(
                {
                    "id": properties.get("gallery_id", ""),
                    "entry": entry,
                    "attachment": attachment,
                    "attachments": attachments,
                    "title": entry.title,
                    "filename": attachment.filename,
                    "folder": properties.get("gallery_folder", ""),
                    "metadata": dict(properties),
                    "created": entry.ctime.isoformat() if entry.ctime else "",
                    "modified": entry.mtime.isoformat() if entry.mtime else "",
                }
            )
        return images

    def update_gallery_image(
        self,
        entry,
        title: Optional[str] = None,
        folder: Optional[str] = None,
        metadata: Optional[Dict[str, str]] = None,
    ) -> bool:
        """Rename or move an image and update its protected gallery metadata."""
        if not self.ensure_open():
            return False
        properties = entry.custom_properties or {}
        if properties.get("forticore_kind") != "image":
            raise ValueError("A entrada selecionada não é uma imagem da galeria.")
        target_group = entry.group
        if folder is not None:
            normalized = self._normalize_gallery_folder(folder) if folder.strip() else ""
            group_path = "FortiCore Imagens"
            if normalized:
                group_path += "/" + normalized
            target_group = self._get_or_create_group(group_path)
            entry.set_custom_property("gallery_folder", normalized, protect=True)
        if title is not None:
            entry.title = self._unique_gallery_title(
                target_group, title, excluded_entry=entry
            )
        if entry.group != target_group:
            self.db.move_entry(entry, target_group)
        if metadata:
            for key, value in metadata.items():
                if key.startswith(("gallery_", "image_")) and key not in {
                    "gallery_id",
                    "gallery_filename",
                    "gallery_optimized_filename",
                    "gallery_original_filename",
                }:
                    if key in (entry.custom_properties or {}):
                        entry.delete_custom_property(key)
                    if value is not None and str(value).strip():
                        entry.set_custom_property(key, str(value), protect=True)
        if not self._safe_save_with_hmac():
            raise OSError("Não foi possível atualizar a imagem no cofre.")
        return True

    def read_gallery_image(self, entry, filename: str) -> bytes:
        if not self.ensure_open():
            return b""
        if (entry.custom_properties or {}).get("forticore_kind") != "image":
            raise ValueError("A entrada selecionada não é uma imagem da galeria.")
        for attachment in entry.attachments:
            if attachment.filename == filename:
                return attachment.binary
        raise FileNotFoundError(f"Anexo de imagem não encontrado: {filename}")

    def get_contact_entries(self):
        if not self.ensure_open():
            return []
        contacts = []
        for entry in self.db.entries:
            properties = entry.custom_properties or {}
            if properties.get("forticore_kind") != "contact":
                continue
            contacts.append(
                {
                    "id": properties.get("contact_id", ""),
                    **{
                        field: properties.get(field, "")
                        for field in (
                            "first_name",
                            "last_name",
                            "phones",
                            "name",
                            "phone",
                            "email",
                            "company",
                            "category",
                            "address",
                            "notes",
                        )
                    },
                    "entry": entry,
                }
            )
        return contacts

    def delete_contact(self, entry) -> bool:
        if not self.ensure_open():
            return False
        if (entry.custom_properties or {}).get("forticore_kind") != "contact":
            raise ValueError("A entrada selecionada não é um contato do catálogo.")
        self.db.delete_entry(entry)
        if not self._safe_save_with_hmac():
            raise OSError("Não foi possível remover o contato do cofre.")
        return True

    def delete_gallery_image(self, entry) -> bool:
        if not self.ensure_open():
            return False
        if (entry.custom_properties or {}).get("forticore_kind") != "image":
            raise ValueError("A entrada selecionada não é uma imagem da galeria.")
        binary_ids = sorted(
            (attachment.id for attachment in entry.attachments), reverse=True
        )
        self.db.delete_entry(entry)
        for binary_id in binary_ids:
            if not self.db.find_attachments(id=binary_id, first=True):
                self.db.delete_binary(binary_id)
        if not self._safe_save_with_hmac():
            raise OSError("Não foi possível remover a imagem do cofre.")
        return True

    def search_entries(self, query: str) -> List[Dict]:
        """Busca entradas no cofre"""
        try:
            if not self.ensure_open():
                return []

            results = []
            query_lower = query.lower()

            for entry in self.db.entries:
                if self._is_catalog_entry(entry):
                    continue
                # Extrair propriedades personalizadas
                custom_props = {}
                protected_props = []
                if hasattr(entry, "custom_properties") and entry.custom_properties:
                    for k, v in entry.custom_properties.items():
                        custom_props[k] = v
                        try:
                            if entry.is_custom_property_protected(k):
                                protected_props.append(k)
                        except Exception:
                            pass

                custom_match = any(query_lower in str(v).lower() for v in custom_props.values())

                # Buscar em título, username, URL, notas e campos personalizados
                if (
                    query_lower in entry.title.lower()
                    or query_lower in (entry.username or "").lower()
                    or query_lower in (entry.url or "").lower()
                    or query_lower in (entry.notes or "").lower()
                    or custom_match
                ):

                    results.append(
                        {
                            "title": entry.title,
                            "username": entry.username or "",
                            "password": entry.password or "",
                            "url": entry.url or "",
                            "notes": entry.notes or "",
                            "created": entry.ctime.isoformat() if entry.ctime else "",
                            "modified": entry.mtime.isoformat() if entry.mtime else "",
                            "entry_object": entry,
                            "custom_properties": custom_props,
                            "protected_properties": protected_props,
                        }
                    )

            return results

        except Exception as e:
            self._notify("error", "Erro", f"Erro ao buscar entradas: {str(e)}")
            return []

    def get_all_entries(self) -> List[Dict]:
        """Retorna todas as entradas do cofre com seus campos personalizados"""
        try:
            if not self.ensure_open():
                return []

            results = []
            for entry in self.db.entries:
                if self._is_catalog_entry(entry):
                    continue
                # Pular entrada de metadados do sistema
                if entry.title == "📋 Metadados do Cofre":
                    continue

                custom_props = {}
                protected_props = []
                if hasattr(entry, "custom_properties") and entry.custom_properties:
                    for k, v in entry.custom_properties.items():
                        custom_props[k] = v
                        try:
                            if entry.is_custom_property_protected(k):
                                protected_props.append(k)
                        except Exception:
                            pass

                results.append(
                    {
                        "title": entry.title,
                        "username": entry.username or "",
                        "password": entry.password or "",
                        "url": entry.url or "",
                        "notes": entry.notes or "",
                        "created": entry.ctime.isoformat() if entry.ctime else "",
                        "modified": entry.mtime.isoformat() if entry.mtime else "",
                        "entry_object": entry,
                        "custom_properties": custom_props,
                        "protected_properties": protected_props,
                    }
                )

            return results

        except Exception as e:
            print(f"Erro ao obter entradas: {e}")
            return []

    @staticmethod
    def _is_catalog_entry(entry) -> bool:
        properties = entry.custom_properties or {}
        return properties.get("forticore_kind") in {"contact", "image"}

    def count_entries(self) -> int:
        """Conta o número de entradas (excluindo metadados)"""
        try:
            if not self.ensure_open():
                return 0

            return sum(
                1
                for entry in self.db.entries
                if entry.title != "📋 Metadados do Cofre"
                and not self._is_catalog_entry(entry)
            )
        except:
            return 0

    def update_entry(
        self,
        entry_object,
        title: str = None,
        username: str = None,
        password: str = None,
        url: str = None,
        notes: str = None,
        custom_properties: Optional[Dict[str, str]] = None,
        protected_properties: Optional[List[str]] = None,
    ) -> bool:
        """Atualiza uma entrada existente e seus campos personalizados"""
        try:
            if not self.ensure_open():
                return False

            # Atualizar campos se fornecidos
            if title is not None:
                entry_object.title = title
            if username is not None:
                entry_object.username = username
            if password is not None:
                entry_object.password = password
            if url is not None:
                entry_object.url = url
            if notes is not None:
                # Preservar metadados existentes e adicionar modificação
                timestamp = datetime.now().isoformat()
                if "--- Metadados ---" in notes:
                    # Atualizar metadados existentes
                    notes += f"\nModificado: {timestamp}"
                else:
                    # Adicionar novos metadados
                    notes += (
                        f"\n\n--- Metadados ---\nModificado: {timestamp}\n"
                        f"{NAME} {VERSION}"
                    )
                entry_object.notes = notes

            # Atualizar campos personalizados se fornecido
            if custom_properties is not None and hasattr(entry_object, "custom_properties"):
                current_keys = list(entry_object.custom_properties.keys())
                for old_key in current_keys:
                    if (
                        old_key not in custom_properties
                        or not str(custom_properties[old_key]).strip()
                    ):
                        try:
                            entry_object.delete_custom_property(old_key)
                        except Exception:
                            pass
                for k, v in custom_properties.items():
                    if k and str(v).strip():
                        is_prot = bool(protected_properties and k in protected_properties)
                        entry_object.set_custom_property(k, str(v), protect=is_prot)

            # CORREÇÃO: Usar salvamento seguro
            return self._safe_save_with_hmac()

        except Exception as e:
            self._notify("error", "Erro", f"Erro ao atualizar entrada: {str(e)}")
            return False

    def delete_entry(self, entry_object) -> bool:
        """Exclui uma entrada do cofre - VERSÃO CORRIGIDA"""
        try:
            if not self.ensure_open():
                return False

            # Mover para lixeira se disponível, senão deletar permanentemente
            if hasattr(self.db, "trash"):
                self.db.move_entry(entry_object, self.db.trash)
            else:
                self.db.delete_entry(entry_object)

            # CORREÇÃO: Usar salvamento seguro
            return self._safe_save_with_hmac()

        except Exception as e:
            self._notify("error", "Erro", f"Erro ao excluir entrada: {str(e)}")
            return False

    def create_unified_backup(self, backup_path: str, recovery_password: str) -> dict:
        """Cria um único arquivo .fcbak criptografado e autenticado."""
        if not backup_path.lower().endswith(".fcbak"):
            backup_path += ".fcbak"
        if os.path.exists(backup_path):
            raise FileExistsError("O arquivo de backup já existe.")
        if self._vault_access_lock_fd is None and not self._acquire_vault_access_lock():
            raise RuntimeError("Este cofre está aberto em outra instância.")
        if not self.ensure_open():
            raise RuntimeError("O cofre não está desbloqueado.")
        if not self._safe_save_with_hmac():
            raise RuntimeError("Não foi possível validar o KDBX atual antes do backup.")

        auxiliary = {}
        for name in (
            "senha_mestre.txt",
            "senha_mestre.txt.bak",
            "config_cofre.txt",
            "authentication_security.json",
            "app_config.json",
        ):
            path = os.path.join(self.pasta_cofre, name)
            if os.path.isfile(path):
                if os.path.getsize(path) > 2 * 1024 * 1024:
                    raise ValueError(f"Componente auxiliar excede o limite seguro: {name}")
                with open(path, "rb") as file:
                    auxiliary[name] = file.read()

        store = SecureSecretStore()
        totp_secret = store.get(SecureSecretStore.account("totp-secret", self.pasta_cofre))
        security_key = store.get(
            SecureSecretStore.account("security-state-hmac", self.pasta_cofre)
        )
        hmac_key = self._get_hmac_key()
        result = create_package(
            backup_path,
            self.db_path,
            self.db_path + ".hmac",
            hmac_key,
            recovery_password,
            auxiliary,
            totp_secret,
            security_key,
        )
        system_logger.log(
            "info",
            "backup",
            "Backup .fcbak criado e validado.",
            {"size": result["size"], "destination": backup_path},
        )
        return result

    def restore_unified_backup(
        self,
        backup_path: str,
        recovery_password: str,
        master_password: str,
        totp_code: Optional[str] = None,
    ) -> bool:
        """Restaura um único pacote .fcbak de forma transacional."""
        if not backup_path.lower().endswith(".fcbak"):
            raise ValueError("Formato de backup incompatível; selecione um arquivo .fcbak.")
        if self._vault_access_lock_fd is None and not self._acquire_vault_access_lock():
            raise RuntimeError("Este cofre está aberto em outra instância.")
        package = read_package(backup_path, recovery_password)
        password_hash = package["files"].get("senha_mestre.txt")
        if password_hash is None:
            raise ValueError("O pacote não contém o hash da senha mestra.")
        password_hash_text = password_hash.decode("utf-8").strip()
        if password_hash_text.startswith("$argon2"):
            try:
                argon2.PasswordHasher().verify(password_hash_text, master_password)
            except Exception as error:
                raise ValueError("Senha mestra original incorreta.") from error
        else:
            legacy = hashlib.sha256(master_password.encode("utf-8")).hexdigest()
            if not hmac.compare_digest(legacy, password_hash_text.lower()):
                raise ValueError("Senha mestra original incorreta.")

        totp_secret = package.get("totp_secret")
        if totp_secret:
            if not totp_code:
                raise ValueError("Informe o código TOTP original.")
            normalized = "".join(character for character in str(totp_code) if character.isdigit())
            import pyotp
            if len(normalized) != 6 or not pyotp.TOTP(totp_secret).verify(normalized, valid_window=1):
                raise ValueError("Código TOTP original inválido.")

        staging_directory = tempfile.mkdtemp(prefix=".forticore-fcbak-", dir=self.pasta_cofre)
        staged = []
        destinations = []
        snapshots = {}
        old_secrets = {}
        try:
            kdbx_destination = self.db_path
            hmac_destination = self.db_path + ".hmac"
            replacements = [
                (package["kdbx"], kdbx_destination),
                (package["kdbx_hmac"].encode("ascii"), hmac_destination),
            ]
            for name, content in package["files"].items():
                replacements.append((content, os.path.join(self.pasta_cofre, name)))

            for content, destination in replacements:
                fd, staged_path = tempfile.mkstemp(
                    dir=staging_directory,
                    prefix=".restore-",
                )
                with os.fdopen(fd, "wb") as file:
                    file.write(content)
                    file.flush()
                    os.fsync(file.fileno())
                staged.append((staged_path, destination))
                destinations.append(destination)

            snapshots = {}
            for destination in destinations:
                if os.path.exists(destination):
                    fd, snapshot = tempfile.mkstemp(dir=staging_directory)
                    with os.fdopen(fd, "wb") as file:
                        with open(destination, "rb") as source:
                            shutil.copyfileobj(source, file)
                        file.flush()
                        os.fsync(file.fileno())
                    snapshots[destination] = snapshot

            store = SecureSecretStore()
            old_secrets = {}
            secret_updates = (
                ("database-hmac", package["hmac_key"].hex()),
                ("security-state-hmac", package.get("security_state_key")),
                ("totp-secret", package.get("totp_secret")),
                ("master-password-format", "argon2id"),
            )
            for name, value in secret_updates:
                account = SecureSecretStore.account(name, self.pasta_cofre)
                old_secrets[account] = store.get(account)

            for staged_path, destination in staged:
                os.replace(staged_path, destination)
            for name, value in secret_updates:
                if value:
                    store.set(SecureSecretStore.account(name, self.pasta_cofre), value)

            if not self._verify_database_integrity():
                raise OSError("O cofre restaurado não passou na validação HMAC.")
            system_logger.log("info", "recovery", "Backup .fcbak restaurado e validado.")
            return True
        except Exception as error:
            for destination, snapshot in snapshots.items():
                if os.path.exists(destination):
                    os.unlink(destination)
                os.replace(snapshot, destination)
            try:
                store = SecureSecretStore()
                for account, old_value in old_secrets.items():
                    if old_value:
                        store.set(account, old_value)
                    else:
                        store.delete(account)
            except Exception as rollback_error:
                system_logger.log(
                    "critical",
                    "recovery",
                    "Falha ao restaurar segredos após erro de recuperação.",
                    repr(rollback_error),
                )
            system_logger.log("error", "recovery", "Falha ao restaurar backup.", repr(error))
            raise
        finally:
            shutil.rmtree(staging_directory, ignore_errors=True)

    def backup_database(self, backup_path: str) -> bool:
        """Cria backup do banco de dados"""
        try:
            if self._vault_access_lock_fd is None and not self._acquire_vault_access_lock():
                self._notify("error", "Cofre já aberto", "Este cofre está aberto em outra instância.")
                return False
            if not os.path.exists(self.db_path):
                return False

            if self.db and not self._safe_save_with_hmac():
                return False

            # Aguardar para garantir que o arquivo foi salvo
            time.sleep(0.2)
            self._copy_verified_backup(backup_path)
            return True

        except Exception as e:
            self._notify("error", "Erro", f"Erro ao fazer backup: {str(e)}")
            return False

    def restore_database(
        self,
        backup_path: str,
        master_password: Optional[str] = None,
        totp_code: Optional[str] = None,
    ) -> bool:
        """Restaura transacionalmente um pacote de recuperação completo."""
        snapshot_dir = None
        try:
            if self._vault_access_lock_fd is None and not self._acquire_vault_access_lock():
                self._notify("error", "Cofre já aberto", "Este cofre está aberto em outra instância.")
                return False
            if not os.path.exists(backup_path):
                self._notify("error", "Erro", "Arquivo de backup não encontrado!")
                return False
            if os.path.abspath(backup_path) == os.path.abspath(self.db_path):
                raise ValueError("Selecione um backup, não o arquivo do cofre atual.")

            backup_hmac_file = backup_path + ".hmac"
            recovery_file = backup_path + ".recovery"
            if not os.path.exists(backup_hmac_file):
                raise FileNotFoundError("Assinatura HMAC do backup não encontrada.")
            if not os.path.exists(recovery_file):
                raise FileNotFoundError(
                    "Pacote de recuperação completo não encontrado."
                )

            password = master_password or self.master_password or self._recovery_password()
            if not password:
                raise ValueError("A senha mestra original é necessária para a recuperação.")

            with open(recovery_file, "r", encoding="utf-8") as file:
                envelope = json.load(file)
            if (
                not isinstance(envelope, dict)
                or envelope.get("format") != "FortiCoreRecovery"
                or envelope.get("version") != 1
            ):
                raise ValueError("Formato de recuperação desconhecido.")

            salt = base64.b64decode(envelope["salt"], validate=True)
            nonce = base64.b64decode(envelope["nonce"], validate=True)
            ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
            key = self._derive_recovery_key(password, salt)
            try:
                plaintext = AESGCM(key).decrypt(
                    nonce,
                    ciphertext,
                    b"FortiCore-Recovery-v1",
                )
            except Exception as error:
                raise ValueError(
                    "Senha mestra incorreta ou pacote de recuperação adulterado."
                ) from error

            package = json.loads(plaintext.decode("utf-8"))
            if (
                package.get("format") != "FortiCoreRecovery"
                or package.get("version") != 1
                or not isinstance(package.get("files"), dict)
            ):
                raise ValueError("Conteúdo do pacote de recuperação inválido.")
            if "senha_mestre.txt" not in package["files"]:
                raise ValueError("O pacote não contém o hash da senha mestra.")
            if "authentication_security.json" not in package["files"]:
                raise ValueError("O pacote não contém o estado de autenticação.")

            with open(backup_path, "rb") as file:
                backup_data = file.read()
            kdbx_sha256 = hashlib.sha256(backup_data).hexdigest()
            if not hmac.compare_digest(kdbx_sha256, envelope["kdbx_sha256"]):
                raise ValueError("O conteúdo KDBX não corresponde ao pacote de recuperação.")

            hmac_key = bytes.fromhex(package["hmac_key"])
            if len(hmac_key) < 32:
                raise ValueError("Chave HMAC inválida no pacote de recuperação.")
            with open(backup_hmac_file, "r", encoding="utf-8") as file:
                expected_hmac = file.read().strip()
            calculated_hmac = hmac.new(hmac_key, backup_data, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(calculated_hmac, expected_hmac):
                raise ValueError("Assinatura HMAC do backup inválida.")
            if not hmac.compare_digest(calculated_hmac, envelope["kdbx_hmac"]):
                raise ValueError("Assinatura HMAC não corresponde ao pacote de recuperação.")

            password_hash = base64.b64decode(
                package["files"]["senha_mestre.txt"], validate=True
            ).decode("utf-8").strip()
            if password_hash.startswith("$argon2"):
                try:
                    argon2.PasswordHasher().verify(password_hash, password)
                except Exception as error:
                    raise ValueError("Senha mestra original incorreta.") from error
            else:
                legacy_hash = hashlib.sha256(password.encode("utf-8")).hexdigest()
                if not hmac.compare_digest(legacy_hash, password_hash.lower()):
                    raise ValueError("Senha mestra original incorreta.")
                password_hash = argon2.PasswordHasher(
                    time_cost=3,
                    memory_cost=65536,
                    parallelism=4,
                    hash_len=32,
                    type=argon2.Type.ID,
                ).hash(password)
                package["files"]["senha_mestre.txt"] = base64.b64encode(
                    password_hash.encode("utf-8")
                ).decode("ascii")

            totp_secret = package.get("totp_secret")
            if totp_secret:
                if not totp_code:
                    raise ValueError("Informe o código TOTP original para concluir a recuperação.")
                import pyotp
                normalized_code = "".join(
                    character for character in str(totp_code) if character.isdigit()
                )
                if len(normalized_code) != 6 or not pyotp.TOTP(totp_secret).verify(
                    normalized_code, valid_window=1
                ):
                    raise ValueError("Código TOTP original inválido.")

            snapshot_dir = tempfile.mkdtemp(prefix=".forticore-recovery-", dir=self.pasta_cofre)
            replacements = []
            destinations = [
                self.db_path,
                self.db_path + ".hmac",
                os.path.join(self.pasta_cofre, "senha_mestre.txt"),
                os.path.join(self.pasta_cofre, "senha_mestre.txt.bak"),
                os.path.join(self.pasta_cofre, "config_cofre.txt"),
                os.path.join(self.pasta_cofre, "authentication_security.json"),
                os.path.join(self.pasta_cofre, "app_config.json"),
            ]
            snapshots = {}
            for index, destination in enumerate(destinations):
                snapshot = os.path.join(snapshot_dir, str(index))
                if os.path.exists(destination):
                    shutil.copy2(destination, snapshot)
                    snapshots[destination] = snapshot
                else:
                    snapshots[destination] = None

            staged = []
            for source_data, destination in (
                (backup_data, self.db_path),
                (open(backup_hmac_file, "rb").read(), self.db_path + ".hmac"),
            ):
                fd, staged_path = tempfile.mkstemp(
                    dir=self.pasta_cofre,
                    prefix=".forticore-stage-",
                )
                with os.fdopen(fd, "wb") as file:
                    file.write(source_data)
                    file.flush()
                    os.fsync(file.fileno())
                staged.append((staged_path, destination))

            for name, encoded in package["files"].items():
                content = base64.b64decode(encoded, validate=True)
                fd, staged_path = tempfile.mkstemp(
                    dir=self.pasta_cofre,
                    prefix=".forticore-stage-",
                )
                with os.fdopen(fd, "wb") as file:
                    file.write(content)
                    file.flush()
                    os.fsync(file.fileno())
                staged.append((staged_path, os.path.join(self.pasta_cofre, name)))

            self.db = None
            self.master_password = None

            store = SecureSecretStore()
            hmac_account = SecureSecretStore.account("database-hmac", self.pasta_cofre)
            security_account = SecureSecretStore.account(
                "security-state-hmac", self.pasta_cofre
            )
            totp_account = SecureSecretStore.account("totp-secret", self.pasta_cofre)
            secret_accounts = [
                (hmac_account, hmac_key.hex()),
                (security_account, package.get("security_state_key")),
                (totp_account, totp_secret),
            ]
            old_secrets = {}
            for account, _new_secret in secret_accounts:
                old_secrets[account] = store.get(account)

            try:
                for staged_path, destination in staged:
                    os.replace(staged_path, destination)
                    replacements.append(destination)

                for account, new_secret in secret_accounts:
                    if new_secret:
                        store.set(account, new_secret)

                if not self._verify_database_integrity():
                    raise OSError("A integridade do cofre restaurado não foi confirmada.")

                self.master_password = password
                from pykeepass import PyKeePass
                self.db = PyKeePass(self.db_path, password=password)
            except Exception:
                for destination in replacements:
                    snapshot = snapshots.get(destination)
                    if snapshot:
                        os.replace(snapshot, destination)
                        snapshots[destination] = None
                    elif os.path.exists(destination):
                        os.unlink(destination)
                for account, old_secret in old_secrets.items():
                    if old_secret:
                        store.set(account, old_secret)
                    else:
                        store.delete(account)
                self.db = None
                self.master_password = None
                raise

            shutil.rmtree(snapshot_dir)
            snapshot_dir = None
            self._notify(
                "info", "Sucesso", "Cofre, senha mestra e segundo fator restaurados com sucesso."
            )
            return True

        except Exception as error:
            self._notify("error", "Erro", f"Erro ao restaurar backup: {error}")
            return False
        finally:
            if snapshot_dir and os.path.isdir(snapshot_dir):
                shutil.rmtree(snapshot_dir, ignore_errors=True)

    def change_master_password(self, new_password: str) -> bool:
        """Altera a senha mestra do cofre"""
        try:
            if not self.ensure_open():
                return False

            if len(new_password) < 8:
                self._notify(
                    "error",
                    "Erro", "Nova senha deve ter pelo menos 8 caracteres!"
                )
                return False

            # Alterar senha
            self.db.password = new_password

            # CORREÇÃO: Usar salvamento seguro
            if self._safe_save_with_hmac():
                # Atualizar senha em memória APENAS se salvamento foi bem-sucedido
                self.master_password = new_password
                return True
            else:
                return False

        except Exception as e:
            self._notify("error", "Erro", f"Erro ao alterar senha: {str(e)}")
            return False

    def get_database_stats(self) -> Dict:
        """Retorna estatísticas do banco de dados"""
        try:
            if not self.ensure_open():
                return {
                    "total_entries": 0,
                    "total_groups": 0,
                    "database_size": 0,
                    "integrity_verified": False,
                    "created": None,
                    "last_modified": None,
                }

            stats = {
                "total_entries": len(
                    [
                        e
                        for e in self.db.entries
                        if e.title != "📋 Metadados do Cofre"
                        and not self._is_catalog_entry(e)
                    ]
                ),
                "total_groups": len(self.db.groups),
                "database_size": (
                    os.path.getsize(self.db_path) if os.path.exists(self.db_path) else 0
                ),
                "integrity_verified": self._verify_database_integrity(),
                "created": None,
                "last_modified": None,
            }

            # Tentar obter datas dos metadados
            for entry in self.db.entries:
                if entry.title == "📋 Metadados do Cofre":
                    if entry.notes and "Criado em:" in entry.notes:
                        # Extrair data de criação das notas
                        for line in entry.notes.split("\n"):
                            if line.startswith("Criado em:"):
                                stats["created"] = line.replace(
                                    "Criado em:", ""
                                ).strip()
                                break
                    break

            # Data de última modificação do arquivo
            if os.path.exists(self.db_path):
                mtime = os.path.getmtime(self.db_path)
                stats["last_modified"] = datetime.fromtimestamp(mtime).isoformat()

            return stats

        except Exception as e:
            print(f"Erro ao obter estatísticas: {e}")
            return {
                "total_entries": 0,
                "total_groups": 0,
                "database_size": 0,
                "integrity_verified": False,
                "created": None,
                "last_modified": None,
            }

    def close_database(self):
        """Fecha o banco de dados e limpa senha da memória - VERSÃO CORRIGIDA"""
        save_succeeded = True
        if self.db:
            try:
                # CORREÇÃO: Salvar uma última vez antes de fechar
                save_succeeded = self._safe_save_with_hmac()
                if not save_succeeded:
                    self._notify(
                        "error",
                        "Falha ao bloquear cofre",
                        "Não foi possível confirmar o salvamento final do cofre.",
                    )

            except Exception as e:
                print(f"Erro ao salvar antes de fechar: {e}")
            finally:
                self.db = None

        self.master_password = None
        self._pending_save = False
        self._release_vault_access_lock()

        if not self._close_auth_session():
            save_succeeded = False
        return save_succeeded

    def is_database_locked(self) -> bool:
        """Verifica se o banco está travado (fechado)"""
        return self.db is None

    def export_to_csv(self, csv_path: str) -> bool:
        """Exporta entradas para CSV (sem senhas por segurança)"""
        try:
            if not self.ensure_open():
                return False

            import csv

            entries = self.get_all_entries()

            with open(csv_path, "w", newline="", encoding="utf-8") as csvfile:
                fieldnames = ["title", "username", "url", "created", "modified"]
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)

                writer.writeheader()
                for entry in entries:
                    writer.writerow(
                        {
                            "title": entry["title"],
                            "username": entry["username"],
                            "url": entry["url"],
                            "created": (
                                entry["created"][:10] if entry["created"] else ""
                            ),  # Só a data
                            "modified": (
                                entry["modified"][:10] if entry["modified"] else ""
                            ),
                        }
                    )

            return True

        except Exception as e:
            self._notify("error", "Erro", f"Erro ao exportar: {str(e)}")
            return False

    def import_from_csv(self, csv_path: str) -> bool:
        """Importa entradas de arquivo CSV - VERSÃO CORRIGIDA"""
        try:
            if not self.ensure_open():
                return False

            import csv

            imported_count = 0
            errors = []

            with open(csv_path, "r", newline="", encoding="utf-8") as csvfile:
                # Detectar automaticamente o delimitador
                sample = csvfile.read(1024)
                csvfile.seek(0)
                sniffer = csv.Sniffer()
                delimiter = sniffer.sniff(sample).delimiter

                reader = csv.DictReader(csvfile, delimiter=delimiter)

                # Verificar se tem as colunas necessárias
                required_columns = ["title"]

                if not any(col in reader.fieldnames for col in required_columns):
                    self._notify(
                        "error",
                        "Erro", "CSV deve conter pelo menos uma coluna 'title'!"
                    )
                    return False

                # CORREÇÃO: Coletar todas as entradas primeiro, depois salvar uma vez
                entries_to_add = []

                for row_num, row in enumerate(reader, start=2):
                    try:
                        # Limpar dados
                        title = str(row.get("title", "")).strip()
                        username = str(row.get("username", "")).strip()
                        password = str(row.get("password", "")).strip()
                        url = str(row.get("url", "")).strip()
                        notes = str(row.get("notes", "")).strip()

                        # Título é obrigatório
                        if not title:
                            errors.append(f"Linha {row_num}: Título vazio")
                            continue

                        # Adicionar prefixo de importação
                        title = f"[CSV] {title}"

                        # Adicionar metadados às notas
                        import_notes = f"Importado de CSV em {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
                        if notes:
                            import_notes = f"{notes}\n\n{import_notes}"

                        entries_to_add.append(
                            {
                                "title": title,
                                "username": username,
                                "password": password,
                                "url": url,
                                "notes": import_notes,
                            }
                        )

                    except Exception as e:
                        errors.append(f"Linha {row_num}: Erro - {str(e)}")
                        continue

                # CORREÇÃO: Adicionar todas as entradas e salvar UMA vez
                if entries_to_add:
                    # Encontrar ou criar grupo principal
                    main_group = None
                    for group in self.db.groups:
                        if group.name == "FortiCore Senhas":
                            main_group = group
                            break

                    if not main_group:
                        main_group = self.db.add_group(
                            self.db.root_group, "FortiCore Senhas"
                        )

                    # Adicionar todas as entradas
                    for entry_data in entries_to_add:
                        try:
                            timestamp = datetime.now().isoformat()
                            enhanced_notes = (
                                f"{entry_data['notes']}\n\n--- Metadados ---\n"
                                f"Criado: {timestamp}\n{NAME} {VERSION}"
                            )

                            self.db.add_entry(
                                main_group,
                                title=entry_data["title"],
                                username=entry_data["username"],
                                password=entry_data["password"],
                                url=entry_data["url"],
                                notes=enhanced_notes,
                            )
                            imported_count += 1
                        except Exception as e:
                            errors.append(
                                f"Erro ao adicionar '{entry_data['title']}': {str(e)}"
                            )

                    # CORREÇÃO: Salvar UMA ÚNICA VEZ após todas as adições
                    if not self._safe_save_with_hmac():
                        self._notify(
                            "error",
                            "Erro", "Falha ao salvar entradas importadas!"
                        )
                        return False

            # Mostrar resultado
            result_msg = f"Importadas {imported_count} entradas com sucesso!"
            if errors:
                result_msg += f"\n\nErros encontrados:\n" + "\n".join(
                    errors[:5]
                )  # Mostrar só os primeiros 5 erros
                if len(errors) > 5:
                    result_msg += f"\n... e mais {len(errors) - 5} erros."

            self._notify("info", "Importação CSV", result_msg)
            return imported_count > 0

        except Exception as e:
            self._notify("error", "Erro", f"Erro na importação CSV: {str(e)}")
            return False

    def import_from_old_system(self, old_dados_file: str, old_key_file: str) -> bool:
        """Importa dados do sistema antigo (cripto_cofre)"""
        try:
            if not self.ensure_open():
                return False

            # Importar módulo antigo temporariamente
            import json
            import base64
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.primitives import padding
            from cryptography.hazmat.backends import default_backend

            # Ler chave antiga
            with open(old_key_file, "rb") as f:
                old_key = f.read()

            # Ler dados antigos
            with open(old_dados_file, "r") as f:
                old_data = json.load(f)

            # Descriptografar e importar
            backend = default_backend()
            imported_count = 0

            # CORREÇÃO: Coletar entradas primeiro, salvar depois
            entries_to_add = []

            for keyword, encrypted_entries in old_data.items():
                for encrypted_entry in encrypted_entries:
                    try:
                        # Descriptografar entrada antiga
                        dado_bytes = base64.b64decode(encrypted_entry)
                        iv = dado_bytes[:16]
                        criptografado = dado_bytes[16:]

                        cipher = Cipher(
                            algorithms.AES(old_key), modes.CBC(iv), backend=backend
                        )
                        decryptor = cipher.decryptor()
                        dados_preenchidos = (
                            decryptor.update(criptografado) + decryptor.finalize()
                        )

                        unpadder = padding.PKCS7(128).unpadder()
                        decrypted_data = (
                            unpadder.update(dados_preenchidos) + unpadder.finalize()
                        ).decode()

                        # Tentar fazer parse se for JSON
                        try:
                            parsed_data = json.loads(decrypted_data)
                            password = parsed_data.get("senha", decrypted_data)
                            old_notes = f"Importado do sistema antigo\n{decrypted_data}"
                        except:
                            password = decrypted_data
                            old_notes = "Importado do sistema antigo"

                        entries_to_add.append(
                            {
                                "title": f"[IMPORTADO] {keyword}",
                                "username": "Usuário Importado",
                                "password": password,
                                "url": "",
                                "notes": old_notes,
                            }
                        )

                    except Exception as e:
                        print(f"Erro ao importar entrada: {e}")
                        continue

            # CORREÇÃO: Adicionar todas as entradas e salvar UMA vez
            if entries_to_add:
                # Encontrar ou criar grupo principal
                main_group = None
                for group in self.db.groups:
                    if group.name == "FortiCore Senhas":
                        main_group = group
                        break

                if not main_group:
                    main_group = self.db.add_group(
                        self.db.root_group, "FortiCore Senhas"
                    )

                # Adicionar todas as entradas
                for entry_data in entries_to_add:
                    try:
                        timestamp = datetime.now().isoformat()
                        enhanced_notes = (
                            f"{entry_data['notes']}\n\n--- Metadados ---\n"
                            f"Criado: {timestamp}\n{NAME} {VERSION}"
                        )

                        self.db.add_entry(
                            main_group,
                            title=entry_data["title"],
                            username=entry_data["username"],
                            password=entry_data["password"],
                            url=entry_data["url"],
                            notes=enhanced_notes,
                        )
                        imported_count += 1
                    except Exception as e:
                        print(f"Erro ao adicionar entrada importada: {e}")

                # CORREÇÃO: Salvar UMA ÚNICA VEZ
                if self._safe_save_with_hmac():
                    self._notify(
                        "info",
                        "Importação",
                        f"Importadas {imported_count} entradas do sistema antigo!",
                    )
                    return True
                else:
                    self._notify(
                        "error", "Erro", "Falha ao salvar entradas importadas!"
                    )
                    return False
            else:
                self._notify("info", "Importação", "Nenhuma entrada foi importada.")
                return False

        except Exception as e:
            self._notify("error", "Erro", f"Erro na importação: {str(e)}")
            return False

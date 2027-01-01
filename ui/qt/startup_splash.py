"""Qt splash screen with asynchronous dependency, configuration, and integrity checks.s"""

import hashlib
import hmac
import importlib.util
import os
import time

from PySide6.QtCore import QObject, QThread, QTimer, Qt, Signal, Slot
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QVBoxLayout,
)

from ui.assets.icons import load_app_icon
from utils.translations import translate_text, translate_widget_tree
from utils.startup_metrics import startup_metrics
from utils.version import DISPLAY_VERSION, NAME


class _StartupCheckWorker(QObject):
    completed = Signal(list, list)

    def __init__(self, config_manager, keepass_manager, authentication):
        super().__init__()
        self.config_manager = config_manager
        self.keepass_manager = keepass_manager
        self.authentication = authentication
        self._results = []
        self._failures = []

    @Slot()
    def run(self):
        started = time.perf_counter()
        try:
            self._run_checks()
        except Exception as error:
            stage = startup_metrics.current_stage
            startup_metrics.record_error(stage, error)
            self._failures.append(
                f"Verificação interrompida na etapa '{stage}' "
                f"({type(error).__name__}); o cofre permanecerá bloqueado."
            )
        finally:
            startup_metrics.record_elapsed("essential_security_checks", started)
            self.completed.emit(self._results, self._failures)

    def _run_checks(self):
        results = self._results
        failures = self._failures
        startup_metrics.set_stage("startup_checks:dependencies")
        for label, module in (
            ("PySide6 Qt Widgets", "PySide6.QtWidgets"),
            ("PyKeePass", "pykeepass"),
            ("Argon2", "argon2"),
            ("TOTP", "pyotp"),
            ("Cryptography", "cryptography"),
        ):
            try:
                available = importlib.util.find_spec(module) is not None
            except (ImportError, ModuleNotFoundError, ValueError) as error:
                available = False
                failures.append(f"{label}: erro ao verificar ({error}).")
            results.append(f"{label}: {'disponível' if available else 'indisponível'}")
            if not available:
                failures.append(f"Dependência indisponível: {label}.")

        hmac_available = (
            len(
                hmac.new(
                    b"FortiCore startup probe",
                    hashlib.sha256().digest(),
                    hashlib.sha256,
                ).digest()
            )
            == hashlib.sha256().digest_size
        )
        results.append(
            "HMAC-SHA256: " + ("disponível" if hmac_available else "indisponível")
        )
        if not hmac_available:
            failures.append("A primitiva HMAC-SHA256 não está disponível.")

        startup_metrics.set_stage("startup_checks:preferences")
        try:
            config_path = self.config_manager._get_config_path()
            results.append(
                "Preferências: "
                + (
                    "carregadas"
                    if os.path.isfile(config_path)
                    else "valores padrão em uso"
                )
            )
        except (OSError, AttributeError) as error:
            results.append(f"Preferências: falha ao consultar ({error})")
            failures.append(f"Não foi possível consultar as preferências: {error}")

        startup_metrics.set_stage("startup_checks:storage")
        try:
            storage_ready = os.path.isdir(
                self.keepass_manager.pasta_cofre
            ) and os.access(self.keepass_manager.pasta_cofre, os.W_OK)
            results.append(
                "Armazenamento local: "
                + (
                    "disponível para gravação"
                    if storage_ready
                    else "indisponível para gravação"
                )
            )
            if not storage_ready:
                failures.append(
                    "A pasta local do cofre não está disponível para gravação."
                )
        except OSError as error:
            results.append(f"Armazenamento local: falha ao consultar ({error})")
            failures.append(f"Não foi possível consultar o armazenamento: {error}")

        startup_metrics.set_stage("startup_checks:authentication")
        password_status = self.authentication.password_hash_status()
        password_message = {
            "argon2id": "Argon2id configurado",
            "legacy_sha256": "hash SHA-256 legado; autenticação continua necessária",
            "missing": "configuração inicial necessária",
            "unreadable": "arquivo inacessível",
            "invalid": "formato inválido",
        }.get(password_status, "estado desconhecido")
        results.append(f"Senha mestra: {password_message}")
        if password_status in {"unreadable", "invalid"}:
            failures.append("O estado do hash da senha mestra precisa de atenção.")

        totp_status = self.authentication.totp_status()
        results.append(
            "TOTP: "
            + {
                "configured": "chave configurada",
                "missing": "configuração inicial necessária",
                "invalid": "chave inválida",
                "requires_reenrollment": "nova inscrição necessária",
                "unavailable": "armazenamento seguro indisponível",
            }.get(totp_status, "estado desconhecido")
        )
        if totp_status == "invalid":
            failures.append("A chave TOTP configurada é inválida.")
        elif totp_status == "unavailable":
            failures.append(
                "Não foi possível acessar a chave TOTP protegida; "
                "a autenticação permanecerá bloqueada."
            )
        elif totp_status == "requires_reenrollment":
            failures.append(
                "A chave TOTP precisa ser reinscrita antes de autenticar."
            )

        security_state = getattr(
            getattr(self.authentication, "guard", None), "state", None
        )
        if security_state is not None and not security_state.integrity_valid:
            failures.append(
                "O estado de segurança não pôde ser validado; "
                "o cofre permanecerá bloqueado."
            )
            load_failure = security_state.load_failure or {}
            startup_metrics.record_error(
                "authentication_security_state",
                load_failure.get("exception_type", "CorruptSecurityState"),
                cause_types=load_failure.get("cause_types", ()),
                system_error_code=load_failure.get("system_error_code"),
            )
            if load_failure.get("system_error_code") is not None:
                results.append(
                    "Diagnóstico do armazenamento seguro: "
                    f"código Windows {load_failure['system_error_code']}"
                )

        startup_metrics.set_stage("startup_checks:vault_integrity")
        try:
            if self.keepass_manager.database_exists():
                integrity_ok = self.keepass_manager._verify_database_integrity()
                results.append(
                    "Integridade HMAC: "
                    + (
                        "assinatura válida; cofre permanece bloqueado"
                        if integrity_ok
                        else "falha; abertura do cofre será impedida"
                    )
                )
                if not integrity_ok:
                    failures.append(
                        "A assinatura HMAC do cofre não foi validada; ele permanecerá bloqueado."
                    )
            else:
                results.append(
                    "Integridade HMAC: não aplicável (cofre ainda não criado)"
                )
        except (OSError, RuntimeError, ValueError) as error:
            results.append(f"Integridade HMAC: consulta falhou ({error})")
            failures.append(f"Não foi possível verificar a integridade: {error}")


class QtStartupSplash(QDialog):
    """Brief, non-blocking startup presentation; it never opens the vault."""

    def __init__(self, config_manager, keepass_manager, authentication, parent=None):
        super().__init__(parent)
        self.results = []
        self.failures = []
        self.config_manager = config_manager
        self._checks_done = False
        self._checks_started = False
        self.setWindowTitle(f"{NAME} {DISPLAY_VERSION}")
        self.setWindowFlags(Qt.WindowType.SplashScreen)
        self.setModal(True)
        self.setFixedWidth(520)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 22)
        logo_row = QHBoxLayout()
        app_icon = load_app_icon()
        icon_label = QLabel()
        if not app_icon.isNull():
            self.setWindowIcon(app_icon)
            icon_label.setPixmap(app_icon.pixmap(56, 56))
        else:
            icon_label.setText("🛡")
            icon_label.setStyleSheet("font-size: 32pt;")
        logo_row.addWidget(icon_label)
        branding = QVBoxLayout()
        title = QLabel("FortiCore Sentinel")
        title.setObjectName("brandName")
        branding.addWidget(title)
        branding.addWidget(QLabel(DISPLAY_VERSION))
        logo_row.addLayout(branding, 1)
        layout.addLayout(logo_row)
        motto = QLabel("Sua vida digital, sob sua proteção.")
        motto.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(motto)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        layout.addWidget(self.progress)
        self.status = QLabel("Verificando dependências, preferências e armazenamento…")
        layout.addWidget(self.status)
        self.details = QLabel("O cofre não será desbloqueado durante a inicialização.")
        self.details.setWordWrap(True)
        layout.addWidget(self.details)

        translate_widget_tree(self, config_manager)

        self._thread = QThread(self)
        self._start_checks_timer = QTimer(self)
        self._start_checks_timer.setSingleShot(True)
        self._start_checks_timer.timeout.connect(self._start_checks)
        self._worker = _StartupCheckWorker(
            config_manager, keepass_manager, authentication
        )
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.completed.connect(self._checks_complete)
        self._worker.completed.connect(
            self._thread.quit, Qt.ConnectionType.DirectConnection
        )
        self._thread.finished.connect(self._worker.deleteLater)

    def showEvent(self, event):
        super().showEvent(event)
        if not self._checks_started and not self._checks_done:
            self._start_checks_timer.start(0)

    @Slot()
    def _start_checks(self):
        if self._checks_started or self._checks_done:
            return
        self._checks_started = True
        self._thread.start()

    @Slot(list, list)
    def _checks_complete(self, results, failures):
        self._checks_done = True
        self.results = results
        self.failures = failures
        self.progress.setRange(0, 100)
        self.progress.setValue(100)
        status = (
            "Verificações concluídas"
            if not failures
            else f"Verificações concluídas com {len(failures)} alerta(s)"
        )
        self.status.setText(translate_text(self.config_manager, status))
        self.details.setText("\n".join(results + ([""] + failures if failures else [])))
        translate_widget_tree(self, self.config_manager)
        self.accept()

    def reject(self):
        if not self._checks_done:
            return
        super().reject()

    def closeEvent(self, event):
        if not self._checks_done:
            event.ignore()
            return
        super().closeEvent(event)

    def wait_for_checks(self, timeout_ms=None):
        if not self._checks_done:
            raise RuntimeError(
                "As verificações de inicialização ainda não foram concluídas."
            )
        finished = (
            self._thread.wait()
            if timeout_ms is None
            else self._thread.wait(timeout_ms)
        )
        if not finished:
            raise RuntimeError(
                "A thread de verificações não encerrou após concluir o trabalho."
            )

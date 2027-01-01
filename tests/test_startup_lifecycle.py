import json
import os
import time
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QMainWindow

from ui.qt import main_window
from ui.qt.main_window import _acquire_single_instance_lock
from ui.qt.startup_splash import QtStartupSplash
from utils.config_manager import ConfigManager
from utils.secure_secret_store import SecureSecretStore


class _Config:
    def __init__(self, path):
        self.path = path

    def _get_config_path(self):
        return str(self.path)

    def get(self, key, default=None):
        return default


class _Vault:
    def __init__(self, path):
        self.pasta_cofre = str(path)

    def database_exists(self):
        return False


class _Authentication:
    def __init__(self, fail=False, security_failure=None, totp_status="missing"):
        self.fail = fail
        self.totp = totp_status
        self.guard = SimpleNamespace(
            state=SimpleNamespace(
                integrity_valid=security_failure is None,
                load_failure=security_failure,
            )
        )

    def password_hash_status(self):
        if self.fail:
            raise RuntimeError("test-only startup failure")
        return "missing"

    def totp_status(self):
        return self.totp


@pytest.fixture(scope="module")
def application():
    return QApplication.instance() or QApplication([])


def _run_splash(application, tmp_path, authentication):
    splash = QtStartupSplash(
        _Config(tmp_path / "app_config.json"),
        _Vault(tmp_path),
        authentication,
    )
    application.processEvents()
    assert not splash._checks_done
    assert not splash._thread.isRunning()
    started = time.perf_counter()
    splash.exec()
    splash.wait_for_checks()
    elapsed = time.perf_counter() - started
    application.processEvents()
    return splash, elapsed


def test_startup_splash_worker_quits_without_blocking_gui(application, tmp_path):
    splash, elapsed = _run_splash(application, tmp_path, _Authentication())

    assert splash._checks_done
    assert not splash._thread.isRunning()
    assert splash.failures == []
    assert elapsed < 2.0


def test_startup_splash_reports_worker_exception_and_finishes(application, tmp_path):
    splash, elapsed = _run_splash(
        application,
        tmp_path,
        _Authentication(fail=True),
    )

    assert splash._checks_done
    assert not splash._thread.isRunning()
    assert any("RuntimeError" in failure for failure in splash.failures)
    assert any("permanecerá bloqueado" in failure for failure in splash.failures)
    assert elapsed < 2.0


def test_splash_surfaces_credential_manager_error_code_without_secrets(
    application, tmp_path
):
    auth = _Authentication(
        security_failure={
            "exception_type": "CorruptSecurityState",
            "cause_types": [
                "CorruptSecurityState",
                "SecureSecretStoreError",
                "error",
            ],
            "system_error_code": 8,
        },
        totp_status="unavailable",
    )
    splash, _ = _run_splash(application, tmp_path, auth)

    assert any("código Windows 8" in result for result in splash.results)
    assert any("estado de segurança" in failure for failure in splash.failures)
    assert any("chave TOTP protegida" in failure for failure in splash.failures)


def test_single_instance_lock_is_scoped_to_user_data(tmp_path, monkeypatch):
    user_data_root = tmp_path / "not-created-yet"
    monkeypatch.setattr(
        "ui.qt.main_window.get_personal_data_root",
        lambda: user_data_root,
    )
    first_lock = _acquire_single_instance_lock()

    assert first_lock is not None
    assert user_data_root.is_dir()
    assert _acquire_single_instance_lock() is None

    first_lock.unlock()
    second_lock = _acquire_single_instance_lock()
    assert second_lock is not None
    second_lock.unlock()


def test_startup_credential_error_is_visible_and_records_windows_code(
    application, tmp_path, monkeypatch
):
    class _ConfigManager:
        @staticmethod
        def get_instance():
            return _Config(tmp_path / "app_config.json")

    class _Theme:
        @staticmethod
        def apply(*args, **kwargs):
            return None

        @staticmethod
        def current_style():
            return "forticore_sentinel"

    cause = OSError("sensitive underlying test value")
    cause.winerror = 8
    store_error = RuntimeError("secure store failure")
    store_error.__cause__ = cause
    startup_error = RuntimeError("credential startup failure")
    startup_error.__cause__ = store_error
    dialogs = []

    def fail_authentication(_vault_directory):
        raise startup_error

    monkeypatch.setenv("FORTICORE_USER_DATA", str(tmp_path))
    monkeypatch.setattr(main_window, "create_application", lambda argv=None: application)
    monkeypatch.setattr(main_window, "ConfigManager", _ConfigManager)
    monkeypatch.setattr(main_window, "QtThemeManager", lambda _config: _Theme())
    monkeypatch.setattr(
        main_window,
        "KeePassManager",
        lambda config_manager=None: SimpleNamespace(pasta_cofre=str(tmp_path)),
    )
    monkeypatch.setattr(main_window, "AuthenticationService", fail_authentication)
    monkeypatch.setattr(main_window, "_acquire_single_instance_lock", object)
    monkeypatch.setattr(
        main_window.QMessageBox,
        "critical",
        lambda *args: dialogs.append(args),
    )

    assert main_window.run_qt_pilot([]) == 1
    assert len(dialogs) == 1
    assert "Código do sistema Windows: 8" in dialogs[0][2]
    assert "sensitive underlying test value" not in dialogs[0][2]


def test_successful_startup_shows_window_before_entering_event_loop(
    application, tmp_path, monkeypatch
):
    class _ConfigManager:
        @staticmethod
        def get_instance():
            return _Config(tmp_path / "app_config.json")

    class _Theme:
        @staticmethod
        def apply(*args, **kwargs):
            return None

        @staticmethod
        def current_style():
            return "forticore_sentinel"

    class _Splash:
        failures = []

        def __init__(self, *args):
            pass

        @staticmethod
        def exec():
            return 0

        @staticmethod
        def wait_for_checks():
            return None

    shown = []

    class _Window(QMainWindow):
        def __init__(self, *args, **kwargs):
            super().__init__()

        def showNormal(self):
            super().showNormal()
            shown.append(self.isVisible() and not self.isMinimized())
            QTimer.singleShot(250, self.close)

    monkeypatch.setenv("FORTICORE_USER_DATA", str(tmp_path))
    monkeypatch.setattr(main_window, "create_application", lambda argv=None: application)
    monkeypatch.setattr(main_window, "ConfigManager", _ConfigManager)
    monkeypatch.setattr(main_window, "QtThemeManager", lambda _config: _Theme())
    monkeypatch.setattr(
        main_window,
        "KeePassManager",
        lambda config_manager=None: SimpleNamespace(pasta_cofre=str(tmp_path)),
    )
    monkeypatch.setattr(main_window, "AuthenticationService", lambda _path: object())
    monkeypatch.setattr(main_window, "QtStartupSplash", _Splash)
    monkeypatch.setattr(main_window, "MainWindow", _Window)
    monkeypatch.setattr(main_window, "_acquire_single_instance_lock", object)

    assert main_window.run_qt_pilot([]) == 0
    assert shown == [True]
    assert all(not widget.isVisible() for widget in application.topLevelWidgets())


def test_python_startup_presents_real_main_window_and_exits_cleanly(
    application, tmp_path, monkeypatch
):
    class _MemorySecretStore:
        secrets = {}

        @staticmethod
        def account(namespace, vault_directory):
            return SecureSecretStore.account(namespace, vault_directory)

        def get(self, account):
            return self.secrets.get(account)

        def set(self, account, secret):
            self.secrets[account] = secret

        def delete(self, account):
            self.secrets.pop(account, None)

    personal_root = tmp_path / "FortiCore Sentinel"
    vault_path = personal_root / "Vault176235"
    vault_path.mkdir(parents=True)
    (vault_path / "app_config.json").write_text(
        json.dumps(
            {
                "confirm_on_exit": False,
                "start_minimized": False,
                "environment_inspector_prompted": True,
                "interactive_tutorials_enabled": False,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("FORTICORE_USER_DATA", str(tmp_path))
    monkeypatch.setattr(
        "core.security_state.SecureSecretStore", _MemorySecretStore
    )
    monkeypatch.setattr(
        "core.authentication_service.SecureSecretStore", _MemorySecretStore
    )
    startup_dialogs = []
    exit_prompts = []
    monkeypatch.setattr(
        main_window.QMessageBox,
        "critical",
        lambda *args: startup_dialogs.append(args),
    )
    monkeypatch.setattr(
        main_window.QMessageBox,
        "question",
        lambda *args: exit_prompts.append(args)
        or main_window.QMessageBox.StandardButton.Yes,
    )
    original_show_normal = main_window.MainWindow.showNormal
    visibility = []

    def show_then_close(window):
        original_show_normal(window)
        visibility.append(window.isVisible() and not window.isMinimized())
        QTimer.singleShot(500, window.close)

    ConfigManager._instance = None
    monkeypatch.setattr(main_window.MainWindow, "showNormal", show_then_close)
    try:
        assert main_window.run_qt_pilot([]) == 0
    finally:
        ConfigManager._instance = None

    report_path = tmp_path / "FortiCoreSentinel" / "Logs" / "startup-performance.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert startup_dialogs == []
    assert exit_prompts == []
    assert visibility == [True]
    assert report["milestones_ms"]["main_window_shown"] >= 0
    assert report["milestones_ms"]["event_loop_responsive"] >= 0
    assert report["window_state"] == "closed"
    assert report["event_loop_state"] == "exited"
    assert all(not widget.isVisible() for widget in application.topLevelWidgets())

from unittest.mock import patch

from utils.config_manager import ConfigManager
from utils.clipboard_manager import ClipboardManager


class FakeScheduler:
    def __init__(self):
        self.callback = None

    def after(self, delay, callback):
        self.callback = callback
        return "scheduled"

    def after_cancel(self, callback_id):
        self.callback = None

    def run_pending(self):
        callback, self.callback = self.callback, None
        if callback is not None:
            callback()


class FakeConfigManager:
    def __init__(self, values):
        self.values = values

    def get(self, key, default=None):
        return self.values.get(key, default)


def test_sensitive_clipboard_zero_setting_uses_safe_minimum(monkeypatch):
    clipboard = {"value": ""}
    monkeypatch.setattr(
        "utils.clipboard_manager.pyperclip.copy",
        lambda value: clipboard.update(value=value),
    )
    monkeypatch.setattr(
        "utils.clipboard_manager.pyperclip.paste",
        lambda: clipboard["value"],
    )
    scheduler = FakeScheduler()
    manager = ClipboardManager(
        scheduler,
        FakeConfigManager({"auto_clear_clipboard_seconds": 0}),
    )

    manager.copy("sensitive", sensitive=True)
    assert scheduler.callback is not None
    scheduler.run_pending()
    assert clipboard["value"] == ""


def test_new_install_defaults_to_lock_on_minimize(tmp_path):
    with patch("utils.config_manager.get_pasta_cofre", return_value=str(tmp_path)):
        ConfigManager._instance = None
        manager = ConfigManager.get_instance()
        assert manager.get("lock_on_minimize") is True


def test_existing_config_can_preserve_explicit_lock_preference(tmp_path):
    config = tmp_path / "app_config.json"
    tmp_path.mkdir(exist_ok=True)
    config.write_text(
        '{"lock_on_minimize": false}',
        encoding="utf-8",
    )
    with patch("utils.config_manager.get_pasta_cofre", return_value=str(tmp_path)):
        ConfigManager._instance = None
        manager = ConfigManager.get_instance()
        assert manager.get("lock_on_minimize") is False

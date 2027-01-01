import json
import os
from pathlib import Path
from unittest.mock import patch

from utils.startup_metrics import StartupMetrics


def test_startup_metrics_write_only_timing_metadata(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTICORE_USER_DATA", str(tmp_path))
    metrics = StartupMetrics()
    metrics.mark("entrypoint_started")
    metrics.record_elapsed("configuration_load", metrics.started)

    report_path = metrics.flush()
    report = json.loads(report_path.read_text(encoding="utf-8"))

    assert report_path == (
        tmp_path / "FortiCoreSentinel" / "Logs" / "startup-performance.json"
    )
    assert report["measurements_ms"]["configuration_load"] >= 0
    assert report["milestones_ms"]["entrypoint_started"] >= 0
    assert "password" not in report
    assert "secret" not in report


def test_startup_failure_snapshot_has_process_and_thread_diagnostics_without_error_text(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("FORTICORE_USER_DATA", str(tmp_path))
    metrics = StartupMetrics()
    metrics.set_stage("authentication_setup")
    cause = OSError("sensitive underlying value")
    cause.winerror = 8
    error = RuntimeError("sensitive test value must not be persisted")
    error.__cause__ = cause
    metrics.record_error(
        "authentication_setup",
        error,
    )

    report_path = metrics.flush(diagnostic="startup_failed")
    report_text = report_path.read_text(encoding="utf-8")
    report = json.loads(report_text)

    assert report["process_id"] == os.getpid()
    assert report["current_stage"] == "authentication_setup"
    assert report["thread_count"] >= 1
    assert isinstance(report["threads"], list)
    assert report["errors"] == [
        {
            "stage": "authentication_setup",
            "exception_type": "RuntimeError",
            "cause_types": ["OSError"],
            "system_error_code": 8,
        }
    ]
    assert "sensitive test value" not in report_text
    assert "sensitive underlying value" not in report_text


def test_user_data_path_resolution_does_not_spawn_console_processes(tmp_path):
    from utils import caminhos

    local_app_data = tmp_path / "Local"
    local_app_data.mkdir()
    with (
        patch.dict(
            os.environ,
            {"LOCALAPPDATA": str(local_app_data), "FORTICORE_USER_DATA": ""},
            clear=False,
        ),
        patch(
            "utils.caminhos.get_legacy_vault_directory",
            return_value=tmp_path / "no-legacy-data",
        ),
        patch(
            "subprocess.run",
            side_effect=AssertionError("Path lookup must not spawn a process."),
        ),
    ):
        vault_directory = Path(caminhos.get_pasta_cofre())

    assert vault_directory == local_app_data / "FortiCore Sentinel" / "Vault176235"

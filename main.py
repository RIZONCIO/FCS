"""Windows distribution entry point for FortiCore Sentinel."""

from utils.startup_metrics import startup_metrics

startup_metrics.mark("entrypoint_started")

with startup_metrics.measure("application_module_imports"):
    from ui.qt.main_window import run_qt_pilot


if __name__ == "__main__":
    startup_metrics.mark("application_modules_ready")
    raise SystemExit(run_qt_pilot())

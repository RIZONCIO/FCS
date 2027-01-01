"""Secret-free startup timing collection for local performance diagnostics."""

from __future__ import annotations

import json
import logging
import os
import platform
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


class StartupMetrics:
    def __init__(self) -> None:
        self.started = time.perf_counter()
        self._lock = threading.Lock()
        self.measurements_ms = {}
        self.milestones_ms = {}
        self.current_stage = "process_start"
        self.window_state = "not_created"
        self.event_loop_state = "not_started"
        self.errors = []
        self.child_processes_started = []
        self._slow_startup_timer = None

    @contextmanager
    def measure(self, name: str):
        started = time.perf_counter()
        self.set_stage(name)
        try:
            yield
        finally:
            self.record_elapsed(name, started)

    def record_elapsed(self, name: str, started: float) -> None:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        with self._lock:
            self.measurements_ms[name] = elapsed_ms

    def mark(self, name: str) -> None:
        elapsed_ms = round((time.perf_counter() - self.started) * 1000, 2)
        with self._lock:
            self.milestones_ms[name] = elapsed_ms
            self.current_stage = name

    def set_stage(self, name: str) -> None:
        with self._lock:
            self.current_stage = name

    def set_window_state(self, state: str) -> None:
        with self._lock:
            self.window_state = state

    def set_event_loop_state(self, state: str) -> None:
        with self._lock:
            self.event_loop_state = state

    def record_error(
        self,
        stage: str,
        error: BaseException | str,
        cause_types=(),
        system_error_code=None,
    ) -> None:
        exception_type = error if isinstance(error, str) else type(error).__name__
        if isinstance(error, BaseException) and not cause_types:
            causes = []
            current_error = error.__cause__
            seen = set()
            while current_error is not None and id(current_error) not in seen:
                seen.add(id(current_error))
                causes.append(type(current_error).__name__)
                if system_error_code is None:
                    system_error_code = getattr(
                        current_error, "winerror", None
                    )
                current_error = current_error.__cause__
            cause_types = causes
        entry = {"stage": stage, "exception_type": exception_type}
        if cause_types:
            entry["cause_types"] = list(cause_types)
        if type(system_error_code) is int:
            entry["system_error_code"] = system_error_code
        with self._lock:
            self.errors.append(entry)
            self.errors = self.errors[-20:]

    def record_child_process(self, pid: int, executable: str) -> None:
        with self._lock:
            self.child_processes_started.append(
                {"pid": int(pid), "executable": Path(executable).name}
            )

    def start_slow_startup_watchdog(self, timeout_seconds: float = 10.0) -> None:
        with self._lock:
            if self._slow_startup_timer is not None:
                self._slow_startup_timer.cancel()
            timer = threading.Timer(timeout_seconds, self._report_slow_startup)
            timer.daemon = True
            self._slow_startup_timer = timer
        timer.start()

    def cancel_slow_startup_watchdog(self) -> None:
        with self._lock:
            timer = self._slow_startup_timer
            self._slow_startup_timer = None
        if timer is not None:
            timer.cancel()

    def _report_slow_startup(self) -> None:
        self.set_event_loop_state("main_window_not_shown_within_threshold")
        try:
            self.flush(diagnostic="startup_exceeded_visibility_threshold")
        except OSError as error:
            logging.getLogger(__name__).error(
                "Could not persist slow-startup diagnostics (exception=%s).",
                type(error).__name__,
            )

    @staticmethod
    def _report_path() -> Path:
        from utils.caminhos import USER_DATA_DIRECTORY_NAME, get_local_app_data

        return (
            get_local_app_data()
            / USER_DATA_DIRECTORY_NAME
            / "Logs"
            / "startup-performance.json"
        )

    def flush(self, diagnostic: str = "startup_snapshot") -> Path:
        path = self._report_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        active_threads = threading.enumerate()
        with self._lock:
            report = {
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "process_id": os.getpid(),
                "python": platform.python_version(),
                "platform": platform.platform(),
                "frozen": bool(getattr(sys, "frozen", False)),
                "diagnostic": diagnostic,
                "current_stage": self.current_stage,
                "window_state": self.window_state,
                "event_loop_state": self.event_loop_state,
                "thread_count": len(active_threads),
                "threads": [
                    {"name": thread.name, "daemon": thread.daemon}
                    for thread in active_threads
                ],
                "child_processes_started": list(self.child_processes_started),
                "errors": list(self.errors),
                "measurements_ms": dict(self.measurements_ms),
                "milestones_ms": dict(self.milestones_ms),
            }

        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                dir=str(path.parent),
                prefix=".startup-performance-",
                suffix=".tmp",
                delete=False,
            ) as file:
                temp_path = file.name
                json.dump(report, file, ensure_ascii=False, indent=2)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp_path, path)
            temp_path = None
        finally:
            if temp_path and os.path.exists(temp_path):
                os.unlink(temp_path)
        return path


startup_metrics = StartupMetrics()

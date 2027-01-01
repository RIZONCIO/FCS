import glob
import logging
import os
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path


SENSITIVE_PATTERNS = (
    re.compile(r"(?i)(password|senha|master_password|totp|seed|token|refresh[_ -]?token|hmac[_ -]?key|secret)\s*[:=]\s*[^\s,;]+"),
    re.compile(r"(?i)(authorization:\s*bearer\s+)[^\s]+"),
    re.compile(r"(?<![A-Za-z0-9])([A-Za-z0-9+/]{32,}={0,2})(?![A-Za-z0-9])"),
)


def redact_sensitive(value: object) -> str:
    text = str(value)
    for pattern in SENSITIVE_PATTERNS:
        text = pattern.sub("[REDACTADO]", text)
    return text


class FortiCoreLogger:
    def __init__(self):
        local_app_data = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        self.directory = Path(local_app_data) / "FortiCoreSentinel" / "Logs"
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / "forticore.log"
        self.logger = logging.getLogger("forticore")
        self.logger.setLevel(logging.DEBUG)
        self.logger.propagate = False
        for handler in list(self.logger.handlers):
            handler.close()
            self.logger.removeHandler(handler)
        handler = RotatingFileHandler(
            self.path,
            maxBytes=2 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter(
            "%(asctime)s | %(levelname)s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        ))
        self.logger.addHandler(handler)

    def log(self, level: str, component: str, message: str, details: object = None) -> None:
        clean_message = redact_sensitive(message)
        clean_details = ""
        if details is not None:
            clean_details = f" | detalhes={redact_sensitive(details)}"
        record = f"{redact_sensitive(component)} | {clean_message}{clean_details}"
        getattr(self.logger, level.lower(), self.logger.info)(record)

    def read_records(self, level: str = "Todos", search: str = "") -> list[str]:
        allowed = None
        if level != "Todos":
            allowed = {
                "Informação": "INFO",
                "Avisos": "WARNING",
                "Erros": "ERROR",
                "Críticos": "CRITICAL",
            }.get(level)
        records = []
        for path in sorted(
            glob.glob(str(self.directory / "forticore.log*")),
            reverse=True,
        ):
            try:
                lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for line in lines:
                if allowed and f"| {allowed} |" not in line:
                    continue
                if search and search.casefold() not in line.casefold():
                    continue
                records.append(redact_sensitive(line))
        return records

    def export(self, destination: str) -> None:
        records = self.read_records()
        Path(destination).write_text(
            "\n".join(records) + ("\n" if records else ""),
            encoding="utf-8",
        )


system_logger = FortiCoreLogger()

import hashlib
import hmac
from pathlib import Path

import pytest

from utils.backup_package import create_package, read_package
from utils.system_logger import FortiCoreLogger, redact_sensitive


def test_fcbak_round_trip_and_tamper(tmp_path):
    kdbx = tmp_path / "forticore.kdbx"
    hmac_path = tmp_path / "forticore.kdbx.hmac"
    kdbx.write_bytes(b"SYNTHETIC KDBX")
    key = bytes(range(32))
    hmac_path.write_text(hmac.new(key, kdbx.read_bytes(), hashlib.sha256).hexdigest(), encoding="ascii")
    package = tmp_path / "test.fcbak"
    result = create_package(
        str(package),
        str(kdbx),
        str(hmac_path),
        key,
        "SenhaDeRecuperacaoSegura",
        {"senha_mestre.txt": b"$argon2id$synthetic"},
        "JBSWY3DPEHPK3PXP",
        "security-key",
    )
    assert result["size"] == package.stat().st_size
    restored = read_package(str(package), "SenhaDeRecuperacaoSegura")
    assert restored["kdbx"] == b"SYNTHETIC KDBX"
    assert restored["files"]["senha_mestre.txt"] == b"$argon2id$synthetic"

    altered = tmp_path / "altered.fcbak"
    data = bytearray(package.read_bytes())
    data[-1] ^= 1
    altered.write_bytes(data)
    with pytest.raises(ValueError):
        read_package(str(altered), "SenhaDeRecuperacaoSegura")
    with pytest.raises(ValueError):
        read_package(str(package), "SenhaIncorreta")


def test_logger_redaction_rotation_and_export(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    logger = FortiCoreLogger()
    logger.log(
        "error",
        "authentication",
        "Falha de autenticação",
        "password=super-secret token=abc123",
    )
    records = logger.read_records(level="Erros")
    assert records
    assert "super-secret" not in "\n".join(records)
    assert "abc123" not in "\n".join(records)
    export = tmp_path / "logs.txt"
    logger.export(str(export))
    assert export.exists()
    assert "[REDACTADO]" in export.read_text(encoding="utf-8")


def test_sensitive_redaction():
    text = "senha=123456 token: xyz master_password=abcdef Bearer supertoken"
    redacted = redact_sensitive(text)
    assert "123456" not in redacted
    assert "xyz" not in redacted
    assert "abcdef" not in redacted

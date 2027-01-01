import base64
import hashlib
import hmac
import json
import os
import struct
import tempfile
from typing import Dict, Optional

from argon2.low_level import hash_secret_raw, Type as Argon2Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


MAGIC = b"FORTICORE-FCBAK"
VERSION = 1
MAX_PACKAGE_SIZE = 64 * 1024 * 1024
ALLOWED_NAMES = {
    "senha_mestre.txt",
    "senha_mestre.txt.bak",
    "config_cofre.txt",
    "authentication_security.json",
    "authentication_security.json.integrity",
    "app_config.json",
}


def derive_recovery_key(password: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=32,
        type=Argon2Type.ID,
    )


def create_package(
    destination: str,
    kdbx_path: str,
    hmac_path: str,
    hmac_key: bytes,
    recovery_password: str,
    auxiliary: Dict[str, bytes],
    totp_secret: Optional[str],
    security_state_key: Optional[str],
) -> dict:
    if len(recovery_password) < 12:
        raise ValueError("A senha de recuperação deve ter pelo menos 12 caracteres.")
    if not os.path.isfile(kdbx_path) or not os.path.isfile(hmac_path):
        raise FileNotFoundError("O KDBX ou sua assinatura HMAC não está disponível.")

    with open(kdbx_path, "rb") as file:
        kdbx = file.read()
    with open(hmac_path, "r", encoding="ascii") as file:
        kdbx_hmac = file.read().strip()
    calculated_hmac = hmac.new(hmac_key, kdbx, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calculated_hmac, kdbx_hmac):
        raise ValueError("A assinatura HMAC do cofre não corresponde ao conteúdo.")

    clean_auxiliary = {}
    for name, content in auxiliary.items():
        if name not in ALLOWED_NAMES:
            continue
        if len(content) > 2 * 1024 * 1024:
            raise ValueError(f"Componente auxiliar excede o limite: {name}")
        clean_auxiliary[name] = base64.b64encode(content).decode("ascii")

    payload = {
        "format": "FortiCoreBackup",
        "version": VERSION,
        "kdbx": base64.b64encode(kdbx).decode("ascii"),
        "kdbx_hmac": kdbx_hmac,
        "hmac_key": hmac_key.hex(),
        "totp_secret": totp_secret,
        "security_state_key": security_state_key,
        "files": clean_auxiliary,
    }
    plaintext = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    if len(plaintext) > MAX_PACKAGE_SIZE:
        raise ValueError("O pacote excede o limite seguro de 64 MB.")

    import secrets
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = derive_recovery_key(recovery_password, salt)
    aad = json.dumps(
        {
            "format": "FortiCoreBackup",
            "version": VERSION,
            "kdf": "argon2id",
            "time_cost": 3,
            "memory_cost": 65536,
            "parallelism": 4,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    header = {
        "format": "FortiCoreBackup",
        "version": VERSION,
        "kdf": "argon2id",
        "time_cost": 3,
        "memory_cost": 65536,
        "parallelism": 4,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "kdbx_sha256": hashlib.sha256(kdbx).hexdigest(),
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    temp_path = None
    os.makedirs(os.path.dirname(os.path.abspath(destination)), exist_ok=True)
    try:
        with tempfile.NamedTemporaryFile(
            "wb",
            dir=os.path.dirname(os.path.abspath(destination)),
            prefix=".forticore-fcbak-",
            suffix=".tmp",
            delete=False,
        ) as file:
            temp_path = file.name
            file.write(MAGIC)
            file.write(struct.pack(">I", len(header_bytes)))
            file.write(header_bytes)
            file.write(ciphertext)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp_path, destination)
        temp_path = None
    finally:
        if temp_path:
            try:
                os.unlink(temp_path)
            except OSError:
                pass

    if not os.path.isfile(destination) or os.path.getsize(destination) < len(MAGIC) + 4:
        raise OSError("O arquivo .fcbak não pôde ser validado após a gravação.")
    return {"size": os.path.getsize(destination), "sha256": hashlib.sha256(open(destination, "rb").read()).hexdigest()}


def read_package(source: str, recovery_password: str) -> dict:
    if os.path.getsize(source) > MAX_PACKAGE_SIZE:
        raise ValueError("O arquivo excede o limite seguro de 64 MB.")
    with open(source, "rb") as file:
        raw = file.read()
    if not raw.startswith(MAGIC) or len(raw) < len(MAGIC) + 4:
        raise ValueError("Formato de backup desconhecido.")
    offset = len(MAGIC)
    header_length = struct.unpack(">I", raw[offset:offset + 4])[0]
    if header_length > 8192:
        raise ValueError("Cabeçalho do backup inválido.")
    offset += 4
    header = json.loads(raw[offset:offset + header_length].decode("utf-8"))
    ciphertext = raw[offset + header_length:]
    if header.get("format") != "FortiCoreBackup" or header.get("version") != VERSION:
        raise ValueError("Versão do formato de backup desconhecida.")
    if header.get("kdf") != "argon2id":
        raise ValueError("Método de derivação do backup não é suportado.")
    salt = base64.b64decode(header["salt"], validate=True)
    nonce = base64.b64decode(header["nonce"], validate=True)
    aad = json.dumps(
        {
            "format": "FortiCoreBackup",
            "version": VERSION,
            "kdf": "argon2id",
            "time_cost": header["time_cost"],
            "memory_cost": header["memory_cost"],
            "parallelism": header["parallelism"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    key = hash_secret_raw(
        secret=recovery_password.encode("utf-8"),
        salt=salt,
        time_cost=int(header["time_cost"]),
        memory_cost=int(header["memory_cost"]),
        parallelism=int(header["parallelism"]),
        hash_len=32,
        type=Argon2Type.ID,
    )
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except Exception as error:
        raise ValueError("Senha de recuperação incorreta ou arquivo adulterado.") from error
    payload = json.loads(plaintext.decode("utf-8"))
    kdbx = base64.b64decode(payload["kdb"], validate=True) if "kdb" in payload else base64.b64decode(payload["kdbx"], validate=True)
    if len(kdbx) > MAX_PACKAGE_SIZE:
        raise ValueError("O KDBX no pacote excede o limite seguro.")
    if hashlib.sha256(kdbx).hexdigest() != header["kdbx_sha256"]:
        raise ValueError("A digestão do KDBX no pacote é inválida.")
    hmac_key = bytes.fromhex(payload["hmac_key"])
    if len(hmac_key) < 32:
        raise ValueError("Chave HMAC inválida no pacote.")
    calculated_hmac = hmac.new(hmac_key, kdbx, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calculated_hmac, payload["kdbx_hmac"]):
        raise ValueError("Assinatura HMAC do KDBX inválida.")
    files = {}
    for name, encoded in payload["files"].items():
        if name not in ALLOWED_NAMES:
            raise ValueError("O pacote contém um componente não autorizado.")
        content = base64.b64decode(encoded, validate=True)
        if len(content) > 2 * 1024 * 1024:
            raise ValueError("Componente auxiliar excede o limite seguro.")
        files[name] = content
    return {
        "kdbx": kdbx,
        "kdbx_hmac": payload["kdbx_hmac"],
        "hmac_key": hmac_key,
        "totp_secret": payload.get("totp_secret"),
        "security_state_key": payload.get("security_state_key"),
        "files": files,
    }

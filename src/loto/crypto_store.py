"""Cifrado autenticado opcional en reposo usando solo la biblioteca estándar.

Formato binario ``LOTOENC1``:
- Cabecera JSON de longitud prefijada precedida por el prefijo mágico ``LOTOENC1\\n``.
- Derivación de clave con PBKDF2-HMAC-SHA256 (sal aleatoria de 16 bytes).
- Cifrado de flujo HMAC-SHA256 en modo contador (CTR) con nonce de 16 bytes.
- Autenticación Encrypt-then-MAC con HMAC-SHA256 (comprobada en tiempo constante).

Nota de seguridad:
- No usa dependencias externas ni almacena claves en disco o logs.
- Pensado para protección local en reposo del índice SQLite y traspasos (handoffs).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import pathlib
import struct
import tempfile
from typing import Any

MAGIC = b"LOTOENC1\n"
DEFAULT_ITERATIONS = 200_000
DEFAULT_ENV_VAR = "LOTO_ENCRYPTION_KEY"
_KEY_BYTES = 32
_SALT_BYTES = 16
_NONCE_BYTES = 16


class EncryptionError(ValueError):
    """Error de cifrado, descifrado o verificación de integridad."""


def resolve_passphrase(
    passphrase: str | None = None,
    env_var: str = DEFAULT_ENV_VAR,
) -> str | None:
    """Obtiene la frase de paso desde el argumento o una variable de entorno."""
    if passphrase is not None:
        if not passphrase:
            raise EncryptionError("La frase de paso no puede estar vacía.")
        return passphrase
    value = os.environ.get(env_var)
    return value if value else None


def is_encrypted(data: bytes) -> bool:
    """Indica si el buffer comienza con el prefijo mágico ``LOTOENC1``."""
    return data.startswith(MAGIC)


def is_encrypted_file(path: pathlib.Path) -> bool:
    """Comprueba la cabecera de un archivo sin leerlo completo en memoria."""
    if not path.is_file():
        return False
    with path.open("rb") as stream:
        return stream.read(len(MAGIC)) == MAGIC


def _derive_keys(passphrase: str, salt: bytes, iterations: int) -> tuple[bytes, bytes]:
    if not passphrase:
        raise EncryptionError("Se requiere una frase de paso no vacía.")
    if iterations < 10_000:
        raise EncryptionError("El número de iteraciones PBKDF2 es demasiado bajo.")
    material = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        iterations,
        dklen=_KEY_BYTES * 2,
    )
    return material[:_KEY_BYTES], material[_KEY_BYTES:]


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    """Genera un flujo pseudoaleatorio usando HMAC-SHA256 en modo contador."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(
            enc_key,
            nonce + struct.pack(">Q", counter),
            hashlib.sha256,
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _xor_bytes(data: bytes, stream: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, stream))


def encrypt_bytes(
    plaintext: bytes,
    passphrase: str,
    *,
    aad: bytes = b"",
    iterations: int = DEFAULT_ITERATIONS,
) -> bytes:
    """Cifra y autentica ``plaintext`` con Encrypt-then-MAC."""
    salt = os.urandom(_SALT_BYTES)
    nonce = os.urandom(_NONCE_BYTES)
    enc_key, mac_key = _derive_keys(passphrase, salt, iterations)
    ciphertext = _xor_bytes(plaintext, _keystream(enc_key, nonce, len(plaintext)))
    header_obj = {
        "v": 1,
        "kdf": "pbkdf2-hmac-sha256",
        "iter": iterations,
        "cipher": "hmac-sha256-ctr",
        "mac": "hmac-sha256",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
    }
    header_bytes = json.dumps(header_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    prefix = MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes
    tag = hmac.new(mac_key, prefix + aad + ciphertext, hashlib.sha256).digest()
    return prefix + tag + ciphertext


def decrypt_bytes(
    blob: bytes,
    passphrase: str,
    *,
    aad: bytes = b"",
) -> bytes:
    """Verifica la etiqueta MAC y descifra un buffer ``LOTOENC1``."""
    if not is_encrypted(blob):
        raise EncryptionError("El archivo no tiene formato cifrado LOTOENC1.")
    offset = len(MAGIC)
    if len(blob) < offset + 4:
        raise EncryptionError("Cabecera cifrada truncada.")
    header_len = struct.unpack(">I", blob[offset : offset + 4])[0]
    offset += 4
    if header_len <= 0 or header_len > 4096 or len(blob) < offset + header_len + 32:
        raise EncryptionError("Longitud de cabecera o cuerpo cifrado inválida.")
    header_bytes = blob[offset : offset + header_len]
    offset += header_len
    prefix = blob[:offset]
    tag = blob[offset : offset + 32]
    ciphertext = blob[offset + 32 :]
    try:
        header = json.loads(header_bytes.decode("utf-8"))
        if header.get("v") != 1 or header.get("kdf") != "pbkdf2-hmac-sha256":
            raise EncryptionError("Parámetros de cifrado no soportados.")
        iterations = int(header["iter"])
        salt = base64.b64decode(header["salt"], validate=True)
        nonce = base64.b64decode(header["nonce"], validate=True)
    except (KeyError, ValueError, TypeError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise EncryptionError(f"Cabecera cifrada inválida: {exc}") from exc
    if len(salt) != _SALT_BYTES or len(nonce) != _NONCE_BYTES:
        raise EncryptionError("Salt o nonce con longitud inválida.")
    enc_key, mac_key = _derive_keys(passphrase, salt, iterations)
    expected_tag = hmac.new(mac_key, prefix + aad + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise EncryptionError("Falló la autenticación: frase de paso incorrecta o archivo alterado.")
    return _xor_bytes(ciphertext, _keystream(enc_key, nonce, len(ciphertext)))


def atomic_write_bytes(path: pathlib.Path, data: bytes) -> None:
    """Escribe bytes de forma atómica evitando sobrescrituras parciales y symlinks."""
    if path.exists() and path.is_symlink():
        raise EncryptionError("No se permite escribir sobre enlaces simbólicos.")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".loto-tmp-", dir=path.parent)
    tmp_path = pathlib.Path(tmp_name)
    try:
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        tmp_path.replace(path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def write_encrypted_file(
    path: pathlib.Path,
    data: bytes,
    passphrase: str,
    *,
    aad: bytes = b"",
    iterations: int = DEFAULT_ITERATIONS,
) -> None:
    """Cifra ``data`` y lo escribe atómicamente en ``path``."""
    blob = encrypt_bytes(data, passphrase, aad=aad, iterations=iterations)
    atomic_write_bytes(path, blob)


def read_maybe_encrypted_file(
    path: pathlib.Path,
    passphrase: str | None = None,
    *,
    aad: bytes = b"",
) -> tuple[bytes, bool]:
    """Lee un archivo plano o cifrado ``LOTOENC1`` devolviendo ``(bytes, estaba_cifrado)``."""
    if path.is_symlink():
        raise EncryptionError("No se permiten enlaces simbólicos.")
    raw = path.read_bytes()
    if is_encrypted(raw):
        if not passphrase:
            raise EncryptionError(
                f"El archivo está cifrado en reposo; proporciona la frase de paso o define {DEFAULT_ENV_VAR}."
            )
        return decrypt_bytes(raw, passphrase, aad=aad), True
    return raw, False


def encrypt_json_bytes(
    payload: dict[str, Any],
    passphrase: str,
    *,
    aad: bytes = b"",
    iterations: int = DEFAULT_ITERATIONS,
) -> bytes:
    """Serializa un objeto JSON y lo cifra con ``LOTOENC1``."""
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return encrypt_bytes(raw, passphrase, aad=aad, iterations=iterations)

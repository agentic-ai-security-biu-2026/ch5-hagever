"""Envelope format, AES-GCM and key wrapping (specs/02-ENC.md, section 4). No primitive written by hand."""
import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .fields import PREFIX

NONCE = 12


class MasterKeyError(RuntimeError):
    pass


class BadCiphertext(ValueError):
    pass


def master_key(value: str | None) -> bytes:
    """ENC_MASTER_KEY, base64 of exactly 32 bytes. The message never repeats the value."""
    if not value:
        raise MasterKeyError("ENC_MASTER_KEY is not set: base64 of 32 random bytes, in .env")
    try:
        key = base64.b64decode(value.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise MasterKeyError("ENC_MASTER_KEY is not valid base64") from None
    if len(key) != 32:
        raise MasterKeyError(f"ENC_MASTER_KEY decodes to {len(key)} bytes, not 32")
    return key


def new_key() -> bytes:
    return os.urandom(32)


def aad(table: str, column: str, patient_id: str) -> bytes:
    return f"{table}|{column}|{patient_id}".encode()


def seal(key: bytes, table: str, column: str, patient_id: str, plaintext: str) -> str:
    nonce = os.urandom(NONCE)
    body = nonce + AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad(table, column, patient_id))
    return PREFIX + _b64(body)


def unseal(key: bytes, table: str, column: str, patient_id: str, value: str) -> str:
    """The plaintext, or BadCiphertext for anything that is not this patient's and column's value."""
    if not value.startswith(PREFIX):
        raise BadCiphertext
    raw = _unb64(value[len(PREFIX):])
    try:
        return AESGCM(key).decrypt(raw[:NONCE], raw[NONCE:], aad(table, column, patient_id)).decode("utf-8")
    except (InvalidTag, ValueError, UnicodeDecodeError):
        raise BadCiphertext from None


def wrap(master: bytes, patient_id: str, data_key: bytes) -> str:
    nonce = os.urandom(NONCE)
    return _b64(nonce + AESGCM(master).encrypt(nonce, data_key, b"dek|" + patient_id.encode()))


def unwrap(master: bytes, patient_id: str, wrapped: str) -> bytes:
    raw = _unb64(wrapped)
    try:
        return AESGCM(master).decrypt(raw[:NONCE], raw[NONCE:], b"dek|" + patient_id.encode())
    except (InvalidTag, ValueError):
        raise BadCiphertext from None


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise BadCiphertext from None
    if len(raw) < NONCE + 16:
        raise BadCiphertext
    return raw

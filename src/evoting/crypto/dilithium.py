"""Dilithium (ML-DSA-65, FIPS 204) sobre ``bytes``: par de claves, firmar y verificar.

Usa ``mldsa`` de ``cryptography``. Tamanos con nivel de seguridad 3:
- clave publica: 1952 B
- clave privada: 32 B (semilla xi; de ella se regenera todo el par)
- firma: 3309 B
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

from evoting.crypto import randomness

PUBLIC_KEY_SIZE: int = 1952
SECRET_KEY_SIZE: int = 32
SIGNATURE_SIZE: int = 3309


def generate_keypair() -> tuple[bytes, bytes]:
    """Par nuevo: (clave publica, clave privada).

    ML-DSA-65; la privada es la semilla de 32 B del estandar, sacada de ``randomness``.
    """
    seed = randomness.random_bytes(SECRET_KEY_SIZE)
    secret_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
    return secret_key.public_key().public_bytes_raw(), seed


def sign(secret_key: bytes, data: bytes) -> bytes:
    """Firma ML-DSA-65 de ``data`` (3309 B).

    Lanza: ValueError si la clave privada no mide 32 bytes.
    """
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(secret_key).sign(data)


def verify(public_key: bytes, signature: bytes, data: bytes) -> bool:
    """True si ``signature`` es una firma ML-DSA-65 valida de ``data`` con ``public_key``.

    Nunca lanza: una clave o firma con formato incorrecto tambien da False.
    """
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, data)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True

"""Derivacion de claves con HKDF-SHA256 (RFC 5869) sobre ``bytes``.

Usa ``HKDF`` de ``cryptography``. Sirve para sacar de un secreto compartido de Kyber
varias claves AES-256 independientes (una por sentido del canal).
"""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_key(secret: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA256 sin sal: clave de ``length`` bytes ligada a la etiqueta ``info``.

    Etiquetas distintas dan claves independientes a partir del mismo secreto.
    """
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info)
    return hkdf.derive(secret)

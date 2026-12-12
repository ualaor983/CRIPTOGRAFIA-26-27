"""Almacen de claves privadas de las entidades, cifrado con la pk del Administrador.

Cada fichero ``keys/<entidad>.json`` guarda las claves privadas (Kyber y Dilithium) de
una entidad cifradas con AES-256-GCM; la clave AES la encapsula Kyber para la clave
publica del Administrador, asi que solo su clave privada puede abrirlo.
"""

from __future__ import annotations

import json
from pathlib import Path

from evoting.core.errors import DomainError
from evoting.crypto import aes_gcm, kdf, kyber
from evoting.storage import json_files

# Separa esta clave de las de canal aunque ambas salgan de un secreto Kyber.
_LABEL: bytes = b"almacen de claves"


def wrap(path: Path, owner: str, admin_public_key: bytes, keys: dict[str, bytes]) -> None:
    """Cifra ``keys`` para el Administrador y las guarda en ``path``."""
    secret, capsule = kyber.encapsulate(admin_public_key)
    aes_key = kdf.derive_key(secret, _LABEL)
    plain = json.dumps(
        {"propietario": owner, **{name: key.hex() for name, key in keys.items()}}
    ).encode("utf-8")
    json_files.save(
        path,
        {
            "propietario": owner,
            "capsula": capsule.hex(),
            "cifrado": aes_gcm.encrypt(aes_key, plain).hex(),
        },
    )


def unwrap(path: Path, owner: str, admin_secret_key: bytes) -> dict[str, bytes]:
    """Abre el fichero de ``owner`` con la clave privada del Administrador.

    Lanza: DomainError si no existe, esta alterado o es de otra entidad.
    """
    try:
        stored = json_files.load(path)
        secret = kyber.decapsulate(admin_secret_key, bytes.fromhex(stored["capsula"]))
        aes_key = kdf.derive_key(secret, _LABEL)
        plain = aes_gcm.decrypt(aes_key, bytes.fromhex(stored["cifrado"]))
        keys = json.loads(plain.decode("utf-8"))
        # El propietario va dentro del cifrado: copiar el fichero de otro no sirve.
        if keys.pop("propietario") != owner:
            raise DomainError(f"El almacen de claves no es de {owner}")
        return {name: bytes.fromhex(value) for name, value in keys.items()}
    except (OSError, KeyError, TypeError, ValueError, aes_gcm.AuthenticationError):
        raise DomainError(f"El almacen de claves de {owner} esta alterado") from None

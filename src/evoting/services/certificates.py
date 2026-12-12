"""Certificados digitales firmados con Dilithium por el Administrador (la CA).

Certificado (diccionario JSON): numero de serie, sujeto, rol, emisor, validez y las dos
claves publicas del sujeto (Kyber para cifrar, Dilithium para firmar). La firma de la CA
cubre todos los campos salvo ``firma``, serializados en JSON canonico.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta

from evoting.core.errors import DomainError
from evoting.crypto import dilithium
from evoting.services import log

CA_NAME: str = "Administrador"
VALIDITY: timedelta = timedelta(days=30)


def to_be_signed(cert: dict) -> bytes:
    """Bytes que firma la CA: el certificado sin ``firma``, en JSON canonico."""
    body = {key: value for key, value in cert.items() if key != "firma"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def issue(
    serial: int,
    subject: str,
    role: str,
    kem_public_key: bytes,
    sig_public_key: bytes,
    ca_secret_key: bytes,
) -> dict:
    """Crea y firma (con la clave Dilithium de la CA) el certificado de ``subject``."""
    now = datetime.now(UTC)
    cert = {
        "serie": serial,
        "sujeto": subject,
        "rol": role,
        "emisor": CA_NAME,
        "valido_desde": now.isoformat(),
        "valido_hasta": (now + VALIDITY).isoformat(),
        "kyber_pk": kem_public_key.hex(),
        "dilithium_pk": sig_public_key.hex(),
    }
    cert["firma"] = dilithium.sign(ca_secret_key, to_be_signed(cert)).hex()
    return cert


def check(cert: dict, ca_public_key: bytes, subject: str | None = None) -> None:
    """Comprueba emisor, sujeto, fechas de validez y la firma de la CA.

    Lanza: DomainError si el certificado no es valido.
    """
    try:
        if cert["emisor"] != CA_NAME:
            raise DomainError("Certificado no emitido por la Entidad Certificadora")
        if subject is not None and cert["sujeto"] != subject:
            raise DomainError(f"El certificado no es de {subject}")
        now = datetime.now(UTC)
        start = datetime.fromisoformat(cert["valido_desde"])
        end = datetime.fromisoformat(cert["valido_hasta"])
        if not start <= now <= end:
            raise DomainError(f"El certificado de {cert['sujeto']} esta caducado")
        signature = bytes.fromhex(cert["firma"])
    except (KeyError, TypeError, ValueError):
        raise DomainError("Certificado con formato incorrecto") from None
    if not dilithium.verify(ca_public_key, signature, to_be_signed(cert)):
        owner = cert["sujeto"]
        raise DomainError(f"La firma de la CA en el certificado de {owner} no es valida")


def fingerprint(public_key_hex: str) -> str:
    """Huella SHA-256 (hex) de una clave publica guardada en hex."""
    return hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()


class CertificateStore:
    """Almacen publico de certificados; solo admite los que firma la CA de confianza."""

    def __init__(self, root: dict) -> None:
        # El certificado raiz esta autofirmado: su clave publica es el ancla de confianza.
        self.ca_public_key = bytes.fromhex(root["dilithium_pk"])
        check(root, self.ca_public_key, CA_NAME)
        self._certs: dict[str, dict] = {CA_NAME: root}

    def add(self, cert: dict) -> None:
        """Guarda ``cert`` tras verificarlo. Lanza: DomainError si no es valido."""
        check(cert, self.ca_public_key)
        self._certs[cert["sujeto"]] = cert
        log.event(
            "Almacen de certificados",
            f"añadido nº {cert['serie']} de {cert['sujeto']} ({cert['rol']}); "
            f"firma CA {log.short(cert['firma'])}",
        )

    def get(self, subject: str) -> dict:
        """Certificado de ``subject``. Lanza: DomainError si no existe."""
        if subject not in self._certs:
            raise DomainError(f"No hay certificado de {subject}")
        return self._certs[subject]

    def all(self) -> dict[str, dict]:
        """Copia de todos los certificados (sujeto -> certificado)."""
        return dict(self._certs)

"""Integridad de los ficheros criticos con firmas Dilithium (manifiesto ``firmas.json``).

Cada vez que una entidad autorizada escribe un fichero, firma
``fichero|nombre|version|SHA-256`` y lo anota en el manifiesto. Antes de leerlo, y al
final, se comprueba que el SHA-256 coincide, que la firma es valida, que el firmante
tiene certificado y esta autorizado para ese fichero y que la version no es anterior a
la ultima conocida en este proceso (sin vuelta atras).
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from evoting.core.errors import DomainError
from evoting.crypto import dilithium
from evoting.services import certificates, log
from evoting.services.certificates import CertificateStore
from evoting.storage import json_files

if TYPE_CHECKING:
    from evoting.services.entities import Participant

MANIFEST: str = "firmas.json"
# Quien puede escribir (y firmar) cada fichero critico.
AUTHORIZED: dict[str, frozenset[str]] = {
    "certificados.json": frozenset({"Administrador"}),
    "codigos.json": frozenset({"Administrador"}),
    "censo.json": frozenset({"Recoleccion"}),
    "urna.json": frozenset({"SKGA", "Recoleccion", "Recuento"}),
}


@dataclass(frozen=True)
class FileStatus:
    """Resultado de comprobar un fichero: nombre, firmante, version y si es correcto."""

    name: str
    signer: str
    version: int
    ok: bool
    reason: str


def _signed_data(name: str, version: int, digest: str) -> bytes:
    return f"fichero|{name}|{version}|{digest}".encode()


class FileGuard:
    """Publica ficheros firmados y comprueba que nadie no autorizado los ha alterado."""

    def __init__(self, data_dir: Path, store: CertificateStore) -> None:
        self._dir = data_dir
        self._store = store
        self._manifest: dict[str, dict] = {}
        self._versions: dict[str, int] = {}  # ultima version conocida de cada fichero

    def publish(self, name: str, data: dict, signer: Participant) -> None:
        """Guarda ``data`` en ``name`` y anota su firma por ``signer``.

        Lanza: DomainError si ``signer`` no puede escribir ese fichero o falla el disco.
        """
        if signer.name not in AUTHORIZED[name]:
            raise DomainError(f"{signer.name} no esta autorizado a escribir {name}")
        path = self._dir / name
        try:
            json_files.save(path, data)
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            version = self._versions.get(name, 0) + 1
            signature = signer.sign(_signed_data(name, version, digest))
            self._manifest[name] = {
                "firmante": signer.name,
                "version": version,
                "sha256": digest,
                "firma": signature.hex(),
            }
            json_files.save(self._dir / MANIFEST, self._manifest)
        except OSError:
            raise DomainError(f"No se ha podido guardar {name}.") from None
        self._versions[name] = version
        log.event(signer.name, f"publica {name} v{version}: SHA-256 {digest[:24]}..., "
                               f"firma {log.short(signature)}")

    def check(self, name: str) -> FileStatus:
        """Comprueba el fichero ``name`` contra el manifiesto que hay en disco."""
        try:
            entry = json_files.load(self._dir / MANIFEST)[name]
            signer = entry["firmante"]
            version = entry["version"]
        except (OSError, ValueError, KeyError, TypeError):
            return FileStatus(name, "?", 0, False, "sin firma en el manifiesto")
        reason = self._problem(name, entry)
        status = FileStatus(name, signer, version, reason == "", reason or "firma valida")
        log.event("Integridad", f"{name} v{version} firmado por {signer}: {status.reason}")
        return status

    def check_all(self) -> list[FileStatus]:
        """Comprueba todos los ficheros publicados hasta ahora."""
        return [self.check(name) for name in self._versions]

    def require(self, *names: str) -> None:
        """Lanza: DomainError si alguno de ``names`` no supera la comprobacion."""
        for name in names:
            status = self.check(name)
            if not status.ok:
                raise DomainError(f"Fichero {name} alterado: {status.reason}")

    def load(self, name: str) -> dict:
        """Lee ``name`` solo si su firma es valida. Lanza: DomainError si no lo es."""
        self.require(name)
        try:
            return json_files.load(self._dir / name)
        except (OSError, ValueError):
            raise DomainError(f"No se puede leer {name}.") from None

    def _problem(self, name: str, entry: dict) -> str:
        try:
            signer = entry["firmante"]
            version = entry["version"]
            if signer not in AUTHORIZED.get(name, frozenset()):
                return f"{signer} no esta autorizado a firmar {name}"
            if version < self._versions.get(name, 0):
                return "version antigua (vuelta atras)"
            cert = self._store.get(signer)
            certificates.check(cert, self._store.ca_public_key, signer)
            digest = hashlib.sha256((self._dir / name).read_bytes()).hexdigest()
            if not hmac.compare_digest(digest, entry["sha256"]):
                return "el contenido no coincide con el SHA-256 firmado"
            public_key = bytes.fromhex(cert["dilithium_pk"])
            signature = bytes.fromhex(entry["firma"])
        except DomainError as error:
            return str(error)
        except (OSError, KeyError, TypeError, ValueError):
            return "fichero o entrada del manifiesto ilegible"
        if not dilithium.verify(public_key, signature, _signed_data(name, version, digest)):
            return "la firma Dilithium no es valida"
        return ""

"""Canal seguro entre dos entidades: Kyber solo al abrirlo, luego AES-GCM y firmas Dilithium.

Apertura (una vez por pareja): el iniciador encapsula con Kyber un secreto para la clave
publica del otro y firma la capsula con Dilithium; el receptor verifica la firma y
desencapsula. De ese secreto salen con HKDF dos claves AES-256, una por sentido, que se
reutilizan para todos los mensajes siguientes.

Mensaje: diccionario + "seq" -> JSON -> AES-GCM; el emisor firma
``mensaje|emisor|receptor|cifrado``. El receptor verifica la firma antes de descifrar y
rechaza secuencias repetidas. Los nombres no pueden contener "|" (lo valida la CA).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable

from evoting.core.errors import DomainError
from evoting.crypto import aes_gcm, dilithium, kdf, kyber
from evoting.services import log

Signer = Callable[[bytes], bytes]


def _handshake_data(initiator: str, responder: str, capsule: bytes) -> bytes:
    return f"apertura|{initiator}|{responder}|".encode() + capsule


def _packet_data(sender: str, receiver: str, cipher: bytes) -> bytes:
    return f"mensaje|{sender}|{receiver}|".encode() + cipher


class Channel:
    """Extremo de ``owner`` de un canal bidireccional con ``peer``."""

    def __init__(
        self,
        owner: str,
        peer: str,
        initiator: str,
        secret: bytes,
        sign: Signer,
        peer_sig_key: bytes,
    ) -> None:
        responder = peer if initiator == owner else owner
        forward = kdf.derive_key(secret, f"{initiator}->{responder}".encode())
        backward = kdf.derive_key(secret, f"{responder}->{initiator}".encode())
        self.owner = owner
        self.peer = peer
        self._send_key = forward if initiator == owner else backward
        self._receive_key = backward if initiator == owner else forward
        self._sign = sign
        self._peer_sig_key = peer_sig_key
        self._next_send = 0
        self._next_receive = 0
        log.event(
            owner,
            f"canal con {peer}: clave de envio {log.short(self._send_key, 64)}, "
            f"de recepcion {log.short(self._receive_key, 64)}",
        )

    @classmethod
    def open(
        cls, owner: str, peer: str, peer_kem_key: bytes, sign: Signer, peer_sig_key: bytes
    ) -> tuple[Channel, dict]:
        """Lo hace el iniciador: devuelve su extremo y la apertura firmada para ``peer``.

        Lanza: DomainError si la clave publica Kyber del otro no es valida.
        """
        try:
            secret, capsule = kyber.encapsulate(peer_kem_key)
        except ValueError:
            raise DomainError(f"La clave publica de {peer} no es valida") from None
        signature = sign(_handshake_data(owner, peer, capsule))
        log.event(
            owner,
            f"abre canal con {peer}: Kyber encapsula secreto {log.short(secret, 64)}, "
            f"capsula {log.short(capsule)}, firma Dilithium {log.short(signature)}",
        )
        handshake = {"capsula": capsule, "firma": signature}
        return cls(owner, peer, owner, secret, sign, peer_sig_key), handshake

    @classmethod
    def accept(
        cls,
        owner: str,
        peer: str,
        own_kem_secret: bytes,
        handshake: dict,
        sign: Signer,
        peer_sig_key: bytes,
        seen_capsules: set[bytes],
    ) -> Channel:
        """Lo hace el receptor: verifica la firma de la apertura y desencapsula el secreto.

        ``seen_capsules``: capsulas que ya acepto; repetir una apertura grabada daria las
        mismas claves con la secuencia a cero, asi que se rechaza.
        Lanza: DomainError si la firma no es de ``peer``, la capsula no es valida o ya
        se uso.
        """
        try:
            capsule = handshake["capsula"]
            signature = handshake["firma"]
            data = _handshake_data(peer, owner, capsule)
        except (KeyError, TypeError):
            raise DomainError("La apertura de canal tiene formato incorrecto") from None
        if not dilithium.verify(peer_sig_key, signature, data):
            raise DomainError(f"La apertura de canal no esta firmada por {peer}")
        fingerprint = hashlib.sha256(capsule).digest()
        if fingerprint in seen_capsules:
            raise DomainError("Apertura de canal repetida")
        try:
            secret = kyber.decapsulate(own_kem_secret, capsule)
        except ValueError:
            raise DomainError("La capsula del canal no es valida") from None
        seen_capsules.add(fingerprint)
        log.event(owner, f"acepta canal de {peer}: firma verificada, secreto desencapsulado")
        return cls(owner, peer, peer, secret, sign, peer_sig_key)

    def send(self, message: dict) -> dict:
        """Cifra y firma ``message``; devuelve el paquete que viaja por la red."""
        numbered = {**message, "seq": self._next_send}
        plain = json.dumps(numbered).encode("utf-8")
        cipher = aes_gcm.encrypt(self._send_key, plain)
        signature = self._sign(_packet_data(self.owner, self.peer, cipher))
        self._next_send += 1
        log.event(
            self.owner,
            f"-> {self.peer} seq {numbered['seq']}: claro {_preview(message)} | "
            f"cifrado {log.short(cipher)} | firma {log.short(signature)}",
        )
        return {"emisor": self.owner, "cifrado": cipher, "firma": signature}

    def receive(self, packet: dict) -> dict:
        """Verifica la firma, descifra y devuelve el mensaje (sin "seq").

        Lanza: DomainError si la firma no es del otro extremo, el paquete esta alterado
        o su "seq" no es el esperado.
        """
        try:
            cipher = packet["cifrado"]
            data = _packet_data(self.peer, self.owner, cipher)
            if not dilithium.verify(self._peer_sig_key, packet["firma"], data):
                raise DomainError(f"El mensaje no esta firmado por {self.peer}")
            plain = aes_gcm.decrypt(self._receive_key, cipher)
            message = json.loads(plain.decode("utf-8"))
            seq = message.pop("seq")
        except (
            ValueError, KeyError, TypeError, AttributeError, aes_gcm.AuthenticationError
        ):
            raise DomainError("El paquete esta alterado o la clave incorrecta") from None
        if seq != self._next_receive:
            raise DomainError("Mensaje repetido o fuera de orden")
        self._next_receive += 1
        log.event(self.owner, f"<- {self.peer} seq {seq}: firma verificada y descifrado")
        return message


def _preview(message: dict) -> str:
    text = json.dumps(message)
    return text if len(text) <= 90 else f"{text[:90]}..."

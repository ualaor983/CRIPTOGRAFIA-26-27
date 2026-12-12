"""Red simulada entre entidades: cada pareja abre su canal una sola vez y lo reutiliza.

Antes de abrir un canal, cada extremo toma el certificado del otro del almacen y lo
verifica con la clave publica de la CA; de ahi salen las claves Kyber y Dilithium.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from evoting.services import log
from evoting.services.certificates import CertificateStore
from evoting.services.channel import Channel

if TYPE_CHECKING:
    from evoting.services.entities import Participant


class Network:
    """Entrega mensajes por canales seguros; cuenta aperturas Kyber y mensajes."""

    def __init__(self, store: CertificateStore) -> None:
        self._store = store
        self._channels: dict[tuple[str, str], Channel] = {}  # (dueno, otro) -> extremo
        self.handshakes = 0
        self.messages = 0

    def send(self, sender: Participant, receiver: Participant, message: dict) -> dict:
        """Lleva ``message`` de ``sender`` a ``receiver`` y devuelve lo que este recibe.

        Lanza: DomainError si un certificado, una firma o el paquete no son validos.
        """
        if (sender.name, receiver.name) not in self._channels:
            self._connect(sender, receiver)
        packet = self._channels[(sender.name, receiver.name)].send(message)
        self.messages += 1
        return self._channels[(receiver.name, sender.name)].receive(packet)

    def _connect(self, initiator: Participant, responder: Participant) -> None:
        own_end, handshake = initiator.open_channel(
            responder.name, self._store.get(responder.name)
        )
        other_end = responder.accept_channel(
            initiator.name, self._store.get(initiator.name), handshake
        )
        self._channels[(initiator.name, responder.name)] = own_end
        self._channels[(responder.name, initiator.name)] = other_end
        self.handshakes += 1
        log.event("Red", f"canal {initiator.name} <-> {responder.name} abierto "
                         f"(aperturas Kyber hasta ahora: {self.handshakes})")

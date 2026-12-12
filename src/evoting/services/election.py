"""Ciclo completo de una eleccion: preparacion, votacion, cierre y recuento.

El Administrador (CA) crea y certifica las claves de cada entidad. Los mensajes viajan
por una ``Network`` que abre cada canal una sola vez (Kyber) y firma cada mensaje
(Dilithium). Kb se reparte con Shamir entre la junta y el SKRA la recupera con 3 de 4.
Los ficheros criticos se publican firmados y se comprueban antes de cada lectura.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, StrEnum
from pathlib import Path

from evoting.core import borrell_rifa
from evoting.core.errors import DomainError
from evoting.services import certificates, log
from evoting.services.entities import (
    Administrator,
    BoardMember,
    Collector,
    Counter,
    Participant,
    Skga,
    Skra,
    Voter,
)
from evoting.services.integrity import FileGuard, FileStatus
from evoting.services.network import Network

VOTERS: int = 10
BOARD: int = 4
THRESHOLD: int = 3  # 3/4 de la junta para recuperar Kb
CODES_PER_OPTION: int = 10
# p tiene 128 bits: todo valor de Z_p cabe en los 16 B de una celda cifrada (sealing).
PRIME_BITS: int = 128
DEFAULT_DATA_DIR: Path = Path("data")
DEFAULT_KEYS_DIR: Path = Path("keys")

NO_ELECTION: str = ""
OPEN: str = "abierta"
CLOSED: str = "cerrada"
COUNTED: str = "escrutada"


class Action(Enum):
    """Lo que la ventana puede ofrecer en cada fase."""

    PREPARE = "preparar"
    VOTE = "votar"
    CLOSE = "cerrar"
    COUNT = "recontar"
    VERIFY = "verificar"


class Option(StrEnum):
    """Opciones de voto que ofrece la ventana."""

    YES = borrell_rifa.YES
    NO = borrell_rifa.NO
    ABSTAIN = borrell_rifa.ABSTENTION


_ACTIONS: dict[str, frozenset[Action]] = {
    NO_ELECTION: frozenset({Action.PREPARE}),
    OPEN: frozenset({Action.VOTE, Action.CLOSE}),
    CLOSED: frozenset({Action.COUNT}),
    COUNTED: frozenset({Action.VERIFY}),
}


@dataclass(frozen=True)
class CensusRow:
    """Fila publica del censo, en texto; ``mark_hex`` vacio si no ha votado."""

    id: str
    name: str
    table: str
    mark_hex: str


@dataclass(frozen=True)
class ResultView:
    """Recuento publicado, en texto."""

    yes: str
    no: str
    abstain: str
    null: str


@dataclass(frozen=True)
class CertRow:
    """Entrada del almacen de certificados, en texto."""

    serial: str
    subject: str
    role: str
    kyber_fingerprint: str
    dilithium_fingerprint: str
    valid_until: str


@dataclass(frozen=True)
class IntegrityRow:
    """Estado de un fichero critico: nombre, firmante, version y resultado."""

    name: str
    signer: str
    version: str
    ok: bool
    reason: str


@dataclass(frozen=True)
class ElectionSnapshot:
    """Vista publica lista para mostrar: nunca Kb, claves privadas, de canal ni recibos."""

    phase: str
    prime: str
    certificates: tuple[CertRow, ...]
    alphas: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]
    control_hex: tuple[str, ...]
    census: tuple[CensusRow, ...]
    result: ResultView | None
    handshakes: int
    messages: int


class ElectionService:
    """Ejecuta la eleccion paso a paso; recibos y particiones viven solo en memoria."""

    def __init__(
        self, data_dir: Path = DEFAULT_DATA_DIR, keys_dir: Path = DEFAULT_KEYS_DIR
    ) -> None:
        self._data_dir = data_dir
        self._keys_dir = keys_dir
        self._phase = NO_ELECTION
        self._urn: dict = {}
        self._census: dict = {}
        self._codes: dict = {}
        self._admin: Administrator | None = None
        self._guard: FileGuard | None = None
        self._network: Network | None = None
        self._skga = Skga()
        self._skra = Skra(THRESHOLD)
        self._collector = Collector()
        self._counter = Counter()
        self._board: dict[str, BoardMember] = {}
        self._voters: dict[str, Voter] = {}

    def prepare(self, voter_ids: list[str] | None = None) -> None:
        """Crea p, censo, codigos, identidades, Kb (repartida con Shamir) y urna, y abre.

        Sin ``voter_ids`` usa V01..V10. Lanza: DomainError si ya hay una eleccion.
        """
        self._require(NO_ELECTION)
        if voter_ids is None:
            voter_ids = [f"V{number:02d}" for number in range(1, VOTERS + 1)]
        if len(voter_ids) < BOARD:
            raise DomainError(f"Hacen falta al menos {BOARD} votantes para la junta.")
        log.event("Sistema", "=== PREPARACION DE LA ELECCION ===")

        # 1. Administrador: primo p nuevo en cada eleccion, censo y codigos publicos.
        admin = Administrator(self._keys_dir)
        p = admin.generate_prime(PRIME_BITS)
        census = admin.create_census(voter_ids, BOARD)
        codes = admin.create_vote_codes(p, CODES_PER_OPTION)

        # 2. Administrador como CA: claves cifradas con su pk, certificados y entrega.
        skga, skra, collector, counter = Skga(), Skra(THRESHOLD), Collector(), Counter()
        board = {
            entry["mesa"]: BoardMember(entry["mesa"], voter_id)
            for voter_id, entry in census.items()
            if entry["mesa"] is not None
        }
        voters = {voter_id: Voter(voter_id, codes) for voter_id in voter_ids}
        participants: list[Participant] = [
            skga, skra, collector, counter, *board.values(), *voters.values()
        ]
        for participant in participants:
            admin.issue_identity(participant)
        for participant in participants:
            admin.deliver_keys(participant)

        guard = FileGuard(self._data_dir, admin.store)
        guard.publish("certificados.json", admin.store.all(), admin)
        guard.publish("codigos.json", codes, admin)
        network = Network(admin.store)

        # 3. Junta -> SKGA: aportaciones; el SKGA genera Kb e inicializa la urna.
        contributions = []
        for member in board.values():
            message = network.send(member, skga, {"value": member.contribution()})
            contributions.append(bytes.fromhex(message["value"]))
        kb = skga.generate_kb(contributions)
        urn = skga.init_urn(len(voter_ids), p)
        guard.publish("urna.json", urn, skga)

        # 4. SKGA -> junta: una particion de Shamir a cada miembro (mismo canal de antes).
        for member, (x, y) in zip(board.values(), skga.split_kb(BOARD, THRESHOLD)):
            message = network.send(skga, member, {"x": x, "y": y})
            member.keep_share(message["x"], message["y"])

        # 5. SKGA -> Recoleccion: Kb para votar; despues el SKGA la borra.
        message = network.send(skga, collector, {"kb": kb.hex()})
        collector.prepare(bytes.fromhex(message["kb"]), urn, census, p)
        guard.publish("censo.json", census, collector)
        skga.forget_kb()

        self._urn, self._census, self._codes = urn, census, codes
        self._admin, self._guard, self._network = admin, guard, network
        self._skga, self._skra = skga, skra
        self._collector, self._counter = collector, counter
        self._board, self._voters = board, voters
        self._phase = OPEN
        log.event("Sistema", "=== VOTACION ABIERTA ===")

    def cast_vote(self, voter_id: str, choice: str) -> None:
        """Paso 4: emite el voto de ``voter_id`` por su canal con la Recoleccion.

        Lanza: DomainError si la votacion no esta abierta, el votante no puede votar o
        un fichero critico ha sido alterado.
        """
        self._require(OPEN)
        guard, network = self._checked()
        guard.require("urna.json", "censo.json", "codigos.json")
        log.event("Sistema", f"--- voto de {voter_id} ---")
        collector = self._collector
        offer = collector.start_vote(voter_id)  # comprueba antes el censo
        voter = self._voters[voter_id]
        request = network.send(collector, voter, offer)
        answer = voter.answer(request, choice)
        reply = network.send(voter, collector, {"answer": answer})
        collector.finish_vote(voter_id, reply["answer"])
        guard.publish("urna.json", self._urn, collector)
        guard.publish("censo.json", self._census, collector)

    def close(self) -> None:
        """Paso 5: cierra la votacion; la Recoleccion borra Kb.

        Lanza: DomainError si no esta abierta.
        """
        self._require(OPEN)
        self._collector.forget_kb()
        self._phase = CLOSED
        log.event("Sistema", "=== VOTACION CERRADA ===")

    def board_names(self) -> tuple[str, ...]:
        """Miembros de la junta electoral (M1..M4)."""
        return tuple(self._board)

    def count(self, approvals: list[str] | None = None) -> list[str]:
        """Paso 6: con el acuerdo de 3/4 de la junta, el SKRA recupera Kb y se recuenta.

        ``approvals``: miembros que entregan su particion (por defecto, todos).
        Lanza: DomainError si no esta cerrada, faltan particiones, un fichero esta
        alterado o la Kb recuperada no descifra la urna.
        """
        self._require(CLOSED)
        guard, network = self._checked()
        if approvals is None:
            approvals = list(self._board)
        unknown = [name for name in approvals if name not in self._board]
        if unknown:
            raise DomainError(f"No son de la junta: {', '.join(unknown)}.")
        log.event("Sistema", f"=== RECUENTO: aprueban {', '.join(approvals) or 'nadie'} ===")
        for name in approvals:
            member = self._board[name]
            message = network.send(member, self._skra, member.share())
            self._skra.receive_share(name, message["x"], message["y"])
        kb = self._skra.recover_kb()
        message = network.send(self._skra, self._counter, {"kb": kb.hex()})
        urn = guard.load("urna.json")
        codes = guard.load("codigos.json")
        result = self._counter.count(bytes.fromhex(message["kb"]), urn, codes)
        guard.publish("urna.json", urn, self._counter)
        self._urn = urn
        statuses = guard.check_all()
        if not all(status.ok for status in statuses):
            raise DomainError("Algun fichero critico no supera la comprobacion final.")
        self._phase = COUNTED
        log.event("Sistema", f"comprobacion final: {len(statuses)} ficheros firmados OK; "
                             f"{network.handshakes} aperturas Kyber para "
                             f"{network.messages} mensajes")
        return result

    def verify(self, voter_id: str) -> bool:
        """Paso 7: el votante descarga la urna publica (si su firma es valida) y comprueba.

        Lanza: DomainError si aun no hay recuento, no ha votado o la urna esta alterada.
        """
        self._require(COUNTED)
        guard, _ = self._checked()
        if voter_id not in self._voters or self._voters[voter_id].receipt is None:
            raise DomainError("Ese votante no tiene recibo.")
        urn = guard.load("urna.json")
        try:
            return self._voters[voter_id].verify(urn)
        except (ValueError, KeyError, TypeError, IndexError):
            raise DomainError("La urna publicada no se puede leer.") from None

    def check_integrity(self) -> tuple[IntegrityRow, ...]:
        """Comprueba las firmas de todos los ficheros criticos publicados.

        Lanza: DomainError si no hay eleccion.
        """
        guard, _ = self._checked()
        return tuple(_integrity_row(status) for status in guard.check_all())

    def allowed_actions(self) -> frozenset[Action]:
        """Acciones disponibles en la fase actual."""
        return _ACTIONS[self._phase]

    def voter_ids(self) -> tuple[str, ...]:
        """Identificadores del censo."""
        return tuple(self._census)

    def receipt_ids(self) -> tuple[str, ...]:
        """Votantes que han votado y pueden verificar."""
        return tuple(
            sorted(voter_id for voter_id, voter in self._voters.items() if voter.receipt)
        )

    def view(self) -> ElectionSnapshot:
        """Vista publica de la eleccion. Lanza: DomainError si no hay eleccion."""
        if self._phase == NO_ELECTION or self._admin is None or self._network is None:
            raise DomainError("No hay eleccion preparada.")
        census = tuple(
            CensusRow(
                voter_id,
                f"Votante {voter_id[1:]}",
                entry["mesa"] or "",
                entry["mark"] or "",
            )
            for voter_id, entry in self._census.items()
        )
        result = None
        if self._urn["result"] is not None:
            counts = self._urn["result"]
            result = ResultView(
                str(counts.count(borrell_rifa.YES)),
                str(counts.count(borrell_rifa.NO)),
                str(counts.count(borrell_rifa.ABSTENTION)),
                str(counts.count(borrell_rifa.NULL)),
            )
        certs = tuple(
            CertRow(
                str(cert["serie"]),
                cert["sujeto"],
                cert["rol"],
                certificates.fingerprint(cert["kyber_pk"]),
                certificates.fingerprint(cert["dilithium_pk"]),
                cert["valido_hasta"][:10],
            )
            for cert in self._admin.store.all().values()
        )
        return ElectionSnapshot(
            self._phase,
            str(self._codes["p"]),
            certs,
            tuple(str(alpha) for alpha in self._urn["alphas"]),
            tuple(tuple(str(cell) for cell in row) for row in self._urn["votes"]),
            tuple(self._urn["control"]),
            census,
            result,
            self._network.handshakes,
            self._network.messages,
        )

    def _checked(self) -> tuple[FileGuard, Network]:
        if self._guard is None or self._network is None:
            raise DomainError("No hay eleccion preparada.")
        return self._guard, self._network

    def _require(self, phase: str) -> None:
        if self._phase != phase:
            raise DomainError("Esa accion no esta disponible en la fase actual.")


def _integrity_row(status: FileStatus) -> IntegrityRow:
    return IntegrityRow(
        status.name, status.signer, str(status.version), status.ok, status.reason
    )


def run_election(
    choices: dict[str, str], data_dir: Path, keys_dir: Path = DEFAULT_KEYS_DIR
) -> list[str]:
    """Ejecuta la eleccion con el voto de cada votante y devuelve el resultado por columna.

    ``choices``: {"V01": "si", "V02": "no", ...}. Publica los ficheros firmados en data_dir.
    """
    service = ElectionService(data_dir, keys_dir)
    service.prepare(list(choices))
    for voter_id, choice in choices.items():
        service.cast_vote(voter_id, choice)
    service.close()
    result = service.count()
    if not all(service.verify(voter_id) for voter_id in choices):
        raise DomainError("Un votante no ha podido verificar su voto.")
    return result

"""Entidades: Administrador (CA), SKGA, SKRA, Junta, Recoleccion, Recuento y Votante.

Cada entidad es un ``Participant`` con dos pares de claves (Kyber para abrir canales,
Dilithium para firmar) y un certificado. Los crea el Administrador, que guarda las claves
privadas cifradas con su propia clave publica y se las entrega abriendolas con su privada.

Formatos (diccionarios que se guardan en JSON):
- urna:  {"alphas": [int], "control": [hex], "votes": [[int]], "result": [str] | None}
- censo: {"V01": {"mesa": "M1" | None, "mark": hex | None}, ...}
- codigos de voto: {"p": int, "yes": [int], "no": [int]} (p es el primo de la eleccion)
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from evoting.core import borrell_rifa
from evoting.core.errors import DomainError
from evoting.crypto import dilithium, kyber, primes, randomness, shamir
from evoting.services import certificates, keystore, log, sealing
from evoting.services.certificates import CertificateStore
from evoting.services.channel import Channel

KB_SIZE: int = 32
# Los nombres entran en cadenas firmadas con "|" y en rutas de keys/: solo esto.
_VALID_NAME = re.compile(r"[A-Za-z0-9_-]{1,32}")


class Participant:
    """Quien participa: nombre, rol, certificado y sus claves privadas (solo en memoria)."""

    def __init__(self, name: str, role: str) -> None:
        self.name = name
        self.role = role
        self.certificate: dict = {}
        self._kem_secret = b""
        self._sig_secret = b""
        self._ca_public_key = b""  # ancla de confianza: con ella verifica certificados
        self._seen_capsules: set[bytes] = set()  # aperturas ya aceptadas (anti-replay)

    def install_keys(
        self, kem_secret: bytes, sig_secret: bytes, certificate: dict, ca_public_key: bytes
    ) -> None:
        """Recibe del Administrador sus claves privadas, su certificado y la pk de la CA."""
        self._kem_secret = kem_secret
        self._sig_secret = sig_secret
        self.certificate = certificate
        self._ca_public_key = ca_public_key

    def sign(self, data: bytes) -> bytes:
        """Firma Dilithium de ``data`` con su clave privada."""
        return dilithium.sign(self._sig_secret, data)

    def open_channel(self, peer: str, peer_cert: dict) -> tuple[Channel, dict]:
        """Verifica que ``peer_cert`` es de ``peer`` y abre el canal (Kyber + firma).

        Lanza: DomainError si el certificado no es valido o no es de ``peer``.
        """
        certificates.check(peer_cert, self._ca_public_key, peer)
        log.event(self.name, f"certificado de {peer} (nº {peer_cert['serie']}) verificado")
        return Channel.open(
            self.name,
            peer,
            bytes.fromhex(peer_cert["kyber_pk"]),
            self.sign,
            bytes.fromhex(peer_cert["dilithium_pk"]),
        )

    def accept_channel(self, peer: str, peer_cert: dict, handshake: dict) -> Channel:
        """Verifica que ``peer_cert`` es de ``peer`` y acepta su apertura de canal.

        Lanza: DomainError si el certificado, la firma o la apertura no son validos.
        """
        certificates.check(peer_cert, self._ca_public_key, peer)
        log.event(self.name, f"certificado de {peer} (nº {peer_cert['serie']}) verificado")
        return Channel.accept(
            self.name,
            peer,
            self._kem_secret,
            handshake,
            self.sign,
            bytes.fromhex(peer_cert["dilithium_pk"]),
            self._seen_capsules,
        )


class Administrator(Participant):
    """Administrador y Entidad Certificadora: parametros, censo, claves y certificados."""

    def __init__(self, keys_dir: Path) -> None:
        super().__init__(certificates.CA_NAME, "Entidad Certificadora")
        self._keys_dir = keys_dir
        self._serial = 0
        kem_public, kem_secret = kyber.generate_keypair()
        sig_public, sig_secret = dilithium.generate_keypair()
        self.kem_public_key = kem_public
        root = certificates.issue(
            0, self.name, self.role, kem_public, sig_public, sig_secret
        )
        self.install_keys(kem_secret, sig_secret, root, sig_public)
        self.store = CertificateStore(root)
        log.event(
            self.name,
            f"par Kyber propio (pk {log.short(kem_public)}) y par Dilithium propio "
            f"(pk {log.short(sig_public)}); certificado raiz autofirmado",
        )

    def generate_prime(self, bits: int) -> int:
        """Primo p de la eleccion, nuevo cada vez que se inicializa el sistema."""
        p = primes.random_prime(bits)
        log.event(self.name, f"primo p de {bits} bits: {p}")
        return p

    def create_census(self, voter_ids: list[str], board_size: int) -> dict:
        """Censo nuevo: los ``board_size`` primeros forman la junta (M1, M2...)."""
        census = {}
        for position, voter_id in enumerate(voter_ids):
            mesa = f"M{position + 1}" if position < board_size else None
            census[voter_id] = {"mesa": mesa, "mark": None}
        log.event(self.name, f"censo de {len(census)} votantes; junta: "
                             f"{', '.join(v for v in voter_ids[:board_size])}")
        return census

    def create_vote_codes(self, p: int, size: int) -> dict:
        """Primo p y conjuntos publicos C_Si y C_No, con ``size`` valores distintos."""
        values: list[int] = []
        while len(values) < 2 * size:
            candidate = randomness.random_below(p)
            if candidate != 0 and candidate not in values:
                values.append(candidate)
        log.event(self.name, f"codigos de voto: {size} para Si y {size} para No")
        return {"p": p, "yes": values[:size], "no": values[size:]}

    def issue_identity(self, participant: Participant) -> None:
        """Crea los dos pares de ``participant``, los guarda cifrados y emite su certificado.

        Las claves privadas se cifran con la clave publica Kyber del Administrador.
        Lanza: DomainError si el nombre no es valido o ya tiene certificado.
        """
        if not _VALID_NAME.fullmatch(participant.name):
            raise DomainError(f"Nombre de entidad no valido: {participant.name!r}")
        if participant.name in self.store.all():
            raise DomainError(f"{participant.name} ya tiene certificado")
        kem_public, kem_secret = kyber.generate_keypair()
        sig_public, sig_secret = dilithium.generate_keypair()
        path = self._keys_dir / f"{participant.name}.json"
        keystore.wrap(
            path, participant.name, self.kem_public_key,
            {"kyber_sk": kem_secret, "dilithium_sk": sig_secret},
        )
        self._serial += 1
        cert = certificates.issue(
            self._serial, participant.name, participant.role,
            kem_public, sig_public, self._sig_secret,
        )
        self.store.add(cert)
        log.event(
            self.name,
            f"claves de {participant.name}: Kyber pk {log.short(kem_public)}, "
            f"Dilithium pk {log.short(sig_public)}; privadas cifradas con la pk del "
            f"Administrador en {path.as_posix()}",
        )

    def deliver_keys(self, participant: Participant) -> None:
        """Abre el almacen de ``participant`` con su clave privada y le entrega sus claves.

        Lanza: DomainError si el almacen esta alterado.
        """
        path = self._keys_dir / f"{participant.name}.json"
        keys = keystore.unwrap(path, participant.name, self._kem_secret)
        participant.install_keys(
            keys["kyber_sk"], keys["dilithium_sk"],
            self.store.get(participant.name), self.store.ca_public_key,
        )
        log.event(self.name, f"almacen de {participant.name} abierto con la clave privada "
                             "del Administrador; claves entregadas")


class Skga(Participant):
    """Genera Kb con las aportaciones de la junta, la reparte con Shamir e inicia la urna."""

    def __init__(self) -> None:
        super().__init__("SKGA", "Generacion y reparto de Kb")
        self._kb = b""

    def generate_kb(self, contributions: list[bytes]) -> bytes:
        """Kb = SHA-256(aleatorio || aportaciones de la junta): 32 bytes."""
        own = randomness.random_bytes(KB_SIZE)
        self._kb = hashlib.sha256(own + b"".join(contributions)).digest()
        log.event(self.name, f"Kb generada: {self._kb.hex()}")
        return self._kb

    def init_urn(self, columns: int, p: int) -> dict:
        """Urna nueva: ``columns`` alfas distintos en Z_p y E_Kb(0) en el control."""
        alphas: list[int] = []
        while len(alphas) < columns:
            alpha = randomness.random_below(p)
            if alpha != 0 and alpha not in alphas:
                alphas.append(alpha)
        return {
            "alphas": alphas,
            "control": sealing.seal_row(self._kb, [0] * columns),
            "votes": [],
            "result": None,
        }

    def split_kb(self, shares: int, threshold: int) -> list[tuple[int, int]]:
        """Particiones de Shamir de Kb: ``shares`` en total, bastan ``threshold``."""
        parts = shamir.split(self._kb, shares, threshold)
        log.event(self.name, f"Kb repartida con Shamir ({threshold} de {shares}) en Z_q, "
                             "q = 2^521 - 1")
        return parts

    def kb(self) -> bytes:
        """Kb, para entregarla a la Recoleccion."""
        return self._kb

    def forget_kb(self) -> None:
        """Borra Kb: desde aqui solo se recupera juntando particiones."""
        self._kb = b""
        log.event(self.name, "Kb borrada de memoria")


class BoardMember(Participant):
    """Miembro de la junta electoral: aporta aleatoriedad a Kb y custodia una particion."""

    def __init__(self, name: str, voter_id: str) -> None:
        super().__init__(name, f"Junta electoral ({voter_id})")
        self.voter_id = voter_id
        self._share: tuple[int, int] | None = None

    def contribution(self) -> str:
        """Aportacion aleatoria de 32 B (hex) para generar Kb."""
        return randomness.random_bytes(KB_SIZE).hex()

    def keep_share(self, x: int, y: int) -> None:
        """Guarda su particion de Kb."""
        self._share = (x, y)
        log.event(self.name, f"guarda particion x={x}, y={str(y)[:24]}...")

    def share(self) -> dict:
        """Su particion, para enviarla al SKRA. Lanza: DomainError si no tiene."""
        if self._share is None:
            raise DomainError(f"{self.name} no tiene particion")
        return {"x": self._share[0], "y": self._share[1]}


class Skra(Participant):
    """Recupera Kb a partir de las particiones de la junta al terminar la votacion."""

    def __init__(self, threshold: int) -> None:
        super().__init__("SKRA", "Recuperacion de Kb")
        self.threshold = threshold
        self._shares: dict[str, tuple[int, int]] = {}  # miembro -> particion

    def receive_share(self, member: str, x: int, y: int) -> None:
        """Anota la particion que envia ``member`` (M<i> custodia la de x = i).

        Lanza: DomainError si la x no es la de ese miembro.
        """
        if member != f"M{x}":
            raise DomainError(f"La particion x={x} no es la de {member}")
        self._shares[member] = (x, y)
        log.event(self.name, f"particion x={x} recibida ({len(self._shares)} de "
                             f"{self.threshold} necesarias)")

    def recover_kb(self) -> bytes:
        """Interpola Kb con las particiones recibidas y las descarta.

        Lanza: DomainError si hay menos particiones que el umbral.
        """
        shares, self._shares = list(self._shares.values()), {}
        if len(shares) < self.threshold:
            raise DomainError(
                f"Hace falta el acuerdo de {self.threshold} miembros de la junta; "
                f"solo hay {len(shares)}."
            )
        try:
            kb = shamir.combine(shares, KB_SIZE)
        except ValueError:
            raise DomainError("Las particiones de Kb no son validas.") from None
        log.event(self.name, f"Kb recuperada por Lagrange con {len(shares)} particiones: "
                             f"{kb.hex()}")
        return kb


class Collector(Participant):
    """Recoleccion: atiende a cada votante y escribe voto, control y marca."""

    def __init__(self) -> None:
        super().__init__("Recoleccion", "Recoleccion de votos")
        self._kb = b""
        self.urn: dict = {}
        self.census: dict = {}
        self._p = 0
        # votante -> (polinomio, columna) mientras su voto esta a medias.
        self._pending: dict[str, tuple[list[int], int]] = {}

    def prepare(self, kb: bytes, urn: dict, census: dict, p: int) -> None:
        """Recibe Kb (del SKGA), la urna, el censo y el primo p, y queda lista para votar."""
        self._kb = kb
        self.urn = urn
        self.census = census
        self._p = p

    def forget_kb(self) -> None:
        """Borra Kb al cerrar la votacion."""
        self._kb = b""
        log.event(self.name, "Kb borrada de memoria al cerrar")

    def start_vote(self, voter_id: str) -> dict:
        """Comprueba el censo y elige columna libre y polinomio; devuelve el mensaje.

        Mensaje: {"coeffs": [int], "alphas": [int], "column": int}.
        Lanza: DomainError si no esta en el censo, ya voto o no quedan columnas.
        """
        if voter_id not in self.census:
            raise DomainError("Votante fuera del censo.")
        if self.census[voter_id]["mark"] is not None:
            raise DomainError("El votante ya ha votado.")
        if voter_id in self._pending:
            raise DomainError("El votante ya tiene un voto en curso.")

        used = [column for _, column in self._pending.values()]
        for entry in self.census.values():
            if entry["mark"] is not None:
                used.append(sealing.unseal(self._kb, entry["mark"]))

        alphas = self.urn["alphas"]
        free = [i for i in range(len(alphas)) if i not in used]
        if not free:
            raise DomainError("No quedan columnas libres para votar.")

        column = free[randomness.random_below(len(free))]
        coeffs = [randomness.random_below(self._p) for _ in range(len(alphas) + 2)]
        self._pending[voter_id] = (coeffs, column)
        return {"coeffs": coeffs, "alphas": alphas, "column": column}

    def finish_vote(self, voter_id: str, answer: int) -> None:
        """Escribe la fila del voto, suma el polinomio al control y marca el censo.

        Lanza: DomainError si no tenia un voto empezado o ``answer`` no es valido.
        """
        if voter_id not in self._pending:
            raise DomainError("El votante no tiene un voto en curso.")
        # Viene del votante: un valor que no sea un entero romperia el recuento de todos.
        if type(answer) is not int or not 0 <= answer < self._p:
            raise DomainError("La respuesta del votante no es valida.")
        coeffs, column = self._pending.pop(voter_id)
        alphas = self.urn["alphas"]

        row = borrell_rifa.build_vote_row(coeffs, alphas, column, answer, self._p)
        control = sealing.unseal_row(self._kb, self.urn["control"])
        new_control = borrell_rifa.add_to_control(control, coeffs, alphas, self._p)

        self.urn["votes"].append(row)
        self.urn["control"] = sealing.seal_row(self._kb, new_control)
        self.census[voter_id]["mark"] = sealing.seal(self._kb, column)
        log.event(self.name, f"voto de {voter_id} escrito en la urna; control y marca "
                             "recifrados con Kb")


class Counter(Participant):
    """Recuento: descifra el control, resta y publica el resultado por columna."""

    def __init__(self) -> None:
        super().__init__("Recuento", "Recuento de votos")

    def count(self, kb: bytes, urn: dict, codes: dict) -> list[str]:
        """Escribe en ``urn["result"]`` y devuelve la interpretacion de cada columna.

        Lanza: DomainError si Kb no descifra la fila de control.
        """
        try:
            control = sealing.unseal_row(kb, urn["control"])
        except DomainError:
            raise DomainError("La Kb recuperada no descifra la urna.") from None
        values = borrell_rifa.tally(urn["votes"], control, codes["p"])
        result = [borrell_rifa.interpret(v, codes["yes"], codes["no"]) for v in values]
        urn["result"] = result
        log.event(self.name, f"recuento por columna: {result}")
        return result


class Voter(Participant):
    """Votante: responde con p(alfa_h) + c y guarda su recibo para verificar."""

    def __init__(self, voter_id: str, codes: dict) -> None:
        super().__init__(voter_id, "Votante")
        self.voter_id = voter_id
        self.codes = codes  # p, C_Si y C_No publicados por el Administrador
        self.receipt: dict | None = None

    def answer(self, request: dict, choice: str) -> int:
        """Calcula su respuesta a partir del mensaje de la recoleccion y guarda el recibo.

        ``choice``: borrell_rifa.YES, borrell_rifa.NO, borrell_rifa.ABSTENTION u otro (nulo).
        """
        if choice == borrell_rifa.YES:
            options = self.codes["yes"]
        elif choice == borrell_rifa.NO:
            options = self.codes["no"]
        elif choice == borrell_rifa.ABSTENTION:
            options = [0]  # En blanco: la columna suma 0, como una que nadie uso
        else:
            options = [99]  # Voto nulo
        code = options[randomness.random_below(len(options))]
        alpha = request["alphas"][request["column"]]
        self.receipt = {**request, "code": code}
        return borrell_rifa.voter_answer(request["coeffs"], alpha, code, self.codes["p"])

    def verify(self, urn: dict) -> bool:
        """True si su fila esta en la urna y el resultado de su columna es su opcion."""
        if self.receipt is None or urn["result"] is None:
            return False

        coeffs = self.receipt["coeffs"]
        alphas = self.receipt["alphas"]
        column = self.receipt["column"]
        code = self.receipt["code"]

        p = self.codes["p"]
        answer = borrell_rifa.voter_answer(coeffs, alphas[column], code, p)
        row = borrell_rifa.build_vote_row(coeffs, alphas, column, answer, p)
        if row not in urn["votes"]:
            return False

        expected = borrell_rifa.interpret(code, self.codes["yes"], self.codes["no"])
        return urn["result"][column] == expected

"""Registro de lo que pasa en el proceso (logger ``evoting``).

En la version normal no se muestra nada; la version con logs (``--logs``) engancha
un manejador que lo escribe en consola y/o en la ventana.
"""

from __future__ import annotations

import logging
import sys

LOGGER: logging.Logger = logging.getLogger("evoting")
LOGGER.addHandler(logging.NullHandler())
LOGGER.setLevel(logging.WARNING)
LOGGER.propagate = False


def event(who: str, text: str) -> None:
    """Anota un evento de la entidad ``who`` (solo se ve con los logs activados)."""
    LOGGER.info("[%s] %s", who, text)


def short(data: bytes | str, chars: int = 32) -> str:
    """Hex de ``data`` recortado a ``chars`` caracteres, con su tamano en bytes."""
    text = data.hex() if isinstance(data, bytes) else data
    size = len(text) // 2
    shown = text if len(text) <= chars else f"{text[:chars]}..."
    return f"{shown} ({size} B)"


def enable(handler: logging.Handler | None = None) -> None:
    """Activa los logs; sin ``handler`` los escribe por la salida estandar."""
    if handler is None:
        # La consola de Windows usa cp1252 por defecto: sin esto, las tildes salen mal.
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%H:%M:%S"))
    LOGGER.addHandler(handler)
    LOGGER.setLevel(logging.INFO)

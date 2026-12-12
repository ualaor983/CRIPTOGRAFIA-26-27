"""Punto de entrada de la aplicacion de escritorio.

``python -m evoting`` abre la version normal; ``python -m evoting --logs``, la version
con el registro de todo el proceso (claves, comunicaciones, certificados, firmas).
"""

from __future__ import annotations

import sys

from evoting.ui import app


def main() -> int:
    """Abre la ventana y devuelve el codigo de salida de la aplicacion."""
    return app.run(show_logs="--logs" in sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())

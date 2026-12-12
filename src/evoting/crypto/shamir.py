"""Comparticion de secretos de Shamir (k de n), implementada desde cero.

Es la otra excepcion a "no implementar primitivas propias": el enunciado lo exige.
Se trabaja en Z_q con q = 2^521 - 1 (primo de Mersenne), mayor que cualquier secreto
de 32 B. Los coeficientes salen de ``randomness``.

Repartir: f(x) = s + a_1 x + ... + a_(k-1) x^(k-1) mod q; la particion i es (i, f(i)).
Recuperar: interpolacion de Lagrange en x = 0 con k particiones cualesquiera.
"""

from __future__ import annotations

from evoting.crypto import randomness

# Primo de Mersenne M521: publico y fijo, no hace falta generarlo en cada eleccion.
PRIME: int = 2**521 - 1


def split(secret: bytes, shares: int, threshold: int) -> list[tuple[int, int]]:
    """Reparte ``secret`` en ``shares`` particiones (x, y); bastan ``threshold``.

    Polinomio aleatorio de grado threshold - 1 con f(0) = secreto; x = 1..shares.
    Lanza: ValueError si threshold < 2, threshold > shares o el secreto no cabe en Z_q.
    """
    if threshold < 2 or threshold > shares:
        raise ValueError("Hace falta 2 <= umbral <= numero de particiones")
    s = int.from_bytes(secret, "big")
    if s >= PRIME:
        raise ValueError("El secreto no cabe en Z_q")
    coeffs = [s] + [randomness.random_below(PRIME) for _ in range(threshold - 1)]
    return [(x, _evaluate(coeffs, x)) for x in range(1, shares + 1)]


def combine(shares: list[tuple[int, int]], size: int) -> bytes:
    """Recupera el secreto de ``size`` bytes interpolando f(0) con las particiones dadas.

    Con menos particiones que el umbral sale un valor sin relacion con el secreto
    (Shamir no lo detecta: lo detecta quien use la clave).
    Lanza: ValueError si no hay particiones, hay x repetidas o fuera de (0, q), alguna
    y fuera de [0, q) o el valor no cabe en size B.
    """
    xs = [x for x, _ in shares]
    if not shares or len(set(xs)) != len(xs):
        raise ValueError("Particiones vacias o con x repetida")
    # x = 0 seria el propio secreto; y >= q no es un elemento de Z_q.
    if not all(0 < x < PRIME and 0 <= y < PRIME for x, y in shares):
        raise ValueError("Particion fuera de Z_q")
    secret = 0
    for j, (xj, yj) in enumerate(shares):
        # Base de Lagrange en 0: L_j(0) = prod_{m != j} x_m / (x_m - x_j) mod q.
        numerator = 1
        denominator = 1
        for m, (xm, _) in enumerate(shares):
            if m != j:
                numerator = numerator * xm % PRIME
                denominator = denominator * (xm - xj) % PRIME
        lagrange = numerator * pow(denominator, -1, PRIME) % PRIME
        secret = (secret + yj * lagrange) % PRIME
    try:
        return secret.to_bytes(size, "big")
    except OverflowError:
        raise ValueError("El valor recuperado no cabe en el tamano pedido") from None


def _evaluate(coeffs: list[int], x: int) -> int:
    # Horner: (((a_(k-1) x + a_(k-2)) x + ...) x + a_0) mod q.
    result = 0
    for a in reversed(coeffs):
        result = (result * x + a) % PRIME
    return result

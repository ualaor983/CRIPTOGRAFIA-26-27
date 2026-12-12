# Sistema de Voto Electronico — Criptografia 26/27

Practica de la asignatura de Criptografia. Aplicacion de **escritorio** en
Python para la gestion de un proceso de voto electronico.

## Requisitos

- Python >= 3.12
- Dependencias: `python -m pip install -r requirements.txt`

## Instalacion para desarrollo

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
python -m pip install -r requirements-dev.txt
python -m pip install -e .
```

## Ejecucion

Version normal y version con el registro de todo el proceso (claves generadas,
comunicaciones entre entidades, almacen de certificados, firmas de ficheros):

```bash
python -m evoting
python -m evoting --logs
```

Demostracion por consola (10 votos, recuento y verificacion), con o sin registro:

```bash
python -m evoting.ui.console
python -m evoting.ui.console --logs
```

## Criptografia (estado: Actividad 5)

- **Esquema de voto** Borrell-Rifa en Z_p; `p` (128 bits) se genera con Miller-Rabin
  en cada eleccion (`crypto/primes.py`).
- **Administrador = Entidad Certificadora.** Tiene un par Kyber y un par Dilithium.
  Crea los dos pares de cada entidad, guarda sus claves privadas en `keys/` cifradas
  con **su** clave publica Kyber (`services/keystore.py`) y se las entrega abriendolas
  con su clave privada. Emite un certificado por entidad firmado con su clave
  Dilithium (`services/certificates.py`) y publica el almacen en `data/certificados.json`.
- **Canales** (`services/channel.py`, `services/network.py`): Kyber (ML-KEM-768) solo
  al abrir el canal de cada pareja, con la apertura firmada; HKDF-SHA256 saca una
  clave AES-256 por sentido y se reutiliza. Cada mensaje va con AES-256-GCM, numero de
  secuencia y firma Dilithium (ML-DSA-65) del emisor.
- **Kb** la genera el SKGA con las aportaciones de la junta y la reparte con
  **Shamir** 3 de 4 (`crypto/shamir.py`, implementado desde cero, Z_q con q = 2^521 - 1).
  Al acabar, el **SKRA** la recupera por interpolacion de Lagrange con el acuerdo de al
  menos 3 de los 4 miembros de la junta y se la pasa al Recuento.
- **Integridad**: cada fichero critico (`certificados`, `codigos`, `censo`, `urna`) lo
  firma la entidad autorizada a escribirlo; las firmas van en `data/firmas.json` y se
  comprueban antes de cada lectura y al final (`services/integrity.py`).

## Estructura

```
src/evoting/
├── core/        modelo de dominio puro (sin IO, sin criptografia, sin Qt)
├── crypto/      primitivas y protocolos criptograficos
├── storage/     persistencia (censo, urna, actas, auditoria)
├── services/    casos de uso; orquesta core + crypto + storage
└── ui/          interfaz de escritorio (PyQt6), solo presentacion
docs/            documentacion de la practica
```

Dependencias entre capas en una sola direccion:

```
ui  ->  services  ->  core
                  ->  crypto
                  ->  storage
```

## Convenciones

- Docstrings y comentarios en castellano; identificadores en ingles.
- Ninguna clave, secreto ni dato de censo se versiona (`keys/`, `data/`, `*.pem`
  estan ignorados).
- Commits en imperativo y castellano, con alcance:
  `feat(crypto): añade firma ciega sobre RSA`.

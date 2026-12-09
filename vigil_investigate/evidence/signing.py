"""Firma Ed25519 del caso aprobado (H5-06, diseño técnico §6).

Al aprobar, la aplicación firma el entry_hash de la entrada report_final del ledger, que
encadena todo el caso y los SHA-256 de la versión final del informe. La clave privada vive en
un archivo fuera de la base (VIGIL_SIGNING_KEY): quien controle la base no puede volver a firmar.
`vigil verify` comprueba la firma con la clave pública (VIGIL_SIGNING_PUBLIC_KEY, o la derivada de
VIGIL_SIGNING_KEY), que tampoco se lee de la base.
"""

import base64
import binascii
import hashlib
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from vigil_investigate.settings import get_env

ALGORITHM = "ed25519"
_SIGNATURE_DOMAIN = "vigil/v2"
_LEGACY_DOMAIN = "soc-agent/v1"
_PEM = serialization.Encoding.PEM
_RAW = serialization.Encoding.Raw


class SigningError(ValueError):
    """La clave de firma falta, no se puede leer o no es Ed25519."""


def fingerprint(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(_RAW, serialization.PublicFormat.Raw)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def generate(path: Path) -> str:
    """Crea la clave privada en path (0600) y la pública en path.pub. Nunca sobrescribe."""
    path = path.expanduser()
    public = path.with_name(path.name + ".pub")
    if path.exists() or public.exists():
        raise SigningError(f"Ya existe {path} o {public}: no se sobrescribe una clave")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(_PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    public.write_bytes(
        key.public_key().public_bytes(_PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    return fingerprint(key.public_key())


def load_private(path: str | Path) -> Ed25519PrivateKey:
    path = Path(path).expanduser()
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (OSError, ValueError, TypeError) as e:
        raise SigningError(f"No se pudo leer la clave de firma {path}: {e}") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningError(f"La clave {path} no es Ed25519")
    if os.name == "posix" and path.stat().st_mode & 0o077:
        raise SigningError(f"La clave {path} es legible por otros usuarios: chmod 600")
    return key


def load_public(path: str | Path) -> Ed25519PublicKey:
    path = Path(path).expanduser()
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except (OSError, ValueError) as e:
        raise SigningError(f"No se pudo leer la clave pública {path}: {e}") from None
    if not isinstance(key, Ed25519PublicKey):
        raise SigningError(f"La clave {path} no es Ed25519")
    return key


def private_key_from_env() -> Ed25519PrivateKey:
    path = get_env("VIGIL_SIGNING_KEY")
    if not path:
        raise SigningError(
            "Falta VIGIL_SIGNING_KEY: la ruta de la clave Ed25519 que firma los casos aprobados "
            "(créala con vigil keygen)"
        )
    return load_private(path)


def public_key_from_env() -> Ed25519PublicKey | None:
    if path := get_env("VIGIL_SIGNING_PUBLIC_KEY"):
        return load_public(path)
    if path := get_env("VIGIL_SIGNING_KEY"):
        return load_private(path).public_key()
    return None


def _message(domain: str, case_id: str, seq: int, entry_hash: str) -> bytes:
    # Con el caso y la posición: una firma no sirve para otra entrada ni para otro caso.
    return f"{domain}:{case_id}:{seq}:{entry_hash}".encode()


def sign(key: Ed25519PrivateKey, case_id: str, seq: int, entry_hash: str) -> dict[str, Any]:
    """Contenido de la entrada report_signature del ledger."""
    return {
        "algorithm": ALGORITHM,
        "key_fingerprint": fingerprint(key.public_key()),
        "signed_seq": seq,
        "signed_hash": entry_hash,
        "signature_domain": _SIGNATURE_DOMAIN,
        "signature": base64.b64encode(
            key.sign(_message(_SIGNATURE_DOMAIN, case_id, seq, entry_hash))
        ).decode(),
    }


def check(public: Ed25519PublicKey, case_id: str, content: dict[str, Any]) -> str | None:
    """None si la firma es válida con esa clave; si no, el motivo."""
    if content.get("algorithm") != ALGORITHM:
        return f"algoritmo no soportado: {content.get('algorithm')}"
    if content.get("key_fingerprint") != fingerprint(public):
        return f"firmada con otra clave ({content.get('key_fingerprint')})"
    # Las entradas que preceden al cambio de nombre no guardaban el dominio.
    domain = content.get("signature_domain", _LEGACY_DOMAIN)
    if domain not in (_SIGNATURE_DOMAIN, _LEGACY_DOMAIN):
        return "dominio de firma no soportado"
    try:
        signature = base64.b64decode(content["signature"], validate=True)
        message = _message(domain, case_id, int(content["signed_seq"]), str(content["signed_hash"]))
        public.verify(signature, message)
    except (InvalidSignature, KeyError, TypeError, ValueError, binascii.Error):
        return "la firma no es válida"
    return None

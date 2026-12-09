"""Fetch a live server chain and flag P-256 CA keys (Chrome distrust from 2027-03-15)
and whether the server negotiates hybrid ML-KEM (needs Go helper; see tools/tlsprobe)."""
import base64, hashlib, socket, ssl
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from .pins import Pin, _resolve
from .cadb import describe, lookup_b64


def fetch_chain(host, port=443, timeout=10):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as s:
        with ctx.wrap_socket(s, server_hostname=host) as ss:
            ders = [c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER) if hasattr(c, "public_bytes") else c for c in ss.get_unverified_chain()]
    return [x509.load_der_x509_certificate(d if isinstance(d, bytes) else bytes(d)) for d in ders]


def analyse(certs):
    rows = []
    for i, c in enumerate(certs):
        spki = c.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        b = base64.b64encode(hashlib.sha256(spki).digest()).decode()
        p = _resolve(Pin(line=0, value=b, form="b64"))
        cn = c.subject.rfc4514_string()
        rows.append({"depth": i, "subject": cn, "issuer": c.issuer.rfc4514_string(), "spki_sha256_b64": b,
                     "key": p.key or _keytype(c), "is_ca_key": bool(p.key) and i > 0,
                     "p256_ca": i > 0 and (p.key == "EC-P256" or (_keytype(c) == "EC-P256" and _is_ca(c)))})
    return {"chain": rows, "breaks_2027_03_15": any(r["p256_ca"] for r in rows)}


def _is_ca(c):
    try:
        return c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except Exception:
        return False


def _keytype(c):
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    k = c.public_key()
    if isinstance(k, ec.EllipticCurvePublicKey):
        return {"secp256r1": "EC-P256", "secp384r1": "EC-P384"}.get(k.curve.name, k.curve.name)
    if isinstance(k, rsa.RSAPublicKey):
        return "RSA-%d" % k.key_size
    return type(k).__name__

"""Lookup of public CA keys by SPKI SHA-256 (built from CCADB + Chrome root store)."""
import base64, binascii, json, os
from functools import lru_cache

DATA = os.path.join(os.path.dirname(__file__), "data", "cadb.json")


@lru_cache(maxsize=1)
def _db():
    with open(DATA) as fh:
        d = json.load(fh)
    keys = d["keys"]
    by_hex = {v["spki_sha256_hex"]: k for k, v in keys.items()}
    return d, keys, by_hex


def meta():
    return {k: v for k, v in _db()[0].items() if k != "keys"}


def lookup_b64(b64):
    return _db()[1].get(b64)


def lookup_hex(h):
    h = h.replace(":", "").lower()
    k = _db()[2].get(h)
    return (k, _db()[1][k]) if k else (None, None)


def b64_of_hex(h):
    return base64.b64encode(binascii.unhexlify(h.replace(":", ""))).decode()


def all_keys():
    return _db()[1]


def is_trusted_tls(entry):
    """True if any cert carrying this key is currently trusted/included by Chrome, Microsoft or Apple."""
    for c in entry["certs"]:
        if any(s in ("Included", "Trusted") for s in (c.get("chrome"), c.get("microsoft"), c.get("apple"))):
            return True
    return False


def describe(entry):
    names = sorted({c["cn"] for c in entry["certs"]})
    owners = sorted({c["owner"] for c in entry["certs"] if c["owner"]})
    kinds = sorted({c["kind"] for c in entry["certs"]})
    return {"key": entry["key"], "names": names, "owners": owners, "kinds": kinds, "trusted": is_trusted_tls(entry)}

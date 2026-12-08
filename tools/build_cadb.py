"""Build pqcutover/data/cadb.json: SPKI SHA-256 -> CA key facts.

Sources (all public, fetched by the caller into a directory):
  - CCADB PublicAllIntermediateCertsWithPEMCSV (all disclosed intermediates, PEM)
  - CCADB IncludedCACertificateReportPEMCSV (Mozilla-included roots, PEM)
  - Chromium net/data/ssl/chrome_root_store/root_store.certs (Chrome roots, PEM)
  - CCADB AllCertificateRecordsCSVFormatv4 (Chrome/Apple/Microsoft status per cert)
Usage: python tools/build_cadb.py <srcdir> <out.json>
"""
import base64, csv, datetime, hashlib, json, re, sys
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519, ed448, dsa

csv.field_size_limit(10**9)
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def key_desc(pub):
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return {"secp256r1": "EC-P256", "secp384r1": "EC-P384", "secp521r1": "EC-P521"}.get(pub.curve.name, "EC-" + pub.curve.name)
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA-%d" % pub.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448"
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA-%d" % pub.key_size
    return type(pub).__name__


def load(pem):
    try:
        return x509.load_pem_x509_certificate(pem.encode())
    except Exception:
        return None


def main(src, out):
    status = {}
    with open(f"{src}/AllCertificateRecordsCSVFormatv4.csv", newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            fp = row["SHA-256 Fingerprint"].strip().upper()
            status[fp] = {k: row[k] for k in ("CA Owner", "Chrome Status", "Apple Status", "Microsoft Status", "Mozilla Status", "Revocation Status", "TLS Capable")}

    certs = []  # (cert, kind, owner)
    with open(f"{src}/PublicAllIntermediateCertsWithPEMCSV.csv", newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            for pem in PEM_RE.findall(row["PEM Info"]):
                c = load(pem)
                if c:
                    certs.append((c, "intermediate", row["CA Owner"]))
    with open(f"{src}/IncludedCACertificateReportPEMCSV.csv", newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            for pem in PEM_RE.findall(row["PEM Info"]):
                c = load(pem)
                if c:
                    certs.append((c, "root", row["Owner"]))
    for pem in PEM_RE.findall(open(f"{src}/chrome_root_store.certs").read()):
        c = load(pem)
        if c:
            certs.append((c, "root", ""))

    db = {}
    for c, kind, owner in certs:
        pub = c.public_key()
        spki = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        h = hashlib.sha256(spki).digest()
        b64 = base64.b64encode(h).decode()
        fp = c.fingerprint(c.signature_hash_algorithm.__class__()) if False else hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
        st = status.get(fp, {})
        try:
            cn = c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        except IndexError:
            cn = c.subject.rfc4514_string()
        ent = db.setdefault(b64, {"spki_sha256_hex": h.hex(), "key": key_desc(pub), "certs": []})
        rec = {
            "cn": cn,
            "kind": kind,
            "owner": owner or st.get("CA Owner", ""),
            "not_after": c.not_valid_after_utc.date().isoformat(),
            "sha256": fp,
            "chrome": st.get("Chrome Status", ""),
            "microsoft": st.get("Microsoft Status", ""),
            "apple": st.get("Apple Status", ""),
            "revoked": st.get("Revocation Status", ""),
        }
        if not any(r["sha256"] == fp for r in ent["certs"]):
            ent["certs"].append(rec)
    json.dump({"generated": datetime.date.today().isoformat(), "sources": ["CCADB PublicAllIntermediateCertsWithPEMCSV", "CCADB IncludedCACertificateReportPEMCSV", "Chromium chrome_root_store/root_store.certs", "CCADB AllCertificateRecordsCSVFormatv4"], "keys": db}, open(out, "w"), indent=0, sort_keys=True)
    from collections import Counter
    print(len(certs), "certs,", len(db), "distinct CA keys")
    print(Counter(v["key"] for v in db.values()).most_common())


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

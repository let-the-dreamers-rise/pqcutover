"""Inventory of quantum-vulnerable public-key crypto use in source code, exported as a
CycloneDX 1.6 CBOM. Pattern rules, one per API; each finding names the primitive, the
API and the line. This is the discovery layer; fixes live in kex.py/pins.py/fix.py."""
import hashlib, os, re, uuid
from dataclasses import dataclass, asdict
from .walk import iter_text_files, read_text


@dataclass
class Use:
    path: str
    line: int
    lang: str
    primitive: str  # RSA | ECDSA | ECDH | EdDSA | DH | DSA | X25519
    detail: str     # curve / size / alg id when visible
    api: str
    snippet: str


R = []


def rule(lang, ext, primitive, api, pat, detail=None):
    R.append((lang, re.compile(ext, re.I), primitive, api, re.compile(pat), detail))


GO, PY, JS, JAVA, CFG = r"\.go$", r"\.py$", r"\.(js|ts|mjs|cjs|jsx|tsx)$", r"\.(java|kt|scala)$", r"\.(sh|ya?ml|Dockerfile|mk|Makefile|toml|conf|cnf)$|Dockerfile|Makefile"
# Go
rule("go", GO, "RSA", "crypto/rsa.GenerateKey", r"\brsa\.GenerateKey\(\s*[^,]+,\s*(?P<d>\d+)")
rule("go", GO, "RSA", "crypto/rsa.SignPKCS1v15/PSS", r"\brsa\.(SignPKCS1v15|SignPSS|EncryptOAEP|EncryptPKCS1v15|DecryptOAEP)\(")
rule("go", GO, "ECDSA", "crypto/ecdsa.GenerateKey", r"\becdsa\.GenerateKey\(\s*elliptic\.(?P<d>P\d+)\(")
rule("go", GO, "ECDSA", "crypto/ecdsa.Sign", r"\becdsa\.(Sign|SignASN1|Verify|VerifyASN1)\(")
rule("go", GO, "ECDH", "crypto/ecdh", r"\becdh\.(?P<d>P256|P384|P521|X25519)\(\)")
rule("go", GO, "EdDSA", "crypto/ed25519", r"\bed25519\.(GenerateKey|Sign|Verify)\(")
rule("go", GO, "JWT", "golang-jwt SigningMethod", r"jwt\.SigningMethod(?P<d>RS256|RS384|RS512|ES256|ES384|ES512|PS256|PS384|PS512|EdDSA)\b")
# Python
rule("python", PY, "RSA", "cryptography rsa.generate_private_key", r"rsa\.generate_private_key\([^)]*key_size\s*=\s*(?P<d>\d+)")
rule("python", PY, "ECDSA", "cryptography ec.generate_private_key", r"ec\.generate_private_key\(\s*ec\.(?P<d>SECP\d+R1|SECP256K1)")
rule("python", PY, "ECDSA", "cryptography ec.ECDSA", r"\bec\.ECDSA\(")
rule("python", PY, "ECDH", "cryptography ec.ECDH", r"\bec\.ECDH\(\)")
rule("python", PY, "EdDSA", "cryptography Ed25519PrivateKey", r"Ed25519PrivateKey\.generate\(")
rule("python", PY, "X25519", "cryptography X25519PrivateKey", r"X25519PrivateKey\.generate\(")
rule("python", PY, "RSA", "PyCryptodome RSA.generate", r"\bRSA\.generate\(\s*(?P<d>\d+)")
rule("python", PY, "JWT", "PyJWT algorithm", r"algorithms?\s*=\s*\[?['\"](?P<d>RS256|RS384|RS512|ES256|ES384|ES512|PS256|EdDSA)['\"]")
# JS/TS
rule("js", JS, "RSA", "node crypto generateKeyPair rsa", r"generateKeyPair(?:Sync)?\(\s*['\"](?P<d>rsa|rsa-pss)['\"]")
rule("js", JS, "ECDSA", "node crypto generateKeyPair ec", r"generateKeyPair(?:Sync)?\(\s*['\"]ec['\"][^)]*namedCurve\s*:\s*['\"](?P<d>[^'\"]+)")
rule("js", JS, "EdDSA", "node crypto generateKeyPair ed25519", r"generateKeyPair(?:Sync)?\(\s*['\"](?P<d>ed25519|ed448|x25519)['\"]")
rule("js", JS, "ECDH", "node crypto createECDH", r"createECDH\(\s*['\"](?P<d>[^'\"]+)")
rule("js", JS, "WebCrypto", "subtle.generateKey", r"name\s*:\s*['\"](?P<d>RSASSA-PKCS1-v1_5|RSA-PSS|RSA-OAEP|ECDSA|ECDH|Ed25519|X25519)['\"]")
rule("js", JS, "JWT", "jsonwebtoken/jose alg", r"alg(?:orithm)?s?\s*:\s*\[?['\"](?P<d>RS256|RS384|RS512|ES256|ES384|ES512|PS256|EdDSA)['\"]")
# Java/Kotlin
rule("java", JAVA, "RSA/EC", "KeyPairGenerator.getInstance", r"KeyPairGenerator\.getInstance\(\s*\"(?P<d>RSA|EC|DSA|DH|Ed25519|XDH|X25519)\"")
rule("java", JAVA, "Signature", "Signature.getInstance", r"Signature\.getInstance\(\s*\"(?P<d>[A-Za-z0-9]+with(?:RSA|ECDSA|DSA)[A-Za-z0-9/]*)\"")
rule("java", JAVA, "KEM", "Cipher RSA", r"Cipher\.getInstance\(\s*\"(?P<d>RSA[^\"]*)\"")
# shell / config
rule("cli", CFG, "RSA", "openssl genrsa / req rsa", r"openssl\s+(?:genrsa|req[^\n]*-newkey\s+rsa:(?P<d>\d+))")
rule("cli", CFG, "ECDSA", "openssl ecparam", r"openssl\s+ecparam[^\n]*-name\s+(?P<d>\S+)")
rule("cli", CFG, "SSH", "ssh-keygen -t", r"ssh-keygen[^\n]*-t\s+(?P<d>rsa|ecdsa|ed25519|dsa)")


def scan_text(path, text):
    out = []
    for lang, ext, prim, api, pat, _ in R:
        if not ext.search(path):
            continue
        for m in pat.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            d = m.groupdict().get("d") or ""
            sn = text.split("\n")[line - 1].strip()[:160]
            out.append(Use(path, line, lang, prim, d, api, sn))
    return out


def scan_path(root):
    out = []
    for f in iter_text_files(root):
        t = read_text(f)
        if t:
            out.extend(scan_text(os.path.relpath(f, root) if os.path.isdir(root) else f, t))
    return out


def cbom(uses, name="repository"):
    """CycloneDX 1.6 CBOM: one cryptographic-asset component per (primitive, detail, api)."""
    comps, seen = [], {}
    for u in uses:
        k = (u.primitive, u.detail, u.api)
        if k not in seen:
            ref = "crypto:" + hashlib.sha1(repr(k).encode()).hexdigest()[:12]
            seen[k] = ref
            comps.append({
                "type": "cryptographic-asset", "bom-ref": ref,
                "name": f"{u.primitive}{('-' + u.detail) if u.detail else ''}",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": {"RSA": "pke", "ECDSA": "signature", "EdDSA": "signature", "ECDH": "key-agree", "X25519": "key-agree", "DH": "key-agree", "JWT": "signature", "Signature": "signature", "SSH": "signature"}.get(u.primitive, "other"),
                                            "nistQuantumSecurityLevel": 0},
                },
                "evidence": {"occurrences": []},
                "properties": [{"name": "pqcutover:api", "value": u.api}],
            })
        c = next(c for c in comps if c["bom-ref"] == seen[k])
        c["evidence"]["occurrences"].append({"location": u.path, "line": u.line})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
            "metadata": {"tools": {"components": [{"type": "application", "name": "pqcutover"}]}, "component": {"type": "application", "name": name}},
            "components": comps}


def to_dict(u):
    return asdict(u)

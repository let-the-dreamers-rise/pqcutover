"""Find certificate/public-key pins that resolve to public CA keys, and flag pin sets
that only contain ECDSA P-256 CA keys.

Why: Chrome stops trusting P-256 CA keys (root or intermediate) on 15 March 2027 and
Windows stops trusting P-256 roots on 23 Feb 2027. Server operators therefore have to move
to chains without a P-256 CA key. A client that pinned only P-256 CA keys will then reject
the server's new, valid chain: the pin no longer matches anything in the chain.
Shipped mobile/desktop binaries cannot be patched after the fact, so the backup pins have
to ship before the operator switches chains.
"""
import base64, binascii, hashlib, os, re
from dataclasses import dataclass, field, asdict
from typing import List, Optional

from . import cadb
from .walk import iter_text_files, read_text

B64_RE = re.compile(r"(?<![A-Za-z0-9+])([A-Za-z0-9+/]{43}=)(?![A-Za-z0-9+/=])")
HEX_RE = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{64})(?![0-9A-Fa-f])")
HEXC_RE = re.compile(r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:])")
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s\\n\"',]*?-----END CERTIFICATE-----", re.S)
PIN_CONTEXT = re.compile(r"sha256/|pin|spki|certificatepinner|trustkit|public.?key.?hash|NSPinnedDomains|pin-set|SSLPinning|PublicKeyHashes", re.I)
HOST_RE = re.compile(r"(?<![A-Za-z0-9-])((?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|app|dev|co|cloud|ai|me|xyz|gov|edu|us|uk|de|ru|cn|in|au|ch|fr|nl|eu|so|tv|gg|money|finance|health|bank|wallet|network|link|sh|to))(?![A-Za-z0-9-])", re.I)
CATALOG_NAMES = re.compile(r"ca_hashes|StaticHPKPins|cacert|ca-bundle|ca_bundle|certdata|root_store|roots\.(pem|txt)|trust_?store", re.I)
GROUP_GAP = 25  # lines
CATALOG_MIN = 25  # a "pin set" with this many CA pins is a CA catalog, not a pin set


@dataclass
class Pin:
    line: int
    value: str
    form: str  # b64 | hex | pem
    key: Optional[str] = None  # e.g. EC-P256; None = not a known public CA key
    names: List[str] = field(default_factory=list)
    owners: List[str] = field(default_factory=list)
    kinds: List[str] = field(default_factory=list)
    trusted: bool = False


@dataclass
class PinSet:
    path: str
    start: int
    end: int
    pins: List[Pin]
    hosts: List[str]
    verdict: str = ""
    reason: str = ""
    context: str = "code"

    def ca_pins(self):
        return [p for p in self.pins if p.key]

    def unknown_pins(self):
        return [p for p in self.pins if not p.key]


def _resolve(p: Pin):
    if p.form in ("b64", "pem"):
        e = cadb.lookup_b64(p.value)
    else:
        _, e = cadb.lookup_hex(p.value)
    if e:
        d = cadb.describe(e)
        p.key, p.names, p.owners, p.kinds, p.trusted = d["key"], d["names"], d["owners"], d["kinds"], d["trusted"]
    return p


def _pem_pins(text):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    out = []
    for m in PEM_RE.finditer(text):
        raw = m.group(0)
        body = re.sub(r"-----(BEGIN|END) CERTIFICATE-----", "", raw)
        body = re.sub(r"\\n|[\s\"',]", "", body)
        try:
            der = base64.b64decode(body)
            c = x509.load_der_x509_certificate(der)
            spki = c.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        except Exception:
            continue
        line = text.count("\n", 0, m.start()) + 1
        out.append(Pin(line=line, value=base64.b64encode(hashlib.sha256(spki).digest()).decode(), form="pem"))
    return out


def scan_text(path, text):
    lines = text.split("\n")
    pins = []
    for i, ln in enumerate(lines, 1):
        for m in B64_RE.finditer(ln):
            st = m.start(1)
            if st > 0 and ln[st - 1] == "/" and not ln[:st].lower().endswith(("sha256/", "sha-256/")):
                continue  # inside a longer base64/path string
            pins.append(Pin(line=i, value=m.group(1), form="b64"))
        for m in HEX_RE.finditer(ln):
            pins.append(Pin(line=i, value=m.group(1).lower(), form="hex"))
        for m in HEXC_RE.finditer(ln):
            pins.append(Pin(line=i, value=m.group(1).replace(":", "").lower(), form="hex"))
    if "BEGIN CERTIFICATE" in text:
        pins.extend(_pem_pins(text))
    for p in pins:
        _resolve(p)
    known = [p for p in pins if p.key]
    if not known:
        return []
    # unknown hashes only count as pins if the line looks like pinning (e.g. "sha256/..." or near "pin")
    cand = []
    for p in pins:
        if p.key:
            cand.append(p)
        elif p.form == "b64" or p.form == "hex":
            ctx = "\n".join(lines[max(0, p.line - 3):p.line + 1])
            if PIN_CONTEXT.search(ctx):
                cand.append(p)
    cand.sort(key=lambda p: p.line)
    # de-dup same value on same line
    seen, uniq = set(), []
    for p in cand:
        k = (p.line, p.value)
        if k not in seen:
            seen.add(k)
            uniq.append(p)
    def host_on(p):
        m = HOST_RE.search(lines[p.line - 1])
        return m.group(1).lower() if m else None
    hosted = [p for p in uniq if host_on(p)]
    groups = []
    if hosted and len(hosted) == len(uniq):
        # every pin line names its host (OkHttp .add(host, pin) style): one set per host, file-wide
        byhost = {}
        for p in uniq:
            byhost.setdefault(host_on(p), []).append(p)
        groups = list(byhost.values())
    else:
        cur = []
        for p in uniq:
            if cur and p.line - cur[-1].line > GROUP_GAP:
                groups.append(cur)
                cur = []
            cur.append(p)
        if cur:
            groups.append(cur)
    sets = []
    for g in groups:
        if not any(p.key for p in g):
            continue
        s, e = g[0].line, g[-1].line
        win = "\n".join(lines[max(0, s - 15):e + 5])
        same_line = sorted({m.group(1).lower() for p in g for m in [HOST_RE.search(lines[p.line - 1])] if m})
        hosts = same_line or sorted({h.lower() for h in HOST_RE.findall(win) if not h.lower().endswith((".kt", ".java", ".swift", ".go", ".ts", ".js"))})[:12]
        ps = PinSet(path=path, start=s, end=e, pins=g, hosts=hosts, context=context_of(path))
        ps._file_pems = text.count("BEGIN CERTIFICATE")
        classify(ps)
        sets.append(ps)
    return sets


# Documented near-term plans of CA operators whose P-256 CAs are pinned in the wild.
OPERATOR_PLANS = {
    "Google Trust Services LLC": {
        # keys in GTS's RSA chains: GTS Root R1, its cross-signer GlobalSign Root CA, WR1-WR5
        "must_have_any": {"hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=", "K87oWBWM9UZfyddvDfoxL+8lpNyoUB2ptGtn0fv6G2Q=",
                          "yDu9og255NN5GEf+Bwa9rTrqFQ0EydZ0r1FCh9TdAW4=", "YPtHaftLw6/0vnc2BnNKGF54xiCA28WFcccjkA4ypCM=",
                          "OdSlmQD9NWJh4EbcOHBxkhygPwNSwA9Q91eounfbcoE=", "hZe1OerqJ1Pnq6F4N0gVjjpHqm037Ndf4aLLVpZZdAE=",
                          "/RoweMyX8j8/fAaaeAIwzhWXigZDrh/J2BBJaHrjX90="},
        "note": "GTS will revoke all P-256 intermediates within 90 days of 2026-12-03 and has paused ECDSA issuance until P-384 intermediates exist, so near-term chains are RSA under GTS Root R1 (developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults)",
    },
}


NONPROD = re.compile(r"(^|/)(tests?|__tests__|testdata|fixtures?|examples?|samples?|docs?|spec|mocks?|golden|\.agents|skills)(/|$)|\.md$|_test\.go$|\.test\.[jt]sx?$|Test\.(kt|java|swift)$", re.I)


def context_of(path):
    return "test/docs" if NONPROD.search(path) else "code"


def classify(ps: PinSet):
    ca = ps.ca_pins()
    distinct_ca = {p.value for p in ca}
    p256 = {p.value for p in ca if p.key == "EC-P256"}
    other = distinct_ca - p256
    unknown = {p.value for p in ps.unknown_pins()}
    pem = sum(1 for p in ps.pins if p.form == "pem")
    if len(distinct_ca) >= CATALOG_MIN or CATALOG_NAMES.search(os.path.basename(ps.path)) or getattr(ps, "_file_pems", 0) >= 10:
        ps.verdict, ps.reason = "catalog", "list of CA keys (trust store / hash catalog), not a pin set"
    elif p256 and not other and not unknown:
        ps.verdict = "breaks"
        ps.reason = "every pin is an ECDSA P-256 CA key; once the server moves to a chain without a P-256 CA key (required for Chrome from 2027-03-15), no pin matches"
    elif p256 and not other and unknown:
        ps.verdict = "review"
        ps.reason = "all CA pins are P-256; the other %d pin(s) are not public CA keys (leaf or private CA?), so the set survives only if those keys are kept" % len(unknown)
    elif p256 and other and unknown and _operator_gap(ps, distinct_ca | unknown):
        ps.verdict = "review"
        ps.reason = "the CA pins will not match after the CA switch (%s); the set survives only if the %d non-CA pin(s) (leaf?) keep their key" % (_operator_gap(ps, distinct_ca | unknown), len(unknown))
    elif p256 and other and _operator_gap(ps, distinct_ca | unknown):
        ps.verdict = "breaks"
        ps.reason = _operator_gap(ps, distinct_ca | unknown)
    elif p256 and other:
        ps.verdict = "partial"
        ps.reason = "%d of %d CA pins are P-256; survives only if the new chain contains one of the non-P-256 pinned keys" % (len(p256), len(distinct_ca))
    else:
        ps.verdict = "ok"
        ps.reason = "no P-256 CA keys pinned"
    return ps


GTS_FAMILY = {"Google Trust Services LLC", "GlobalSign nv-sa"}


def _operator_gap(ps, values):
    # a non-P-256 pin from an unrelated CA is a real hedge (the host may move there): not a gap
    if any(p.key != "EC-P256" and not (set(p.owners) & GTS_FAMILY) for p in ps.ca_pins()):
        return ""
    for p in ps.ca_pins():
        if p.key != "EC-P256":
            continue
        for o in p.owners:
            if o == "Google Trust Services LLC" and not any(re.fullmatch(r"WE\d|GTS .*", n) for n in p.names):
                continue
            plan = OPERATOR_PLANS.get(o)
            if plan and not (plan["must_have_any"] & values):
                return "pins %s's P-256 CA but none of the keys its near-term chains use: %s" % (o, plan["note"])
    return ""


def scan_path(root, include_vendor=False):
    out = []
    for f in iter_text_files(root, include_vendor=include_vendor):
        t = read_text(f)
        if not t:
            continue
        if not (B64_RE.search(t) or HEX_RE.search(t) or HEXC_RE.search(t) or "BEGIN CERTIFICATE" in t):
            continue
        out.extend(scan_text(os.path.relpath(f, root) if os.path.isdir(root) else f, t))
    return out


def to_dict(ps: PinSet):
    d = asdict(ps)
    return d

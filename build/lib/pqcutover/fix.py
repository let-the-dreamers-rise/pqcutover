"""Format-preserving fixes.

kex:  prepend the hybrid group to hardcoded group lists (every existing group stays, in order).
pins: add backup pins for non-P-256 keys of the same CA operator next to the P-256 pins,
      cloning the syntax of the existing pin line, then re-scan to prove the verdict changed.
"""
import base64, json, os, re
from . import cadb, kex, pins

HYBRID = {"go": "tls.X25519MLKEM768", "colon": "X25519MLKEM768", "java": "X25519MLKEM768", "caddy": "x25519mlkem768"}


def _go_hybrid_for(g, go_minor):
    """NIST-only lists keep NIST: SecP256r1MLKEM768 / SecP384r1MLKEM1024 (Go >= 1.26)."""
    if "X25519" in g or go_minor < 26:
        return "tls.X25519MLKEM768"
    first = re.search(r"tls\.(CurveP\d+)", g)
    return "tls.SecP384r1MLKEM1024" if first and first.group(1) in ("CurveP384", "CurveP521") else "tls.SecP256r1MLKEM768"


def _prepend_list(rule, g, go_minor=24):
    s = g
    if rule == "go-curvepreferences":
        h = _go_hybrid_for(g, go_minor)
        # keep the original whitespace layout: insert before the first non-space char
        m = re.match(r"(\s*)", s)
        lead = m.group(1)
        if "\n" in lead:
            indent = lead.split("\n")[-1]
            return lead + h + ",\n" + indent + s[len(lead):]
        return lead + h + ", " + s[len(lead):]
    if rule in ("nginx-ssl_ecdh_curve", "apache-groups", "haproxy-curves", "openssl-cnf-groups"):
        return "X25519MLKEM768:" + s
    if rule == "node-ecdhCurve":
        q = s[0]
        return q + "X25519MLKEM768:" + s[1:]
    if rule == "java-namedGroups":
        return "X25519MLKEM768," + s
    if rule == "caddy-curves":
        return "x25519mlkem768 " + s
    if rule in ("traefik-curvePreferences", "envoy-ecdh_curves"):
        if s.lstrip().startswith("["):
            i = s.index("[") + 1
            return s[:i] + "X25519MLKEM768, " + s[i:]
        m = re.search(r"\n(\s*)-\s*", s)
        return "\n" + m.group(1) + "- X25519MLKEM768" + s
    return None


def go_minor(root, path):
    d = os.path.dirname(os.path.join(root, path))
    while True:
        gm = os.path.join(d, "go.mod")
        if os.path.exists(gm):
            m = re.search(r"^go\s+1\.(\d+)", open(gm).read(), re.M)
            return int(m.group(1)) if m else 0
        if os.path.abspath(d) == os.path.abspath(root) or d in ("", "/"):
            return 0
        d = os.path.dirname(d)


def go_version_ok(root, path):
    """True if the nearest go.mod declares go >= 1.24 (X25519MLKEM768 exists and is default)."""
    d = os.path.dirname(os.path.join(root, path))
    while True:
        gm = os.path.join(d, "go.mod")
        if os.path.exists(gm):
            m = re.search(r"^go\s+1\.(\d+)", open(gm).read(), re.M)
            return bool(m) and int(m.group(1)) >= 24
        if os.path.abspath(d) == os.path.abspath(root) or d in ("", "/"):
            return False
        d = os.path.dirname(d)


def fix_kex_file(path, text, root=None, assume_openssl35=False):
    """Return (new_text, n_changes). Go sites are fixed only when go.mod says go >= 1.24;
    OpenSSL-based configs only with assume_openssl35 (older OpenSSL rejects unknown group names)."""
    n = 0
    for rid, fre, pat, _fix, _req in kex.RULES:
        if not re.search(fre, path, re.I) or rid == "python-set_ecdh_curve":
            continue
        if rid == "go-curvepreferences" and root is not None and not go_version_ok(root, path):
            continue
        if rid != "go-curvepreferences" and root is not None and not assume_openssl35:
            continue

        def sub(m):
            nonlocal n
            g = m.group("g")
            if kex.PQ_TOKENS.search(g) or g.strip().strip("'\"").lower() in ("auto", "default"):
                return m.group(0)
            if rid == "haproxy-curves" and "bind" not in text:
                return m.group(0)
            new = _prepend_list(rid, g, go_minor(root, path) if root is not None else 24)
            if new is None:
                return m.group(0)
            n += 1
            a, b = m.start("g") - m.start(), m.end("g") - m.start()
            whole = m.group(0)
            return whole[:a] + new + whole[b:]
        text = pat.sub(sub, text)
    return text, n


# ---------- pins ----------

def backup_keys_for(owner_names):
    """Currently trusted (Chrome-included) non-P-256 root keys of the same CA owner(s)."""
    out = []
    for b64, e in cadb.all_keys().items():
        if e["key"] == "EC-P256":
            continue
        for c in e["certs"]:
            if c["kind"] == "root" and c["owner"] in owner_names and c.get("chrome") in ("Included",) and c["not_after"] >= "2028-01-01":
                out.append((b64, e["spki_sha256_hex"], e["key"], c["cn"]))
                break
    # prefer EC-P384 first, then RSA, stable
    order = {"EC-P384": 0, "EC-P521": 1}
    out.sort(key=lambda t: (order.get(t[2], 2), t[3]))
    return out


def fix_pinset(text, ps):
    """Insert backup pins after the last P-256 pin line of the set. Returns new text and the added pins."""
    lines = text.split("\n")
    owners = sorted({o for p in ps.ca_pins() if p.key == "EC-P256" for o in p.owners})
    present = {p.value for p in ps.pins}
    backups = [b for b in backup_keys_for(owners) if b[0] not in present]
    if not backups:
        return text, []
    tpin = min((p for p in ps.ca_pins() if p.key == "EC-P256"), key=lambda p: p.line)
    if tpin.form == "pem" or any(p.line == tpin.line and p.value != tpin.value for p in ps.pins):
        return text, []  # embedded certs and one-line arrays: report only
    tmpl = lines[tpin.line - 1]
    cands = [tpin.value, tpin.value.upper()] if tpin.form == "hex" else [tpin.value]
    old = next((c for c in cands if tmpl.count(c) == 1), None)
    if not old:
        return text, []
    needs_comma = re.search(r"\.(ts|tsx|js|json|swift|dart|kt|java|go|rs|py|cs|m|mm|plist)$", ps.path) and re.search(r"[\"']\s*$", tmpl)
    new_lines, added = [], []
    for b64, hx, key, cn in backups:
        val = b64 if tpin.form == "b64" else (hx.upper() if old.isupper() else hx)
        nl = tmpl.replace(old, val)
        m = re.search(r"(//|#|<!--|/\*)", nl[nl.index(val) + len(val):])
        if m:  # keep trailing comments truthful: "// WE1" -> "// GTS Root R1"
            cut = nl.index(val) + len(val) + m.start()
            com = nl[cut:]
            for nm in sorted(tpin.names, key=len, reverse=True):
                com = com.replace(nm, cn)
            nl = nl[:cut] + com
        if re.search(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*[:=]", tmpl):
            return text, []  # named constants/object keys: a clone would duplicate the name; report only
        if needs_comma:
            nl = nl.rstrip() + ","
        new_lines.append(nl)
        added.append({"cn": cn, "key": key, "sha256_b64": b64, "sha256_hex": hx})
    lines[tpin.line - 1:tpin.line - 1] = new_lines
    return "\n".join(lines), added

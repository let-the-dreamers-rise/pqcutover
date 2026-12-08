"""Hardcoded TLS key-exchange group lists that switch off hybrid post-quantum key exchange.

Modern stacks offer X25519MLKEM768 by default (Go >= 1.24, OpenSSL >= 3.5 'DEFAULT',
JDK 27). A hardcoded classical-only list silently disables it, leaving traffic open to
harvest-now-decrypt-later. Each rule records the source of the default it relies on.
"""
import os, re
from dataclasses import dataclass, asdict
from .walk import iter_text_files, read_text

PQ_TOKENS = re.compile(r"MLKEM|ML-KEM|mlkem|Kyber|kyber|X25519Kyber768", re.I)


@dataclass
class KexFinding:
    rule: str
    path: str
    line: int
    snippet: str
    groups: str
    fix: str
    requires: str


RULES = [
    # (rule id, file filter regex, pattern, fix text, runtime requirement)
    ("go-curvepreferences", r"\.go$",
     re.compile(r"CurvePreferences\s*[:=]\s*\[\]tls\.CurveID\s*\{(?P<g>[^}]*)\}", re.S),
     "prepend tls.X25519MLKEM768", "Go >= 1.24 (X25519MLKEM768 default since go1.24)"),
    ("nginx-ssl_ecdh_curve", r"(nginx|\.conf$|\.conf\.template$|\.j2$|\.tmpl$)",
     re.compile(r"^\s*ssl_ecdh_curve\s+(?P<g>[^;\n]+);", re.M),
     "prepend X25519MLKEM768:", "nginx linked against OpenSSL >= 3.5"),
    ("apache-groups", r"(\.conf$|httpd|apache)",
     re.compile(r"^\s*SSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+(?P<g>\S+)", re.M),
     "prepend X25519MLKEM768:", "httpd linked against OpenSSL >= 3.5"),
    ("haproxy-curves", r"(haproxy|\.cfg$)",
     re.compile(r"(?:ssl-default-bind-curves|curves)\s+(?P<g>[A-Za-z0-9:_-]+)", re.M),
     "prepend X25519MLKEM768:", "HAProxy linked against OpenSSL >= 3.5 / AWS-LC"),
    ("openssl-cnf-groups", r"(openssl.*\.cnf$|\.cnf$)",
     re.compile(r"^\s*(?:Groups|Curves)\s*=\s*(?P<g>\S+)", re.M),
     "prepend X25519MLKEM768:", "OpenSSL >= 3.5"),
    ("python-set_ecdh_curve", r"\.py$",
     re.compile(r"\.set_ecdh_curve\(\s*(?P<g>['\"][^'\"]+['\"])\s*\)"),
     "remove the call (OpenSSL default groups) or use SSLContext.set_groups on Python >= 3.15", "Python linked against OpenSSL >= 3.5"),
    ("node-ecdhCurve", r"\.(js|ts|mjs|cjs)$",
     re.compile(r"ecdhCurve\s*:\s*(?P<g>['\"][^'\"]+['\"])"),
     "prepend X25519MLKEM768: (or use 'auto')", "Node.js built with OpenSSL >= 3.5"),
    ("java-namedGroups", r"\.(java|kt|properties|sh|ya?ml|conf|gradle|xml|Dockerfile)$|Dockerfile",
     re.compile(r"jdk\.tls\.namedGroups\s*[=,]\s*\"?(?P<g>[A-Za-z0-9_,]+)"),
     "prepend X25519MLKEM768,", "JDK 27 (JEP 527)"),
    ("traefik-curvePreferences", r"\.(ya?ml|toml)$",
     re.compile(r"curvePreferences\s*[:=]\s*(?P<g>\[[^\]]*\]|(?:\n\s*-\s*\S+)+)", re.S),
     "prepend X25519MLKEM768", "Traefik built with Go >= 1.24"),
    ("caddy-curves", r"Caddyfile|\.caddy$",
     re.compile(r"^\s*curves\s+(?P<g>[^\n{}]+)$", re.M),
     "add x25519mlkem768", "Caddy >= 2.10"),
    ("envoy-ecdh_curves", r"\.(ya?ml|json)$",
     re.compile(r"ecdh_curves\s*:\s*(?P<g>\[[^\]]*\]|(?:\n\s*-\s*\S+)+)", re.S),
     "prepend X25519MLKEM768", "Envoy with BoringSSL that supports X25519MLKEM768"),
]


def scan_text(path, text):
    out = []
    for rid, fre, pat, fix, req in RULES:
        if not re.search(fre, path, re.I):
            continue
        for m in pat.finditer(text):
            g = m.group("g")
            if PQ_TOKENS.search(g) or g.strip().strip("'\"").lower() in ("auto", "default"):
                continue
            # haproxy rule is generic; require the file to look like haproxy config
            if rid == "haproxy-curves" and "bind" not in text:
                continue
            line = text.count("\n", 0, m.start()) + 1
            out.append(KexFinding(rid, path, line, m.group(0).strip()[:200], " ".join(g.split())[:160], fix, req))
    return out


def scan_path(root):
    out = []
    for f in iter_text_files(root):
        t = read_text(f)
        if not t:
            continue
        rel = os.path.relpath(f, root) if os.path.isdir(root) else f
        out.extend(scan_text(rel, t))
    return out


def to_dict(f):
    return asdict(f)

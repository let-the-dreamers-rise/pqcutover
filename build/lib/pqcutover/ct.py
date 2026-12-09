"""Which CA currently issues for a host? Uses the Cert Spotter public API (CT logs) so it
works without connecting to the host. Returns the newest unexpired issuance and the issuer's
key type from the CA database."""
import json, urllib.request, urllib.parse
from . import cadb

API = "https://api.certspotter.com/v1/issuances"


def current_issuers(host, timeout=60):
    q = urllib.parse.urlencode({"domain": host.lstrip("*."), "include_subdomains": "false", "match_wildcards": "true", "expand": ["issuer", "dns_names"]}, doseq=True)
    with urllib.request.urlopen(f"{API}?{q}", timeout=timeout) as r:
        items = json.load(r)
    items = [i for i in items if not i.get("revoked")]
    items.sort(key=lambda i: i["not_before"], reverse=True)
    out, seen = [], set()
    for i in items:
        iss = i["issuer"]
        k = iss["pubkey_sha256"]
        if k in seen:
            continue
        seen.add(k)
        b64, e = cadb.lookup_hex(k)
        out.append({"issuer": iss["name"], "issuer_spki_b64": b64, "issuer_key": e["key"] if e else None,
                    "latest_not_before": i["not_before"], "not_after": i["not_after"]})
    return out

import argparse, json, os, sys
from . import __version__, cadb, pins, kex, inventory, fix


def _scan(path):
    return {
        "pins": [pins.to_dict(p) for p in pins.scan_path(path)],
        "kex": [kex.to_dict(f) for f in kex.scan_path(path)],
        "inventory": [inventory.to_dict(u) for u in inventory.scan_path(path)],
    }


def cmd_scan(a):
    r = _scan(a.path)
    r["cadb"] = cadb.meta()
    if a.json:
        json.dump(r, open(a.json, "w"), indent=1)
    if a.cbom:
        uses = [inventory.Use(**u) for u in r["inventory"]]
        json.dump(inventory.cbom(uses, os.path.basename(os.path.abspath(a.path))), open(a.cbom, "w"), indent=1)
    if a.sarif:
        json.dump(sarif(r), open(a.sarif, "w"), indent=1)
    bad = [p for p in r["pins"] if p["verdict"] in ("breaks", "review", "partial")]
    for p in bad:
        p256 = sorted({n for q in p["pins"] if q["key"] == "EC-P256" for n in q["names"]})
        print(f"[pins:{p['verdict']}] {p['path']}:{p['start']}-{p['end']} hosts={','.join(p['hosts'][:4]) or '?'} P-256 CA pins: {', '.join(p256)}")
        print(f"    {p['reason']}")
    for k in r["kex"]:
        print(f"[kex] {k['path']}:{k['line']} {k['rule']}: {k['groups']}  -> {k['fix']} ({k['requires']})")
    from collections import Counter
    c = Counter(u["primitive"] for u in r["inventory"])
    print(f"inventory: {len(r['inventory'])} classical public-key uses " + ", ".join(f"{k}={v}" for k, v in c.most_common()))
    print(f"pin sets: {len(r['pins'])} ({sum(1 for p in r['pins'] if p['verdict']=='breaks')} breaks, {sum(1 for p in r['pins'] if p['verdict']=='review')} review, {sum(1 for p in r['pins'] if p['verdict']=='partial')} partial); kex lists blocking ML-KEM: {len(r['kex'])}")
    return 1 if (a.fail_on and (any(p["verdict"] == "breaks" for p in r["pins"]) or r["kex"])) else 0


def sarif(r):
    results = []
    for p in r["pins"]:
        if p["verdict"] in ("breaks", "review", "partial"):
            results.append({"ruleId": "pin-p256-ca/" + p["verdict"], "level": "error" if p["verdict"] == "breaks" else "warning",
                            "message": {"text": p["reason"]},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": p["path"]}, "region": {"startLine": p["start"], "endLine": p["end"]}}}]})
    for k in r["kex"]:
        results.append({"ruleId": "kex/" + k["rule"], "level": "warning", "message": {"text": f"Group list {k['groups']} disables hybrid ML-KEM; {k['fix']} ({k['requires']})"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": k["path"]}, "region": {"startLine": k["line"]}}}]})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "pqcutover", "version": __version__}}, "results": results}]}


def cmd_fix(a):
    root = a.path
    changed = []
    if a.kex:
        for f in sorted({k.path for k in kex.scan_path(root)}):
            fp = os.path.join(root, f) if os.path.isdir(root) else f
            t = open(fp).read()
            nt, n = fix.fix_kex_file(f, t, root=root if os.path.isdir(root) else None, assume_openssl35=a.assume_openssl35)
            if n:
                open(fp, "w").write(nt)
                changed.append({"file": f, "kind": "kex", "changes": n})
    if a.pins:
        for ps in pins.scan_path(root):
            if ps.verdict not in ("breaks",) and not (a.include_review and ps.verdict == "review"):
                continue
            fp = os.path.join(root, ps.path) if os.path.isdir(root) else ps.path
            t = open(fp).read()
            # rescan this file to get fresh line numbers after previous edits
            for ps2 in pins.scan_text(ps.path, t):
                if ps2.start == ps.start or ps2.pins[0].value == ps.pins[0].value:
                    nt, added = fix.fix_pinset(t, ps2)
                    if added:
                        open(fp, "w").write(nt)
                        after = [s.verdict for s in pins.scan_text(ps.path, nt) if s.pins[0].line >= ps2.start - 1]
                        changed.append({"file": ps.path, "kind": "pins", "added": added, "verdict_after": after[:1]})
                    break
    if a.agility:
        from .agility import golang
        if os.path.exists(os.path.join(root, "go.mod")):
            changed.append({"kind": "agility-go", **golang.install(root)})
    # verification: re-scan
    rest = _scan(root)
    print(json.dumps({"changed": changed, "remaining_kex": len(rest["kex"]), "remaining_breaks": sum(1 for p in rest["pins"] if p["verdict"] == "breaks")}, indent=1))


def cmd_chain(a):
    from . import chain
    host, _, port = a.host.partition(":")
    r = chain.analyse(chain.fetch_chain(host, int(port or 443)))
    print(json.dumps(r, indent=1))


def cmd_lookup(a):
    v = a.value.replace("sha256/", "")
    e = cadb.lookup_b64(v) if len(v) == 44 else cadb.lookup_hex(v)[1]
    print(json.dumps(cadb.describe(e) if e else None, indent=1))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pqcutover", description=__doc__)
    ap.add_argument("--version", action="version", version=__version__)
    sp = ap.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("scan"); s.add_argument("path"); s.add_argument("--json"); s.add_argument("--cbom"); s.add_argument("--sarif"); s.add_argument("--fail-on", action="store_true"); s.set_defaults(f=cmd_scan)
    f = sp.add_parser("fix"); f.add_argument("path"); f.add_argument("--kex", action="store_true"); f.add_argument("--pins", action="store_true"); f.add_argument("--include-review", action="store_true"); f.add_argument("--assume-openssl35", action="store_true", help="also edit OpenSSL-based configs (nginx/apache/haproxy/node/java); only if the runtime is OpenSSL >= 3.5 / JDK 27"); f.add_argument("--agility", action="store_true", help="move hardcoded group lists into a policy file (Go)"); f.set_defaults(f=cmd_fix)
    c = sp.add_parser("chain"); c.add_argument("host"); c.set_defaults(f=cmd_chain)
    l = sp.add_parser("lookup", help="identify a pin (base64 or hex SPKI SHA-256)"); l.add_argument("value"); l.set_defaults(f=cmd_lookup)
    a = ap.parse_args(argv)
    return a.f(a) or 0


if __name__ == "__main__":
    sys.exit(main())

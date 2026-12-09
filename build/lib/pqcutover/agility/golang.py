"""Install the Go crypto-policy layer and point hardcoded CurvePreferences at it."""
import json, os, re, shutil, subprocess
from .. import kex

TMPL = os.path.join(os.path.dirname(__file__), "go")
GO_NAMES = {"tls.X25519MLKEM768": "X25519MLKEM768", "tls.SecP256r1MLKEM768": "SecP256r1MLKEM768", "tls.SecP384r1MLKEM1024": "SecP384r1MLKEM1024",
            "tls.X25519": "X25519", "tls.CurveP256": "P-256", "tls.CurveP384": "P-384", "tls.CurveP521": "P-521"}
PAT = re.compile(r"(CurvePreferences\s*[:=]\s*)\[\]tls\.CurveID\s*\{(?P<g>[^}]*)\}", re.S)


def module_path(root):
    for ln in open(os.path.join(root, "go.mod")):
        if ln.startswith("module "):
            return ln.split()[1].strip()
    raise ValueError("no module line in go.mod")


def parse_groups(g):
    out = []
    for tok in re.findall(r"tls\.\w+", g):
        if tok not in GO_NAMES:
            return None  # something we don't understand: leave the code alone
        out.append(GO_NAMES[tok])
    return out


def add_import(text, imp):
    if f'"{imp}"' in text:
        return text
    m = re.search(r"^import \(\n", text, re.M)
    if m:
        return text[:m.end()] + f'\t"{imp}"\n' + text[m.end():]
    m = re.search(r'^import (\"[^\"]+\")\n', text, re.M)
    if m:
        return text[:m.start()] + f'import (\n\t{m.group(1)}\n\t"{imp}"\n)\n' + text[m.end():]
    m = re.search(r"^package \w+\n", text, re.M)
    return text[:m.end()] + f'\nimport "{imp}"\n' + text[m.end():]


def install(root, add_hybrid=True, pkg_dir="internal/cryptopolicy"):
    from ..fix import go_version_ok
    if not go_version_ok(root, "go.mod"):
        return {"edits": [], "profiles": {}, "skipped": "go.mod declares go < 1.24"}
    mod = module_path(root)
    profiles, edits = {}, []
    for f in sorted({k.path for k in kex.scan_path(root) if k.rule == "go-curvepreferences"} |
                    {os.path.relpath(os.path.join(dp, fn), root) for dp, _, fns in os.walk(root) if "/vendor" not in dp and "/.git" not in dp
                     for fn in fns if fn.endswith(".go") and not fn.endswith("_test.go") and PAT.search(open(os.path.join(dp, fn), errors="replace").read())}):
        if f.endswith("_test.go") or f.startswith(pkg_dir):
            continue
        fp = os.path.join(root, f)
        t = open(fp).read()
        n = 0

        def sub(m):
            nonlocal n
            groups = parse_groups(m.group("g"))
            if not groups:
                return m.group(0)
            if add_hybrid and not any("MLKEM" in g for g in groups):
                groups = ["X25519MLKEM768"] + groups
            key = json.dumps(groups)
            name = next((k for k, v in profiles.items() if json.dumps(v) == key), None)
            if not name:
                name = "default" if not profiles else f"profile{len(profiles) + 1}"
                profiles[name] = groups
            n += 1
            return f'{m.group(1)}cryptopolicy.TLSCurves("{name}")'
        nt = PAT.sub(sub, t)
        if n:
            nt = add_import(nt, f"{mod}/{pkg_dir}")
            open(fp, "w").write(nt)
            edits.append({"file": f, "sites": n})
    if not edits:
        return {"edits": [], "profiles": {}}
    d = os.path.join(root, pkg_dir)
    os.makedirs(d, exist_ok=True)
    for fn in os.listdir(TMPL):
        if fn.endswith(".tmpl"):
            shutil.copy(os.path.join(TMPL, fn), os.path.join(d, fn[:-5]))
    json.dump({"version": 1, "tls": {k: {"groups": v} for k, v in profiles.items()}}, open(os.path.join(d, "policy.json"), "w"), indent=2)
    open(os.path.join(d, "policy.json"), "a").write("\n")
    subprocess.run(["gofmt", "-w"] + [os.path.join(root, e["file"]) for e in edits], check=False)
    return {"edits": edits, "profiles": profiles, "package": f"{mod}/{pkg_dir}"}

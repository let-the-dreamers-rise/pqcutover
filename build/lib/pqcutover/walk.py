import os

SKIP_DIRS = {".git", "node_modules", ".hg", ".svn", "__pycache__", ".venv", "venv", "dist", "build", ".gradle", ".idea", "Pods", "target"}
MAX_BYTES = 2_000_000
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tgz", ".jar", ".class", ".so", ".dylib", ".dll", ".exe", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".mp3", ".wasm", ".a", ".o", ".bin", ".der", ".p12", ".pfx", ".keystore", ".jks", ".bks"}


def iter_text_files(root, include_vendor=False):
    if os.path.isfile(root):
        yield root
        return
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS and (include_vendor or d not in ("vendor", "third_party", "third-party", "external"))]
        for fn in fns:
            p = os.path.join(dp, fn)
            if os.path.splitext(fn)[1].lower() in BINARY_EXT or os.path.islink(p):
                continue
            try:
                if os.path.getsize(p) > MAX_BYTES:
                    continue
            except OSError:
                continue
            yield p


def read_text(path):
    try:
        with open(path, "rb") as fh:
            b = fh.read()
    except OSError:
        return None
    if b"\x00" in b[:8192]:
        return None
    return b.decode("utf-8", errors="replace")

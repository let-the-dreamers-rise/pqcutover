# pqcutover

Find the hardcoded classical crypto that will **break** or **block** the post-quantum cutover, fix it with a tested change, and move the choice into a policy file. The next upgrade is then a config edit.

## Why now

- **15 March 2027.** Chrome stops trusting CA keys on ECDSA P-256, root or intermediate ([Google, 3 Dec 2026](https://blog.google/security/keeping-https-connections-safe-in-chrome/)).
- **Google Trust Services** is revoking its P-256 intermediates (WE1 and others) and has paused ECDSA issuance ([GTS](https://developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults)).
- **What breaks.** Servers have to change chains. Every app, SDK or backend that *pinned* a P-256 CA key then fails hard. A shipped mobile binary cannot be patched after the fact.

## What it does

| Command | What it does |
|---|---|
| `pqcutover scan PATH [--sarif f] [--cbom f] [--fail-on]` | Pins and embedded certificates are resolved against 2,446 public CA keys (CCADB plus the Chrome Root Store). Each pin set gets a verdict: `breaks` / `review` / `partial` / `ok`. The scan also finds TLS group lists that switch off hybrid ML-KEM (Go, nginx, Apache, HAProxy, OpenSSL, Node, Java, Traefik, Caddy, Envoy) and inventories RSA/ECDSA/ECDH/EdDSA use into a CycloneDX 1.6 CBOM. |
| `pqcutover fix PATH --pins` | Adds the CA operator's non-P-256 root pins in the file's own syntax (Kotlin, Swift, XML, JSON, TypeScript, Go, Rust). Comments are kept truthful, then the file is re-scanned to prove the verdict changed. |
| `pqcutover fix PATH --kex` | Prepends the hybrid group. NIST-only lists stay NIST (`SecP256r1MLKEM768` / `SecP384r1MLKEM1024` on Go 1.26 or later). The fix is applied only when `go.mod` declares a Go version that supports it. OpenSSL-based configs are changed only with `--assume-openssl35`, because older OpenSSL rejects unknown group names. |
| `pqcutover fix PATH --agility` | (Go) Moves hardcoded `CurvePreferences` into `internal/cryptopolicy/policy.json` (overridable with `CRYPTO_POLICY_FILE`). It also adds a test that does real handshakes per profile and fails CI on an invalid policy. |
| `pqcutover lookup sha256/…` | Says which CA key a pin is. |
| `pqcutover chain host:443` | Fetches a live chain and flags P-256 CA keys. |

GitHub Action: `uses: <owner>/pqcutover@main`. It uploads SARIF and fails CI on `breaks` and on group lists that block ML-KEM.

## Evidence

- [docs/RESULTS.md](docs/RESULTS.md): a GitHub-wide search over all 398 P-256 CA keys, hand-checked findings, prepared fixes, and runs on 5 real Go repos.
- [docs/PRIOR-ART.md](docs/PRIOR-ART.md): what Keytate, Factory, IBM, Q.security and the chain checkers do, and what they don't.
- [docs/AI-BASELINE.md](docs/AI-BASELINE.md): a blind test showing what a general model finds without pqcutover.

## Install and test

```
pip install .
pytest -q
bash tests/e2e_agility.sh   # needs Go >= 1.26
```

To refresh the CA database: fetch the CCADB CSVs and the Chrome `root_store.certs` file, then run `python tools/build_cadb.py SRC pqcutover/data/cadb.json`.

Apache-2.0.

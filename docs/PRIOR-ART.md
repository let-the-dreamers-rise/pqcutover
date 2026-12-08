# Prior-art check (8 Dec 2026)

**Question:** does a tool already do what pqcutover does? pqcutover:

1. resolves every hardcoded pin in a codebase against the full public CA key set,
2. flags pin sets that will stop matching once servers leave P-256 CAs, and
3. writes the backup-pin fix in the file's own syntax.

It also covers the key-exchange fix and the policy-file agility layer. Each source below was read on 8 Dec 2026. Star counts are as of that day.

## Automated PQ migration (code changes or PRs)

| Tool | What it does | Overlap with pqcutover |
|---|---|---|
| **Keytate** (keytate.com), "Keytate Fix" | Public site grades domains and ranks the Tranco top 1,000. Its site says "fix your code" is "coming soon". GitHub search found 55 PRs titled "Keytate Fix: Turn on hybrid post-quantum key exchange (ML-KEM-768)", all opened on 6 Dec 2026 against repos under the `keytate` account, which look like forks. Each PR prepends X25519MLKEM768 to a hardcoded group list, checks the runtime first, runs gofmt and re-scans. The PRs call themselves "Drop-in fix … nothing to migrate". | **Direct overlap on key exchange.** pqcutover's kex module does the same job, so we do not claim it as new. |
| **Factory `migrate-post-quantum`** (github.com/Factory-AI/migrate-post-quantum, MIT, 3 stars; blog 3 Dec 2026) | An agent skill (SKILL.md plus Node scripts). It audits code, writes a CycloneDX CBOM and opens PRs that keep the old algorithm alongside the new one. It reports 82% recall with the skill versus 67% without, on Keycloak, Gitea and Ghost. Its README says its scanner "misses algorithms chosen by library defaults". Key rotation and vendor contact are left as human tasks. | Overlaps on inventory and PRs. It has no pin analysis, no CA key database, and no agility layer. |
| **IBM Quantum Safe** suite (31 Oct 2026) | Explorer scans source and writes a CBOM. Remediator and Proxy mediate TLS "without immediate application refactoring". Nothing we read says it changes code. | Discovery overlaps. Its agility comes from a network proxy, not from a policy file in the codebase. |
| **Q.security** ($11.5M seed, 23 Nov 2026, led by Castle Island) | A remediation platform built on "AI-guided runbooks, ticketing, and automation". | Same market, enterprise workflow. Nothing public says it writes code fixes. |
| **pqc-migrator** (mplusm, Apache-2.0, 0 stars) | Inventory, CBOM and SARIF output. Its fixes are "playbooks" and optional drafts written by a language model. | Inventory only. |
| QRAMM tools, CBOMkit / sonar-cryptography (PQCA/IBM) | Discovery and CBOM. | Inventory only. |

## Chrome P-256 CA distrust tools

| Tool | Scope |
|---|---|
| `lichen-pqc` (uy2010cctv, 6 Dec 2026) | Audits a live chain. Its config rule `LPQC-CFG-GTS-R4-PIN` matches the text "gts root r4", "gtsr4" or a `preferred-chain` near "we1/we2/r4" in ACME, Kubernetes and Caddy configs. **We read `config_audit.rs` and it does not hash-resolve SPKI pins, evaluate pin sets, or edit code.** |
| `curvefall`, `p256check`, `p256scan`, `liatrio-labs/pqc-check`, `quantum-readiness-inspector-extension`, `modularciso p256_chain_check.py`, ctlogs.dev, Hurst's analysis | Endpoint or CT census: will this site's chain break? |
| `pinscan` (Yinkoshield) | Measures whether a running mobile app actually pins, using dynamic network tests. It does not judge whether the pins survive a CA change. |
| CSA research note; Hive Security post | Both warn that "pinned intermediates or roots in mobile apps and API clients" will break and say to "identify every application … that pins". **Neither names a tool that does this in code.** |

## What is new in pqcutover, and what is not

**New, with the evidence above:**
- Turning every 44-character base64, 64-character hex or colon-hex hash, and every embedded PEM, into a CA identity. It uses 2,446 public CA keys from CCADB plus the Chrome Root Store, which avoids false positives from random base64.
- Judging the whole pin set rather than single pins: `breaks`, `review`, `partial` or `ok`. The judgment includes the CA operators' published plans. GTS is revoking all its P-256 intermediates and has paused ECDSA issuance, so a pin set of WE1 plus R4 still breaks.
- A fix that clones the existing pin line, in Kotlin, XML, JSON, TypeScript or Go, to add the operator's non-P-256 roots. A re-scan then proves the verdict changed.
- The Go policy layer, `internal/cryptopolicy`, with a real handshake test. Swapping the policy file moved the negotiated group from X25519MLKEM768 to SecP384r1MLKEM1024 with no code change.

**Not new, built for completeness:**
- Prepending ML-KEM to TLS group lists (Keytate and many individual PRs do this).
- Inventory and CBOM (Factory, IBM, CBOMkit, pqc-migrator).

## Answer to "couldn't they just use AI?"

Factory's own write-up says its skill-guided agent missed 18% of reference items. It also says the scanner misses choices made by library defaults. A language model cannot tell that `kIdp6NNEd8wsugYyyIYFsi1ylMCED3hZbSR8ZFsa/A4=` is the SPKI of Google's WE1 intermediate, or that GTS has paused ECDSA issuance. That takes a CA key database and the operators' published plans, which is what pqcutover ships. A blind baseline test is in `docs/AI-BASELINE.md`.

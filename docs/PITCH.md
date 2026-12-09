# pqcutover: one page

## The problem, with a date on it
On 3 Dec 2026, Google said Chrome will stop trusting CA keys on ECDSA P-256 from **15 March 2027**. Google Trust Services, which issues about 65% of the affected certificates, is revoking its P-256 intermediates and has paused ECDSA issuance. Every affected server has to change its certificate chain within weeks.

Discovery tools tell you which *servers* are affected. Nobody tells you which *clients* break when those servers switch. Mobile apps, SDKs and payment backends that pinned a P-256 CA key will hard-fail, and a shipped app binary cannot be patched afterwards.

## What I built (working, open source)
pqcutover is a deterministic engine that finds hardcoded classical crypto, fixes it with a change it then re-checks, and leaves a policy layer behind.

1. **Pin resolver.** Every base64 or hex hash and every embedded certificate is matched against 2,446 public CA keys from CCADB and the Chrome Root Store. Each pin set gets a verdict that accounts for the CA operators' published plans.
2. **Fixer.** It adds the right backup pins in the file's own syntax. It also adds hybrid ML-KEM to hardcoded TLS group lists, keeping NIST-only lists on NIST curves. Each fix is re-scanned, and for Go it is compiled.
3. **Agility layer (Go).** Hardcoded curve lists move into a policy file. In real handshakes, changing that file moved a service from X25519MLKEM768 to SecP384r1MLKEM1024 with zero code changes, and an invalid policy fails CI.

## Proof (measured 8–9 Dec)
- I searched GitHub for all 398 P-256 CA keys and found 759 pin hits in 385 repos.
- **57 pin sets in 47 repos pin exactly WE1 plus GTS Root R4**, usually labelled "R4 = backup". GTS's near-term chains are RSA under R1, so that backup is on the wrong side of the switch. (Caveat: if GTS later issues from new P-384 intermediates under R4, R4 pins validate again; the break is the RSA/R1 period, which is the default now.)
- I hand-checked all 25 `breaks` verdicts in production code: 22 are real.
- Fixes are ready for Brave's bat-go (the Uphold payments client pins only WE1, and Brave has hotfixed that pin at least six times since 2020), BitPay's wallet app, and a 124-star HIBP client. The bat-go fix includes a test.
- I ran the key-exchange fixer on 5 real Go repos (dex, storj, decred, roadrunner, gatewayd); 4 compiled cleanly and 1 was not re-checked.

## Why this isn't "just use AI"
I gave a general model the bat-go file blind. It spotted the fragile pin but said the break "has no fixed date". It did not know about the Chrome or GTS schedule, and it suggested *disabling* ML-KEM. The work is in finding the file among millions and knowing each CA operator's schedule. A prompt does not replace that.

## Competition, stated plainly
- **Keytate** is opening hybrid ML-KEM PRs, about 55 since 6 Dec, so far against forks under its own account.
- **Factory** ships an agent skill that audits code and opens PRs.
- **IBM, Q.security ($11.5M seed) and SandboxAQ** sell discovery plus workflow.
- Key-exchange PRs are already a commodity: about 485 open on GitHub.
- The gaps are clients that break on CA changes, and leaving a policy layer behind instead of a one-off PR.

## Business model
- **Free tier:** a GitHub Action that uploads SARIF and fails CI on a pin set that `breaks`. This is the wedge before 15 March.
- **Paid tier:** a GitHub App priced per org. It runs continuous scans across every repo, the APK/IPA, and the live endpoints. It opens the fix PRs and owns the policy layer. Buyers are mobile, fintech and platform-security teams. That is B2B SaaS with a forcing date: Chrome on 15 Mar 2027, Windows on 23 Feb 2027, then the CNSA 2.0 and NIST 2030/2035 deadlines.

## Next 8 weeks
1. Get the first fixes merged upstream.
2. Scan app binaries (APK/IPA) for pins, since most production pins never reach GitHub.
3. Extend the policy layer to Java, Node and Python, and to signatures (ML-DSA with dual-verify windows).
4. Run a free GitHub Action for orgs before 15 March.

## Who
Ashwin Goyal, ML engineer at FlyRank AI. Merged security and protocol fixes in x402, bitcoin/bips, Tether WDK, Sourcify, KyberSwap and Filecoin FilOz.

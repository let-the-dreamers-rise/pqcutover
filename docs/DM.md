# DM to Chris Saum (@christophersaum), replying to his "3 things I'm looking to invest in" post, #3

Who he is, from public profiles: Investment/Operating Partner at Active Capital (Austin), which writes pre-seed and seed B2B SaaS checks of about $750K. Listed portfolio includes Living Security, ProsperOps, Finmark and Founderpath. Sources: signal.nfx.com/investors/christopher-saum and mercury.com/investor-database/chris-saum. The X handle comes from both profiles; check it matches the account that posted before sending.

---

Hi Chris, I'm building your #3.

You flagged Chrome's P-256 cutoff. There's a failure under it nobody scans for: apps that *pin* a P-256 CA key. Google's CA is retiring WE1 and moving to RSA chains, so those apps hard-fail, and a shipped app binary can't be patched.

pqcutover is a deterministic engine (open source, CI green):
- resolves every pin in a codebase against all 2,446 public CA keys
- writes the fix in the file's own syntax and re-checks it
- moves hardcoded TLS groups into a policy file. Changing one line in it moved a Go service to ML-KEM-1024 with zero code changes.

I scanned GitHub for all 398 P-256 CA keys. 47 repos pin WE1 + GTS Root R4 as their "backup", and R4 is on the wrong side of the switch. PRs are open on Brave's payments backend (github.com/brave-intl/bat-go/pull/3250), BitPay's wallet (github.com/bitpay/bitpay-app/pull/2576) and Password-Monitor (github.com/StellarSand/Password-Monitor/pull/4).

Product: a GitHub App that sells per org.

Repo and one-pager: github.com/let-the-dreamers-rise/pqcutover (docs/PITCH.md). Worth 15 minutes?

— Ashwin

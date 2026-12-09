# pqcutover: market research and company angle (9 Dec 2026)

Every claim has a source link. "Inference" marks my own reasoning.

## 0. Update 10 Dec: the news that changes the picture

- **2 Dec 2026, ONCD + NSA + CISA joint statement:** US "SI companies" (frontier AI labs) disclosed discoveries that "impact the security of some cryptography currently in use". The agencies say this is not an immediate, widespread threat, but ask industry to "expeditiously upgrade" ([whitehouse.gov](https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf)).
- **Same day:** Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle back that guidance and urge migration "as soon as possible" ([anthropic.com](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography)).
- **The next day:** Chrome announced the P-256 CA distrust, and GTS switched default issuance to RSA/R1.
- **Reported, not verified by me:**
  - NSA told national-security-system owners to "immediately accelerate".
  - Cloudflare pulled its full-PQ target from 2029 to end of 2027 ([postquantum.com](https://postquantum.com/security-pqc/nsa-post-quantum-advisory/), [keytos](https://www.keytos.io/blog/pki/chrome-p256-distrust-post-quantum/)).

What this means (inference): "why now" is no longer "a quantum computer around 2030". It is now "the algorithms may move again with little notice". That makes the crypto-agility layer (change algorithms by config) the core of the product, not a bonus.

Other facts from your two research reports (research/02, research/05):
- **M-26-15 App. A §5** says algorithm choice "must be specified in external configuration files, not compiled into the application binary". That is word for word what pqcutover's policy layer does.
- **PCI DSS 4.0.1 Req. 12.3.3** (in force since 31 Mar 2025) requires an up-to-date cipher-suite/protocol inventory, reviewed yearly. It is the only private-sector crypto-inventory rule that is already in force and audited. Every card-handling fintech already has an auditor asking for it, which makes it recurring revenue.
- **CNSA 2.0:** all new national-security acquisitions must be compliant from 1 Jan 2027. Lead demos with P-384 + ML-KEM-1024 (SecP384r1MLKEM1024), not X25519MLKEM768.
- **Market sizing:** analyst estimates disagree. MarketsandMarkets puts PQC at $0.6B in 2026, growing to $3.8B by 2031. Federal civilian migration alone is ~$7.1B over 2025-2035 (ONCD).
- **Pricing:** comparable dev-security tools charge $19-50 per developer per month, with enterprise medians of $35-70k/yr. Bots that only open PRs get compared to $0 (Dependabot, Renovate), so the money is in inventory, policy and audit evidence. Proposed:
  - Free for public repos.
  - Team $400/mo flat per org.
  - Business $1,200/mo.
  - Enterprise from $24k/yr.
  - One-off "pin emergency fix" at $2,500 until March.
- **Investor question to prepare for:** we searched 398 P-256 CA hashes, but Chrome counts ~333 P-256 CA certs. The difference is cross-certs plus CAs that are expired or not trusted by Chrome. Have that answer ready.

## 1. Why now

Three clocks are running at the same time.

1. **Chrome, 15 Mar 2027 (97 days away).** Chrome stops trusting P-256 CA keys. About 25% of the TLS certificates Chrome trusts chain through one. GTS WE1 accounts for about 65% of those ([CSA note, 5 Dec 2026](https://labs.cloudsecurityalliance.org/research/csa-research-note-chrome-p256-ca-distrust-pki-dependency-202/), [Google](https://blog.google/security/keeping-https-connections-safe-in-chrome/)).
   - Servers renew automatically, but the CSA note says apps that pin an intermediate "will reject the new chain even after the server renews".
   - The same note recommends finding every app that pins, but names **no tool that finds pins in source code**. That is exactly what pqcutover does today.
   - About 3.36M certificates from P-256 CAs will still be valid after 15 Mar, 98.5% of them from Amazon ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-chrome-p256-ca-distrust-pki-dependency-202/)).
2. **US federal mandate.** EO 14412 and OMB M-26-15 (24 Jun 2026) set these requirements ([M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf), [CSA on IR 8547](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/)):
   - Inventory in 2026-27, "use automation when feasible", feeding a central CBOM.
   - All systems "cryptographically agile" by 2030.
   - Federal high-value systems on PQC key exchange by 31 Dec 2030 and PQC signatures by 31 Dec 2031.
   - Other dates in the pipeline: a FAR rule for contractors is expected around 19 Dec 2026, and CISA's CBOM minimum elements around 19 Mar 2027.
3. **NIST IR 8547 final (27 Oct 2026).** RSA/ECC signatures are deprecated after 2030 and disallowed after 2035. Vendors are expected to publish PQC roadmaps (same CSA source).

The phrase "cryptographically agile" in M-26-15 is word for word what Chris's tweet asked for: "leave a layer so future upgrades are config changes".

## 2. Who is already funded, and what they actually do

| Company | Money | What it does | Does it fix code? |
|---|---|---|---|
| SandboxAQ (AQtive Guard) | $450M+ | Enterprise crypto inventory and planning | No, reports |
| QIZ Security | $36M total: $17M seed (Bessemer, Jul 2026) + Series A (Team8, 7 Dec 2026) | "Cryptographic posture management": discover, prioritise, AI recommends fixes, humans approve. 25+ enterprises, FedRAMP Moderate | Recommends only ([unite.ai](https://unite.ai/qiz-security-raises-series-a-to-scale-ai-cryptographic-posture-management), [BVP](https://www.bvp.com/news/backing-qiz-security-cryptographic-posture-management-for-the-post-quantum-era)) |
| Q.security | $11.5M seed (Castle Island, Coinbase Ventures, NY Life, Nov 2026) | Discovery, then runbooks, tickets and automation | Unclear; not described as code PRs ([SiliconANGLE](https://siliconangle.com/2026/11/23/post-quantum-cryptography-startup-q-security-launches-with-11-5m-in-funding/)) |
| QuSecure | $28M Series A | Network-layer PQC deployment | No |
| Keytate | n/a | Free public domain checker | "Code fixes coming soon" ([keytate.com](https://keytate.com)) |
| ANKATech | pre-seed | Policy switching between PQ algorithms | Library, not migration |

Full deal list: [newmarketpitch](https://newmarketpitch.com/blogs/news/post-quantum-cryptography-list-deals).

**What this shows.** Investors have put real money in. Bessemer's thesis is that crypto is "the next Wiz/Axonius surface", which makes it a recognised category.

**The gap (inference).** Every funded player sells top-down to a CISO: find, prioritise, file tickets. None of them writes, tests and merges the code change. The last mile still lands on engineers.

This mirrors cloud security, where both layers became large companies:
- Wiz (posture) told you what was wrong.
- Snyk and Dependabot (developer fix PRs) fixed it.

## 3. Company angle: "Dependabot for cryptography"

A GitHub/GitLab App that does three things:
- Keeps a live crypto inventory (CBOM) of every repo.
- Opens tested, mergeable PRs when crypto is about to break or falls out of policy.
- Installs a policy layer, so the next algorithm change is a config edit.

- **Wedge (now to Mar 2027).** The P-256 pin cliff. The deadline is hard, the failure is a total outage, nobody else automates it, and pqcutover already finds and fixes it. Proof so far:
  - 22 real broken pin sets on GitHub.
  - 47 repos whose only backup (GTS Root R4) misses the RSA/R1 chains GTS issues now. If GTS later issues from new P-384 intermediates under R4, those pins would work again, so the risk is the gap until then.
  - PRs open at Brave and BitPay.
- **Expansion (2027-2030).**
  - CBOM exports that match CISA's minimum elements, for federal contractors under the FAR rule.
  - ML-KEM key-exchange PRs.
  - Agility layer across Go, Java, Node and Python.
  - Then signatures (JWT, code signing, SSH) for the 2031 deadline.
- **Partner, don't fight.** QIZ, Q.security and SandboxAQ produce findings and tickets. We can be the engine that turns their tickets into merged PRs (inference: a natural integration and a possible acquirer).
- **Why not "just ask an AI".** We tested this blind (docs/AI-BASELINE.md): the model saw the WE1 pin but missed the date and suggested disabling ML-KEM. The moat is three things a model doesn't have: the resolved database of 2,446 CA keys, each CA's migration plan, and verified fixes that compile and pass tests.

## 4. Risks (honest)

1. **The deadline slips or Chrome softens.** The wedge shrinks, but the federal and NIST clocks remain.
2. **One-time revenue.** The pin fix is a one-off. A subscription needs continuous monitoring, the CBOM and policy enforcement.
3. **GitHub bundles it into Dependabot or CodeQL.** Move fast, go multi-platform, and own the CA-plan data.
4. **Enterprise buyers want a team, SOC 2 and FedRAMP.** Start with developer-led companies (fintech, wallets, mobile, SaaS), not agencies.
5. **Solo founder.** Investors will ask about a co-founder.

## 5. First customers (no money needed)

- **The exposed list we already have.** 385 repos in total, including the 22 broken pin sets and the 47 wrong-backup repos. Open a free PR or a private note with evidence, then offer a scan of their other repos. That is how Snyk and Dependabot grew.
- **Mobile, fintech and crypto wallets.** They pin the most, their shipped builds can't be patched, and their investors (Castle Island, Coinbase Ventures) already fund PQ.
- **A free "March 15 exposure report" GitHub Action** that posts a findings comment. It pulls people in, and the paid org app adds PRs, monitoring and the CBOM.
- **Where to post the evidence.** The Chrome/CSA posts and mozilla dev-security-policy threads, where people are discussing this right now. Post data there, not a pitch.

## 6. What to build next (2-3 days, in this order)

1. Org-wide mode: scan every repo of a GitHub org and produce one exposure report plus the CBOM.
2. A GitHub App/Action that opens the fix PRs automatically, with tests run in CI.
3. A CBOM mapped to the elements CISA is expected to require.
4. Live endpoint check: which of an org's hosts are served from WE1 or Amazon P-256 chains, from CT logs.

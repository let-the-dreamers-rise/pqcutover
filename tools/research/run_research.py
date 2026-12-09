"""Deep market research for pqcutover, run on your own Anthropic API credits.

Runs 8 research briefs in parallel on claude-opus-5-5 with web search + web fetch,
writes one markdown file per brief to the output folder.

Usage: python run_research.py <output_dir>
Credentials: ANTHROPIC_API_KEY, or `ant auth login`.
"""
import sys, os, pathlib, datetime, concurrent.futures as cf
import anthropic

MODEL = "claude-opus-5-5"
OUT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "pq-research")
OUT.mkdir(parents=True, exist_ok=True)

CONTEXT = """
CONTEXT (what already exists, all verifiable at github.com/let-the-dreamers-rise/pqcutover):
- pqcutover: open-source tool. Resolves every pinned TLS key hash in a codebase against all 2,446
  public CA keys (CCADB + Chrome Root Store), flags pins that break when Chrome distrusts P-256 CA
  keys (15 Mar 2027) and Google Trust Services retires its P-256 intermediates (WE1) and moves to RSA
  under GTS Root R1. Writes the fix in the file's own syntax. Also finds hardcoded TLS key-exchange
  settings (Go, nginx, OpenSSL, Java, Node, Python...) and rewrites them to hybrid ML-KEM, and adds a
  "crypto policy" config layer so later algorithm changes are a config edit (demo: Go service moved
  from X25519MLKEM768 to SecP384r1MLKEM1024 by editing one JSON line). Outputs CycloneDX 1.6 CBOM and SARIF.
- Measured: searched GitHub for all 398 P-256 CA key hashes: 759 hits in 385 repos; 22 real
  production pin sets that break; 47 repos pin WE1 + GTS Root R4 (R4 is the wrong backup).
- Upstream PRs open (not merged yet): brave-intl/bat-go #3250, bitpay/bitpay-app #2576,
  StellarSand/Password-Monitor #4.
- Known prior art: Keytate (ML-KEM fix PRs), Factory-AI migrate-post-quantum, IBM Quantum Safe,
  Q.security ($11.5M seed, Castle Island, Nov 2026), SandboxAQ AQtive Guard, lichen-pqc, many chain checkers.
- Target investor: Chris Saum, Active Capital (Austin), pre-seed/seed B2B SaaS, ~$750K checks.
  He tweeted wanting to invest in: "automated post-quantum migration: find hardcoded legacy
  encryption across repos, APIs, certs, open tested migration PRs, leave a layer so future upgrades
  are config changes."
- Founder: solo technical founder in India, no money for paid tools, strong open-source track record
  (merged PRs in bitcoin/bips, x402, Tether WDK, Sourcify, KyberSwap).
"""

RULES = """
RULES: Today is {today}. Search the web hard (many searches, fetch primary sources). Every factual
claim needs a source URL inline. Separate VERIFIED facts from your INFERENCES. Give exact numbers
and dates. No hype, no filler. If something is unknown, say so. End with a 'Sources' list.
Output a single markdown report.
"""

BRIEFS = {
"01-competitors": """Map EVERY company and open-source project selling or building cryptographic
discovery, inventory, CBOM, or post-quantum migration automation (code, certificates, network,
cloud KMS, HSM, CI). For each: what exactly it ships today (not marketing), who buys it, pricing if
public, funding (amount, date, investors), team size, and whether it opens code-level fix PRs or only
reports. Include at least: SandboxAQ AQtive Guard, Keyfactor (incl. InfoSec Global acquisition),
CyberArk/Venafi, IBM Quantum Safe (Explorer/Remediator), QuSecure, PQShield, Q.security, Keytate,
Factory-AI, Quantum Xchange, Qrypt, Entrust, DigiCert, AppViewX, Sectigo, Thales, Tychon, ISARA,
CryptoNext, Post-Quantum (UK), QryptoCyber, Cryptomathic, Garantir, SafeLogic, and any 2025-2026
seed-stage entrants. Then: which segment is crowded, which is empty. Specifically: does anyone ship
automated, tested, mergeable PRs across a customer's repos? Does anyone handle certificate pinning?""",

"02-buyers-and-deadlines": """Who actually pays for PQC migration in 2026-2027, why, and how much?
Cover: OMB M-23-02 and M-26-15 (exact requirements, dates, inventory/automation language), NIST IR
8547 final (exact 2030/2035 dates), NSA CNSA 2.0 vendor dates, EU coordinated PQC roadmap (2026
inventory, 2030 high-risk), UK NCSC timeline, PCI DSS 4.0 12.3.3 crypto inventory, financial
regulators (Fed, OCC, MAS, ECB/DORA), FedRAMP. Then the Chrome/Microsoft P-256 CA distrust (Chrome
15 Mar 2027, Windows 23 Feb 2027) and GTS WE1 retirement: who is affected and how loudly. Estimate
market size with sources (Gartner/IDC/etc). Which buyer segment has budget NOW and short sales cycles
(e.g. fintech, crypto/wallet companies, SaaS selling to US federal, mobile app companies)?""",

"03-gaps-and-wedge": """Given the context, find the technical problems in PQ migration that are
still NOT automated by anyone. Look at: GitHub issues and discussions in large projects (Go, OpenSSL,
Node, Envoy, Kubernetes, gRPC, Java, Android, iOS, Cloudflare, AWS SDKs) about ML-KEM rollout pain,
middlebox breakage from large ClientHellos, certificate pinning breakage, HSM/KMS key migration,
JWT/JWS signing keys, SSH host keys, code signing, firmware, mobile apps that cannot be patched,
crypto-agility. Find real incidents (outages caused by CA changes, pin breakage, e.g. Let's Encrypt
chain changes, GTS changes, Apple/Google pin incidents) with dates. Conclude: what is the sharpest
startup wedge that (a) a solo technical founder can build in weeks, (b) has urgent deadline-driven
demand, (c) is hard for 'just ask an AI' to replace, (d) expands into a big company. Rank 3 options.""",

"04-investor-fit": """Research Chris Saum and Active Capital (Austin, TX): thesis, check size,
stage, portfolio (especially security companies like Living Security), what founders they back,
geography (do they fund non-US founders? India?), any public writing, podcasts, tweets about
what they want. Also find his recent X/Twitter post about 3 things he wants to invest in. Then list
10 other pre-seed/seed investors who explicitly invest in post-quantum or developer-security tooling
and back solo or non-US founders (with links). For each, what proof they'd want to see.""",

"05-pricing-gtm": """How do comparable developer-security products price and sell? Snyk, Socket,
Semgrep, Endor Labs, Aikido, GitGuardian, Renovate/Mend, Dependabot, Chainguard, Cycode, Arnica:
free tiers, per-developer vs per-repo vs per-org pricing, how they got first 10 customers, open-source
-led growth. Then propose pricing and a GTM for a 'PQ migration GitHub App that opens tested fix PRs'.
Include a realistic path to first $10k MRR and the first 20 target design-partner companies
(prefer fintech, crypto wallets, mobile apps, US-federal SaaS) with why each is exposed.""",

"06-exposure-targets": """Find real companies likely to break when Google Trust Services retires
P-256 intermediates (WE1) and Chrome distrusts P-256 CAs on 15 Mar 2027: companies that publicly pin
certificates in mobile apps or SDKs (search GitHub code, docs, and blog posts for 'certificate
pinning' with GTS / Google Trust Services / WE1 / 'GTS Root R4'), payment SDKs, wallet apps, banking
apps, IoT firmware with baked-in roots. For each give evidence links. Also: what did Google, Cloudflare,
Let's Encrypt and Microsoft publish in Nov-Dec 2026 about this change, and what are developers saying
(GitHub issues, HN, Reddit) since the 3 Dec 2026 Chrome post?""",
"07-why-now-and-why-it-wins": """Make the strongest honest case for WHY NOW for an automated PQ
migration startup (Dec 2026), and the strongest case AGAINST. Cover: Q-day estimates and recent
progress (Google/IBM/Quantinuum roadmaps, resource estimates for breaking RSA-2048/P-256 published
2025-2026), harvest-now-decrypt-later, regulation clocks, Chrome/Windows P-256 distrust, ML-KEM going
default in browsers/Go/OpenSSL/Java, AI coding agents making automated PRs credible. Then study how
analogous 'forced migration' startups succeeded or died: Y2K remediation vendors, Venafi (cert
lifecycle), Let's Encrypt/ACME era, Log4Shell responders, SHA-1 deprecation, Python 2->3, Snyk,
Dependabot (acquired by GitHub), Renovate (Mend), Socket, Chainguard. What made winners win? What
killed the losers (e.g. deadline slips, one-time revenue, incumbents bundling it free)? Conclude with
the 5 biggest risks for this startup and how to de-risk each.""",

"08-reaching-customers": """Exactly how does a solo founder with no money reach the right first
customers for this? Find: who inside a company owns PQ migration (titles: CISO, head of PKI, platform
security, crypto engineering), where they hang out (communities, Slack/Discord groups, conferences
like RSA, PQShield/NIST workshops, PKI Consortium PQC conference, IETF lists, r/netsec), who posts
about PQC on LinkedIn/X. How did Snyk, Socket, Semgrep, Aikido, Keytate and Q.security get first
customers (cite founder interviews/posts)? Concrete playbook: open-source-led growth via fix PRs to
exposed repos, 'you will break on 15 Mar 2027' outbound with evidence, free scanner reports, GitHub
Marketplace listing, partnerships (CAs like GTS/Sectigo, cloud marketplaces, MSSPs). Give a week-by-week
90-day plan and 10 example outreach messages (short, human, not salesy).""",
}

client = anthropic.Anthropic(max_retries=2, timeout=1800.0)
# HARD COST CAP. Opus 5.5: $4/M in, $20/M out, cache read $0.20/M, web search $10/1000.
BUDGET_USD = float(os.environ.get("PQ_BUDGET_USD", "5"))
SPENT = 0.0
def cost(u):
    c = (u.input_tokens*4 + u.output_tokens*20 + (getattr(u,"cache_creation_input_tokens",0) or 0)*5
         + (getattr(u,"cache_read_input_tokens",0) or 0)*0.2) / 1e6
    stu = getattr(u, "server_tool_use", None)
    if stu: c += (getattr(stu, "web_search_requests", 0) or 0) * 0.01
    return c
TOOLS = [
    {"type": "web_search_20260318", "name": "web_search", "max_uses": 8},
    {"type": "web_fetch_20260318", "name": "web_fetch", "max_uses": 5},
]

def run(name, brief):
    today = datetime.date.today().isoformat()
    messages = [{"role": "user", "content": CONTEXT + "\nTASK:\n" + brief + "\n" + RULES.format(today=today)}]
    container = None
    global SPENT
    for attempt in range(3):
        if SPENT >= BUDGET_USD:
            raise RuntimeError(f"budget cap ${BUDGET_USD} reached")
        kwargs = dict(model=MODEL, max_tokens=12000, tools=TOOLS, messages=messages,
                      output_config={"effort": "high"},
                      betas=["server-side-fallback-2026-07-01"], fallbacks="default")
        if container:
            kwargs["container"] = container
        with client.beta.messages.stream(**kwargs) as s:
            resp = s.get_final_message()
        SPENT += cost(resp.usage)
        print(f"  {name}: spent so far ${SPENT:.2f} of ${BUDGET_USD}", flush=True)
        if getattr(resp, "container", None):
            container = resp.container.id
        if resp.stop_reason == "pause_turn":
            messages.append({"role": "assistant", "content": resp.content})
            continue
        break
    if resp.stop_reason == "refusal":
        text = f"REFUSED: {resp.stop_details}"
    else:
        # collect all text across paused turns + final
        parts = []
        for m in messages[1:]:
            for b in m["content"]:
                if getattr(b, "type", "") == "text":
                    parts.append(b.text)
        parts += [b.text for b in resp.content if b.type == "text"]
        text = "\n".join(parts)
    (OUT / f"{name}.md").write_text(f"# {name}\n\n_model {MODEL}, {today}, stop={resp.stop_reason}_\n\n" + text, encoding="utf-8")
    u = resp.usage
    return f"{name}: done ({resp.stop_reason}), last-call tokens in={u.input_tokens} out={u.output_tokens}"

if __name__ == "__main__":
    print(f"Running (one at a time) {len(BRIEFS)} research briefs on {MODEL}. Hard cap ${BUDGET_USD}. Output: {OUT.resolve()}")
    only = sys.argv[2:]  # optional: run only named briefs
    for n, b in BRIEFS.items():  # one at a time, never parallel
        if only and n not in only:
            continue
        if SPENT >= BUDGET_USD:
            print(f"STOP: budget ${BUDGET_USD} reached"); break
        try:
            print(run(n, b), flush=True)
        except Exception as e:
            print(f"{n}: FAILED {type(e).__name__}: {e}", flush=True)
    print("All done. Tell Claude in the thread: research done.")

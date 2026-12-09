# DM to Chris Saum (@christophersaum), replying to his "3 things I'm looking to invest in" post, #3

Who he is, from public profiles: Investment/Operating Partner at Active Capital (Austin), which writes pre-seed and seed B2B SaaS checks of about $750K. Listed portfolio includes Living Security, ProsperOps, Finmark and Founderpath. Sources: signal.nfx.com/investors/christopher-saum and mercury.com/investor-database/chris-saum. The X handle comes from both profiles; check it matches the account that posted before sending.

---

hey Chris, your #3 is what i'm building

dec 2 changed this market. NSA, CISA and the white house said AI labs found weaknesses in crypto we use today, and Amazon, Google, Apple, Microsoft, OpenAI and Anthropic all told everyone to migrate asap. a day later chrome said it stops trusting P-256 CAs on march 15. crypto used to change once a decade. now it can break with a few weeks notice, and every company has it hardcoded everywhere

i'm building the layer that makes that a config change. it finds every piece of crypto across a company's repos, certs and endpoints, opens tested PRs that fix it, and moves algorithm choices into one policy file so the next break is a one line edit, not a 2 year project. the US federal PQC memo literally requires that (algorithms "in external configuration files, not compiled into the binary")

it already works on real code. i scanned all of github for the chrome cutoff: 385 repos pin the affected CA keys, 22 production apps will just stop connecting. fixes are already open on brave's payments backend and bitpay's wallet:
github.com/brave-intl/bat-go/pull/3250
github.com/bitpay/bitpay-app/pull/2576

the bigger play is the model. every fix we ship comes with a machine check (it compiles, tests pass, the TLS handshake actually negotiates the new algorithm, the pin resolves against every public CA key). that's a verifier, which means every migration becomes training data and a reward signal. over time that trains a specialist crypto-migration agent that gets better with every PR merged. AI just showed it can break crypto, so the thing that fixes crypto at the speed AI breaks it has to be AI too, and the data to train it doesn't exist yet. we're building it

the funded players (QIZ just raised $36M, Q.security $11.5M) find problems and file tickets. nobody ships the fix. i want to be the company that actually migrates the world's code, starting with the march 15 cliff, then ML-KEM, then signatures before the 2030 deadlines

open source: github.com/let-the-dreamers-rise/pqcutover

raising a small pre-seed. would love 15 min

Ashwin

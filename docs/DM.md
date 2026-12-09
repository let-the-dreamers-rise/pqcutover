# DM to Chris Saum (@christophersaum), replying to his "3 things I'm looking to invest in" post, #3

Who he is, from public profiles: Investment/Operating Partner at Active Capital (Austin), which writes pre-seed and seed B2B SaaS checks of about $750K. Listed portfolio includes Living Security, ProsperOps, Finmark and Founderpath. Sources: signal.nfx.com/investors/christopher-saum and mercury.com/investor-database/chris-saum. The X handle comes from both profiles; check it matches the account that posted before sending.

---

hey Chris, saw your post. working on #3

one thing i found while digging into the chrome P-256 change: a bunch of apps pin Google's WE1 intermediate. Google is retiring WE1 and moving to RSA, so those apps just stop connecting, and mobile builds already out there can't be fixed

so i wrote a scanner that checks every pinned key in a repo against all 2,446 public CA keys and writes the fix. ran it on all of github: 47 repos pin WE1 with GTS Root R4 as backup, and R4 won't help them either

opened PRs on a few, brave's payments backend and bitpay's wallet:
github.com/brave-intl/bat-go/pull/3250
github.com/bitpay/bitpay-app/pull/2576

it also pulls hardcoded TLS settings out into a config file, so moving to stronger post quantum crypto later is a one line change

code is open: github.com/let-the-dreamers-rise/pqcutover

would love 15 min if this is close to what you meant

Ashwin

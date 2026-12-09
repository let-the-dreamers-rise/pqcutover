# DM to Chris Saum (@christophersaum), replying to his "3 things I'm looking to invest in" post, #3

Who he is, from public profiles: Investment/Operating Partner at Active Capital (Austin), which writes pre-seed and seed B2B SaaS checks of about $750K. Listed portfolio includes Living Security, ProsperOps, Finmark and Founderpath. Sources: signal.nfx.com/investors/christopher-saum and mercury.com/investor-database/chris-saum. The X handle comes from both profiles; check it matches the account that posted before sending.

---

hey Chris, saw your post. i'm building a company around #3

the hook: chrome stops trusting P-256 CA keys in march, and Google is retiring its WE1 intermediate. any app that pins WE1 just stops connecting, and mobile builds already in people's phones can't be fixed. most teams have no idea they're exposed

i scanned all of github for it. 47 repos pin WE1 with only GTS Root R4 as backup, which doesn't cover the RSA chains GTS is issuing now, including brave's payments backend and bitpay's wallet. i've already opened the fixes:
github.com/brave-intl/bat-go/pull/3250
github.com/bitpay/bitpay-app/pull/2576

the product finds this across a company's repos, opens the fix PRs, and moves their crypto settings into one config file so the next migration is a config change, not a rewrite. free scanner to get in the door, paid per org for continuous monitoring and auto PRs. the march deadline is the wedge, the ongoing PQ migration is the business

working version is live: github.com/let-the-dreamers-rise/pqcutover

raising a small pre-seed. would love 15 min if this is the kind of thing you meant

Ashwin

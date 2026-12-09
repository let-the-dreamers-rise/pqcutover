`api.pwnedpasswords.com` is pinned to two keys only:
- GTS **WE1**, an ECDSA P-256 intermediate
- GTS Root R4

Two changes were announced on 3 Dec 2026 that affect these pins:
- Chrome stops trusting P-256 CA keys from 15 March 2027 ([Google](https://blog.google/security/keeping-https-connections-safe-in-chrome/)).
- Google Trust Services is revoking its P-256 intermediates and has paused ECDSA issuance, so its near-term chains are **RSA under GTS Root R1** ([GTS](https://developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults)).

R4 is not in an R1 chain. When HIBP's Cloudflare certificate is reissued, neither pin will match and every check will fail with `SSLPeerUnverifiedException`. CT logs already list WE1 and WR1 certificates for this host, both issued 2026-11-04. WR1 is an RSA intermediate under R1.

This PR adds one pin to `pwnedPassCerts`: GTS Root R1 (`hxqRlPTu…a63Gc=`, RSA-4096). The existing pins stay. OkHttp matches pins against the cleaned chain, trust anchor included, so this pin matches any GTS RSA chain.

**Testing:** I re-ran the pin analysis on the changed file. Its verdict changed from "breaks after the GTS switch" to "has a pin in the next chain". I could not run an Android build here. The change is one string added to an existing array.

Found with [pqcutover](https://github.com/let-the-dreamers-rise/pqcutover).

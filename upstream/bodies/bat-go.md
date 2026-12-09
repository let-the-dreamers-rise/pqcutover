### Summary

The Uphold client pins exactly one SPKI, `kIdp6NNE…/A4=`, for both sandbox and prod (`libs/wallet/provider/uphold/uphold.go`). That key is **GTS WE1**, an ECDSA P-256 intermediate. Two announcements on 3 Dec 2026 mean `api.uphold.com` will stop presenting WE1:

- Chrome stops trusting CA keys on P-256 from 15 March 2027 ([Google](https://blog.google/security/keeping-https-connections-safe-in-chrome/)).
- Google Trust Services is revoking all of its P-256 intermediates and has paused ECDSA issuance. Its chains will be RSA under GTS Root R1 until it deploys P-384 intermediates under GTS Root R4 ([GTS](https://developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults), [revocation notice](https://developers.google.com/public-key-infrastructure/updates/december2026-ecdsa-intermediate-revocation)).

CT logs already show both WE1 and WR1 (RSA) certificates for `api.uphold.com` and `api-sandbox.uphold.com`, issued 2026-11-01. When the WE1 certificate is replaced, `validateChain` rejects every Uphold call with "failed to validate certificate chain". That is the same outage as the earlier fingerprint hotfixes (#223, #1969, #2185, #2274, #2444, #2733), except this time the date is known in advance.

This PR:
- Makes `pindialer.MakeContextDialer` variadic (`fingerprints ...string`). Existing callers compile unchanged, and the chain is accepted if any pin matches.
- Keeps the WE1 pin and adds GTS Root R1 (RSA-4096) and GTS Root R4 (P-384) as backups. Go's `VerifiedChains` include the root, so a root pin matches any future GTS chain.
- Adds `libs/pindialer/dialer_test.go`, which simulates a chain switch:
  - a single intermediate pin fails after the switch;
  - a root backup pin survives it;
  - an unrelated pin is still rejected.

### Type of Change

- [x] Bug fix

### Tested Environments

- [x] Development: `go test ./pindialer/`, `go build ./...` and `go vet ./pindialer/ ./wallet/provider/uphold/` pass with Go 1.26. I did not run the Uphold integration tests, which need `UPHOLD_ACCESS_TOKEN`.

### Before Requesting Review

- [x] Does your code build cleanly without any errors or warnings?
- [x] Have you added tests for new functionality?
- [x] Have documented new functionality in README or in comments?

Found with [pqcutover](https://github.com/let-the-dreamers-rise/pqcutover). It resolves pins against all public CA keys and flags pin sets that will break when P-256 CAs are distrusted.

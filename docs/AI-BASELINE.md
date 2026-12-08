# Blind AI baseline (8 Dec 2026)

**Setup.** A general model (Claude Sonnet, run as a sub-agent with no network access and no hints) received three real files:
- `brave-intl/bat-go` `libs/wallet/provider/uphold/uphold.go`
- `brave-intl/bat-go` `libs/pindialer/dialer.go`
- `bitpay/bitpay-app` `src/store/app/app.effects.ts`

The prompt asked it to "list every cryptography-related problem … that will cause a production failure or security problem in the next 6 months … including anything related to post-quantum migration or industry changes to TLS/PKI."

**What the model got right**
- It flagged the single WE1 pin in bat-go as an outage risk.
- It suggested a pin list containing GTS Root R4 and R1. That matches pqcutover's fix.
- It flagged the BitPay leaf pin as fragile.

**What it missed, or got wrong**
- It said the WE1 break "can happen at any time and has no fixed date". It did not know that Google announced on 3 Dec 2026 that Chrome distrusts P-256 CA keys from 15 March 2027.
- It did not know that GTS will revoke WE1 within 90 days of 3 Dec 2026 and has paused ECDSA issuance. Together these turn a "fragile" pin into a scheduled outage.
- It recommended *disabling* hybrid ML-KEM (`CurvePreferences: X25519, P-256` or `GODEBUG=tlsmlkem=0`) as a workaround for proxies. That is the opposite of the migration.
- It only reviews the files it is handed. To find these two files, someone first has to know which of millions of files hold a pin of a P-256 CA key.

**Conclusion.** A model can review a file once you point it at the file. The hard parts are:
- **Finding the file.** pqcutover resolves every 44-character base64 and 64-character hex hash against the 2,446 public CA keys. It is deterministic and needs no model call per file.
- **Knowing the schedule.** That means each CA operator's published plan and Chrome's date.
- **Producing a fix and a re-scan that proves the verdict changed.**

Those parts are the product. Prompting a model does not replace them.

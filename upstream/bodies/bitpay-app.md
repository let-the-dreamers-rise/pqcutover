`bitpay.com` and all of its subdomains are pinned to `BITPAY_LEAF` and `GOOGLE_WE1` (`src/store/app/app.effects.ts`). WE1 is the ECDSA **P-256** intermediate of Google Trust Services (GTS). Two changes were announced on 3 Dec 2026:

- **Chrome:** it stops trusting P-256 CA keys from 15 March 2027 ([Google](https://blog.google/security/keeping-https-connections-safe-in-chrome/)).
- **GTS:** it is revoking its P-256 intermediates and has paused ECDSA issuance. Its next chains are RSA under **GTS Root R1**, and later P-384 under **GTS Root R4** ([GTS](https://developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults)).

**Why this matters now**
- After that switch, the WE1 pin no longer matches. Installed app versions keep working only if the renewed certificate reuses the exact same leaf key.
- Pins in store builds can't be changed after release, so the backups need to ship before the switch.

**What this PR changes**
- It adds the SPKI pins for GTS Root R1 and GTS Root R4 next to the existing two. Nothing else changes.
- `react-native-ssl-public-key-pinning` (TrustKit on iOS, OkHttp on Android) matches pins against the whole chain, including the root. Either backup therefore matches a GTS chain after the switch.

SPKI hashes, taken from the CCADB and Chrome Root Store certificates:
- GTS Root R1 (RSA-4096): `hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=`
- GTS Root R4 (ECDSA P-384): `mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=`

**Testing:** I did not build the app locally. The change is two string constants plus the array that uses them.

Found with [pqcutover](https://github.com/let-the-dreamers-rise/pqcutover).

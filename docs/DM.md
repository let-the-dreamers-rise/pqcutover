# DM draft (for the investor's thread on #3, automated PQ migration)

Hi! Your #3 is the one I'm building.

Chrome's P-256 CA cutoff (15 March) has a failure nobody is scanning for: apps that *pinned* a P-256 CA key. When GTS swaps its chains, those apps hard-fail, and a shipped app can't be patched.

I built pqcutover, a deterministic engine that:
- resolves every pin in a codebase against all 2,446 public CA keys,
- writes the fix in the file's own syntax and re-checks it,
- moves hardcoded TLS groups into a policy file. Swapping that file moved a Go service to ML-KEM-1024 with zero code changes.

I searched GitHub for all 398 P-256 CA keys. 47 repos pin WE1 plus GTS Root R4 as their "backup", which is on the wrong side of the GTS switch. Fixes are ready for Brave's payments backend, BitPay's wallet and others.

One-pager plus code: <repo link>. 15 minutes this week?

— Ashwin

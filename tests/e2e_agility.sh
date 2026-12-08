#!/bin/bash
# Build a tiny Go module with a hardcoded classical-only CurvePreferences, run
# `pqcutover fix --agility`, then prove with real handshakes that:
#  1. the default policy negotiates X25519MLKEM768,
#  2. swapping the policy file (no code change) negotiates SecP384r1MLKEM1024,
#  3. an invalid policy fails the test suite.
set -euo pipefail
d=$(mktemp -d); mkdir -p $d/server
printf 'module example.com/demo\n\ngo 1.26\n' > $d/go.mod
cat > $d/server/server.go <<'GO'
package server

import "crypto/tls"

func Config() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
	}
}
GO
python -m pqcutover fix $d --agility
grep -q 'cryptopolicy.TLSCurves("default")' $d/server/server.go
cd $d && go vet ./... && go build ./...
go test -count=1 -v ./internal/cryptopolicy | tee /tmp/a.txt; grep -q "negotiated X25519MLKEM768" /tmp/a.txt
echo '{"version":1,"tls":{"default":{"groups":["SecP384r1MLKEM1024","P-384"]}}}' > $d/cnsa2.json
CRYPTO_POLICY_FILE=$d/cnsa2.json go test -count=1 -v ./internal/cryptopolicy | tee /tmp/b.txt; grep -q "negotiated SecP384r1MLKEM1024" /tmp/b.txt
echo '{"version":1,"tls":{"default":{"groups":["NotAGroup"]}}}' > $d/bad.json
if CRYPTO_POLICY_FILE=$d/bad.json go test -count=1 ./internal/cryptopolicy >/dev/null 2>&1; then echo "invalid policy was accepted"; exit 1; fi
echo "agility e2e OK"

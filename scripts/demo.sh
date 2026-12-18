#!/usr/bin/env bash
# End-to-end demo of pqc-migrate. Every step runs against real things:
# real source repositories, real public TLS/SSH servers, real handshakes.
#
#   scripts/demo.sh [path-to-a-real-repo]      (default: a fresh shallow clone of pyjwt)
#
# Needs: Go 1.24+ (1.26+ for ML-DSA), git, network access. OpenSSL 3.5 optional.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${OUT:-out/demo}
mkdir -p "$OUT" bin
step() { printf '\n\033[1;36m━━ %s ━━\033[0m\n' "$*"; }

step "1/7  Build the three tools"
go build -o bin/ ./cmd/...
ls bin

step "2/7  Run the test suite (KEMs, scanner corpus, protocol attacks, reports, benchmarks)"
go test ./... 2>&1 | grep -v 'no test files'

step "3/7  Scanner accuracy on the labelled test corpus (examples/vulnerable-app)"
go test ./internal/scan -run TestCorpusPrecisionRecall -v 2>&1 | grep -E 'precision|PASS|FAIL' | head -3

step "4/7  Scan a real open-source repository"
REPO=${1:-}
if [ -z "$REPO" ]; then
  REPO="$OUT/pyjwt"
  [ -d "$REPO" ] || git clone -q --depth 1 https://github.com/jpadilla/pyjwt "$REPO"
fi
./bin/pqscan scan "$REPO" --top 8 --out "$OUT/repo" --format html,md,json,sarif

step "5/7  Scan real public TLS and SSH endpoints"
./bin/pqscan scan --tls cloudflare.com,www.google.com,github.com --ssh github.com:22 --top 6 \
  --out "$OUT/endpoints" --format html,md,json,sarif

step "6/7  Hybrid X25519+ML-KEM-768 channel with an ML-DSA-65 server identity"
./bin/pqhs keygen --sig ml-dsa-65 --out "$OUT/server"
./bin/pqhs server --listen 127.0.0.1:9443 --key "$OUT/server.key" --kem X25519MLKEM768,X25519 &
SRV=$!
trap 'kill $SRV 2>/dev/null || true' EXIT
sleep 1
echo "--- client that prefers the hybrid:"
./bin/pqhs client --connect 127.0.0.1:9443 --pin "$OUT/server.pub" --require-pq --msg "harvest this, quantum adversary"
echo "--- client that only offers X25519 but demands post-quantum (must be refused):"
./bin/pqhs client --connect 127.0.0.1:9443 --pin "$OUT/server.pub" --kem X25519 --require-pq || echo "refused as expected"
kill $SRV 2>/dev/null || true

step "7/7  Benchmark: classical vs hybrid vs full-PQ TLS, plus real internet servers"
./bin/pqbench -n 100 -suite tls,kem,openssl -remote cloudflare.com,www.google.com -n-remote 10 -out "$OUT/bench"

printf '\n\033[1;32mDone.\033[0m Open %s/repo.html and %s/endpoints.html for the migration reports.\n' "$OUT" "$OUT"

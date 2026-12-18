# Labelled test corpus (not real-world data)

This directory is **hand-written test code**. It exists only to measure the
scanner's precision and recall, and it is clearly separated from the real-world
evaluation in [`results/eval`](../../results/eval).

Every line that should produce a finding carries an `EXPECT: <rule-id>` marker.
`go test ./internal/scan -run TestCorpusPrecisionRecall -v` compares the
scanner's output with those markers. It fails on any missed finding and on any
finding with no marker.

The certificates and public keys in `certs/` and `ssh/` were generated with
OpenSSL 3.5.3 and `ssh-keygen` (RSA-2048 root CA, ECDSA P-256 server cert,
ML-DSA-65 cert, ML-KEM-768 public key, Ed25519 key). **No private keys are
committed.** Nothing in this directory is built or deployed.

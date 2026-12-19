<div align="center">

# pqc-migrate

**Find every quantum-vulnerable key in your stack, then prove the post-quantum replacement works.**

A post-quantum cryptography migration toolkit in pure Go: a crypto-inventory scanner for code, certificates, TLS and SSH;
a hybrid X25519 + ML-KEM-768 secure channel; and a benchmark that measures what the migration really costs.

![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)
![FIPS 203](https://img.shields.io/badge/FIPS%20203-ML--KEM-6f42c1)
![FIPS 204](https://img.shields.io/badge/FIPS%20204-ML--DSA-6f42c1)
![deps](https://img.shields.io/badge/dependencies-0-success)
![tests](https://img.shields.io/badge/tests-passing-success)
![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-blue)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

</div>

<div align="center">

### ▶ Demo video

<a href="https://github.com/Funkevi/pqc-migrate/raw/main/docs/demo.mp4"><img src="docs/demo.gif" alt="pqc-migrate demo: build, tests, real repo scan, live TLS/SSH scan, hybrid ML-KEM channel, benchmarks, reports" width="100%"></a>

<sub>A real, unedited run of <code>scripts/demo.sh</code> (recorded 2026-12-19). Idle waits are shortened and the clock in the corner shows real time.
<b><a href="https://github.com/Funkevi/pqc-migrate/raw/main/docs/demo.mp4">Full-quality MP4 (1280×720, 86 s)</a></b></sub>

</div>

> **Every number in this README comes from a real run.** The repositories are real open-source projects. The TLS and SSH
> servers are real public servers. The handshakes are real handshakes, done on the author's machine on 18 Dec 2026.
> Raw outputs are committed in [`results/`](results). The only hand-written input is the labelled accuracy corpus in
> [`examples/vulnerable-app`](examples/vulnerable-app), and it is used only to measure precision and recall.

---

## Contents

- [Why](#why)
- [What it does](#what-it-does)
- [Proof: results from real data](#proof-results-from-real-data)
  - [1. Real open-source repositories](#1-real-open-source-repositories)
  - [2. Real internet endpoints](#2-real-internet-endpoints)
  - [3. Handshake cost: classical vs hybrid vs full PQ](#3-handshake-cost-classical-vs-hybrid-vs-full-pq)
  - [4. Classical vs hybrid against real servers](#4-classical-vs-hybrid-against-real-servers)
  - [5. Interoperability with OpenSSL 3.5](#5-interoperability-with-openssl-35)
  - [6. Scanner accuracy and security tests](#6-scanner-accuracy-and-security-tests)
- [What is new here](#what-is-new-here)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [End-to-end demo](#end-to-end-demo)
- [The scanner (`pqscan`)](#the-scanner-pqscan)
- [The hybrid channel (`pqhs`)](#the-hybrid-channel-pqhs)
- [Crypto-agility](#crypto-agility)
- [The benchmark (`pqbench`)](#the-benchmark-pqbench)
- [Limitations](#limitations)
- [Standards](#standards)

---

## Why

RSA, ECDH, ECDSA, Ed25519 and X25519 all fall to Shor's algorithm. Key exchange is the urgent part. An attacker who
records TLS or SSH traffic today can decrypt it once a large quantum computer exists ("harvest now, decrypt later").
NIST IR 8547 deprecates these algorithms in 2030 and disallows them in 2035. FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA)
are the replacements.

Migration starts with an inventory, so **pqc-migrate** answers three questions:

1. **Where is quantum-vulnerable crypto?** In source code, config, certificates, keys, live TLS servers and live SSH servers.
2. **What should be migrated first?** Findings are ranked into migration waves by real risk, key exchange first.
3. **What does the fix cost?** Real handshakes measure bytes, TCP segments, round trips and latency for each option.

## What it does

| Tool | What it does |
|---|---|
| **`pqscan`** | Crypto inventory scanner. It has 98 Semgrep-style YAML rules for 14 languages and config formats, plus Go AST analysis with import-alias resolution. It parses X.509, PEM, DER and OpenSSH keys, including ML-DSA, ML-KEM, SLH-DSA and LMS. It probes TLS servers (PQ groups, downgrade, static-RSA key transport, chain) and SSH servers (KEXINIT). Reports come out as **HTML dashboard, Markdown, JSON or SARIF**. |
| **`pqhs`** | A 1-RTT authenticated key exchange: hybrid **X25519 + ML-KEM-768** KEM, server identity signed with **ML-DSA-44/65/87** (or Ed25519/ECDSA for comparison), HKDF key schedule, AES-256-GCM records, HelloRetry, key pinning and downgrade protection. |
| **`pqbench`** | Benchmarks Go `crypto/tls` handshakes with classical, hybrid and full-PQ (ML-DSA certificate chain) configurations, the `pqhs` protocol, raw KEM costs, **real public servers**, and **interop with OpenSSL 3.5**. |

Built on the Go standard library only (`crypto/mlkem`, `crypto/mldsa`, `crypto/tls`, `crypto/hkdf`, `crypto/sha3`). There
are no third-party dependencies. An optional [liboqs](https://github.com/open-quantum-safe/liboqs) back end
(`-tags liboqs`) registers further KEMs such as HQC through the same interface.

---

## Proof: results from real data

### 1. Real open-source repositories

Six well-known projects were shallow-cloned and scanned as text. They were never built or run.

| Repository | Files | Lines | Findings | code / cert / key | In tests & test vectors | **Production source findings** | Hybrid-context | Top algorithms |
|---|---:|---:|---:|---|---:|---:|---:|---|
| [paramiko/paramiko](https://github.com/paramiko/paramiko) | 192 | 32,052 | 69 | 36 / 0 / 33 | 57 | **12** | 3 | Ed25519 22, ECDSA 17, RSA 15, EC 7 |
| [jpadilla/pyjwt](https://github.com/jpadilla/pyjwt) | 91 | 13,224 | 53 | 38 / 1 / 14 | 43 | **10** | 0 | ECDSA 22, RSA 20, Ed25519 10, EC 1 |
| [auth0/node-jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) | 84 | 6,206 | 60 | 42 / 3 / 15 | 60 | **0** | 0 | RSA 39, ECDSA 15, EC 4, DSA 2 |
| [smallstep/certificates](https://github.com/smallstep/certificates) | 558 | 154,728 | 280 | 126 / 88 / 66 | 209 | **13** | 0 | ECDSA 177, RSA 85, Ed25519 14, DSA 2 |
| [golang/crypto](https://github.com/golang/crypto) | 373 | 126,960 | 140 | 108 / 1 / 31 | 94 | **45** | 8 | ECDSA 42, X25519 27, Ed25519 27, RSA 18 |
| [pyca/cryptography](https://github.com/pyca/cryptography) | 2,131 | 652,860 | 1,288 | 483 / 544 / 261 | 1,282 | **5** | 81 | RSA 710, EC 163, ECDSA 100, Ed25519 95 |
| **Total** | **3,429** | **986,030** | **1,890** | | **1,745** | **85** | **92** | |

- **85 quantum-vulnerable uses in production source code.** All 85 were reviewed by hand. Each is a real call to,
  or configuration of, a quantum-vulnerable algorithm, for example:
  - paramiko's `kex_ecdh_nist.py` ECDH and `kex_curve25519.py` X25519;
  - golang/crypto's SSH ECDH and the `acme/autocert` RSA-2048 and P-256 key generation;
  - smallstep's `"alg": "ES256"` provisioner configs.
  
  **No false positives were found in this set.**
- **Test code is separated, not hidden.** 1,745 findings sit in tests, fixtures and published test vectors (pyca's
  `vectors/`, NIST PKITS). They are capped at Low severity so they don't swamp the report. `--skip-tests` drops them.
- **Hybrid awareness.** 92 findings are classical primitives in a file that also implements a post-quantum scheme.
  Examples are the X25519 half of paramiko's `kex_mlkem.py`, the Ed25519 half of golang/crypto's `ssh/mldsa.go`, and
  the composite `ssh-mldsa44-ed25519` keys in pyca. They are kept, but tagged *"confirm this is the classical half of a
  hybrid"* and set to Info, so a scanner doesn't flag the migration itself as the problem.

Full reports: [`results/eval/`](results/eval) (HTML, Markdown and JSON per repository).

![HTML report for smallstep/certificates](docs/img/report-repo.png)

### 2. Real internet endpoints

```bash
pqscan scan --tls cloudflare.com,www.google.com,github.com,www.amazon.com,www.microsoft.com,www.wikipedia.org,www.apple.com \
            --ssh github.com:22,gitlab.com:22,bitbucket.org:22
```

| Endpoint | Negotiated | PQ groups accepted | Accepts TLS 1.2 | Static RSA key transport | Certificate chain |
|---|---|---|---|---|---|
| cloudflare.com | **X25519MLKEM768** | X25519MLKEM768 | yes | **yes** | ECDSA → ECDSA → ECDSA |
| www.google.com | **X25519MLKEM768** | X25519MLKEM768, MLKEM1024 | yes | no | ECDSA → RSA → RSA |
| www.microsoft.com | **X25519MLKEM768** | X25519MLKEM768 | yes | **yes** | RSA-2048 → RSA-4096 → RSA-4096 |
| www.amazon.com | **X25519MLKEM768** | X25519MLKEM768 | yes | **yes** | RSA-2048 → RSA-2048 → RSA-2048 |
| www.apple.com | **X25519MLKEM768** | X25519MLKEM768 | yes | **yes** | RSA-2048 → RSA-2048 |
| www.wikipedia.org | **X25519MLKEM768** | X25519MLKEM768 | yes | no | ECDSA → ECDSA → ECDSA → ECDSA |
| github.com | X25519 (**classical only**) | none | yes | **yes** | ECDSA → ECDSA → ECDSA |

| SSH server | PQ key exchange offered | Notes |
|---|---|---|
| github.com:22 | mlkem768x25519-sha256, sntrup761x25519-sha512 | still offers `ssh-rsa` host key |
| gitlab.com:22 | mlkem768x25519-sha256 | offers `ssh-mldsa44-ed25519` PQ host key; still offers SHA-1 DH group |
| bitbucket.org:22 | mlkem768x25519-sha256 | still offers `ssh-rsa` and SHA-1 DH group |

What the scan shows:

- **Key exchange is ahead, authentication is not.** Six of seven big TLS sites already negotiate hybrid ML-KEM. Every
  certificate chain is still RSA or ECDSA, and every site still accepts TLS 1.2, which has no PQ groups.
- **github.com's web front end is the exception:** it refuses X25519MLKEM768 over TLS, even though its SSH endpoint
  already prefers ML-KEM.
- "Static RSA key transport" is reported only after the server **actually negotiated** a `TLS_RSA_WITH_*` suite with
  the scanner. Wikipedia and Google refused it.

![Endpoint report](docs/img/report-endpoints.png)

### 3. Handshake cost: classical vs hybrid vs full PQ

Go `crypto/tls`, TLS 1.3, full handshakes without resumption, and a real 3-certificate chain (root → intermediate →
leaf, server sends leaf + intermediate). 300 handshakes per configuration on loopback.
[Raw data](results/bench/bench.md) · [JSON](results/bench/bench.json)

| Configuration | Class | Client → server | Server → client | ClientHello (TCP segs) | Server flight (TCP segs) | p50 |
|---|---|---:|---:|---:|---:|---:|
| X25519 + ECDSA-P256 | classical | 313 B | 1,285 B | 249 B (1) | 1,285 B (1) | 2.03 ms |
| X25519 + RSA-2048 | classical | 313 B | 2,256 B | 249 B (1) | 2,256 B (2) | 4.03 ms |
| **X25519MLKEM768** + ECDSA-P256 | hybrid KEX | 1,497 B | 2,371 B | 1,433 B (**1**) | 2,371 B (2) | 2.51 ms |
| SecP256r1MLKEM768 + ECDSA-P256 | hybrid KEX | 1,530 B | 2,405 B | 1,466 B (**2**) | 2,405 B (2) | 2.53 ms |
| MLKEM1024 + ECDSA-P256 | PQ KEX | 1,849 B | 2,820 B | 1,785 B (2) | 2,820 B (2) | 1.53 ms |
| X25519MLKEM768 + ML-DSA-44 chain | full PQ | 1,497 B | 11,911 B | 1,433 B (1) | 11,911 B (9) | 3.27 ms |
| X25519MLKEM768 + ML-DSA-65 chain | full PQ | 1,497 B | 15,858 B | 1,433 B (1) | 15,858 B (**11**) | 4.51 ms |
| X25519MLKEM768 + ML-DSA-87 chain | full PQ | 1,497 B | 21,092 B | 1,433 B (1) | 21,092 B (**15**) | 4.47 ms |

<p align="center"><img src="docs/img/tls-bytes.svg" alt="TLS handshake bytes" width="49%"> <img src="docs/img/tls-latency.svg" alt="TLS loopback latency" width="49%"></p>

What the measurements show:

- **The hybrid KEX is cheap.** X25519MLKEM768 adds +1,184 B to the ClientHello and +1,086 B to the server flight.
  Those are exactly the ML-KEM-768 encapsulation key and ciphertext. The ClientHello is **1,433 B, which still fits
  in one 1,460 B TCP segment.**
- **SecP256r1MLKEM768 does not fit.** It is 33 B larger, which pushes the ClientHello into a second segment. Some
  middleboxes and load balancers mishandle a split ClientHello. That is a concrete reason to prefer X25519MLKEM768.
- **Post-quantum signatures are the expensive part.** An ML-DSA-65 chain makes the server flight **15.9 kB in 11
  segments**, over the common initial congestion window of 10 segments (≈14.6 kB). On a real network that is an extra
  round trip before the handshake completes. ML-DSA-44 (9 segments) still fits. This is why the migration plan puts
  key exchange in wave 1 and signatures in wave 3.
- Loopback latency on Windows is quantised by the OS timer (≈0.5 ms steps), so treat the byte and segment counts as
  the precise metric. CPU cost per operation is in the KEM chart below.

**Raw KEM operations** (single core, `testing.Benchmark`): ML-KEM-768 keygen / encaps / decaps took
118 / 115 / 82 µs. X25519 took 49 / 96 / 50 µs, and P-384 took 346 / 1,431 / 1,045 µs. The hybrid KEM is cheaper than
classical P-384 ECDH.

<p align="center"><img src="docs/img/kem-cpu.svg" alt="KEM CPU cost" width="70%"></p>

**`pqhs` (this repo's protocol)**, same machine:

| Configuration | C→S | S→C | Round trips |
|---|---:|---:|---:|
| X25519 + Ed25519 | 125 B | 232 B | 1 |
| X25519MLKEM768 + Ed25519 | 1,309 B | 1,320 B | 1 |
| X25519MLKEM768 + ML-DSA-65 | 1,309 B | 6,495 B | 1 |
| ML-KEM-1024 + ML-DSA-87 | 1,661 B | 8,901 B | 1 |
| HelloRetry: client guessed X25519, server insists on X25519MLKEM768 | 1,402 B | 6,501 B | **2** |

`pqhs` sends a raw public key pinned out of band in place of a certificate chain. That is why full-PQ authentication
costs 6.5 kB here against 15.9 kB in X.509 TLS. Most of the full-PQ TLS overhead is the certificate chain.

### 4. Classical vs hybrid against real servers

The same client measured both groups against real servers over the public internet. Handshakes were interleaved
(X25519, hybrid, X25519, hybrid, …), so both saw the same network conditions. Certificates were verified against the
system roots. There were 20 handshakes per group per server.

| Server | TCP connect p50 | X25519 p50 | X25519MLKEM768 p50 | Δ | Bytes X25519 → hybrid | ClientHello |
|---|---:|---:|---:|---:|---|---|
| cloudflare.com | 29.4 ms | 53.5 ms | 44.5 ms | −17% | 3,178 → 5,449 | 252 → 1,436 B |
| www.google.com | 18.7 ms | 59.7 ms | 62.8 ms | +5% | 4,381 → 6,655 | 252 → 1,436 B |
| www.wikipedia.org | 54.6 ms | 81.2 ms | 77.6 ms | −4% | 4,818 → 7,077 | 255 → 1,439 B |
| www.amazon.com | 33.6 ms | 46.7 ms | 45.7 ms | −2% | 5,634 → 7,906 | 252 → 1,436 B |
| www.apple.com | 83.4 ms | 94.3 ms | 182.7 ms | +94% | 5,603 → 7,863 | 251 → 1,435 B |
| github.com | 32.8 ms | 52.3 ms | refused | — | — | — |

<p align="center"><img src="docs/img/internet.svg" alt="Real servers, classical vs hybrid" width="80%"></p>

On four of five servers the hybrid handshake is **within network noise** of classical (−17% … +5%), for about
2.3 kB more per handshake.

**www.apple.com is a real outlier, not noise.** A re-measurement with 100 interleaved handshakes per group gave the
following ([raw data](results/bench-apple-recheck/bench.md)):

| www.apple.com, n = 100 | p50 | p95 | min | Round trips | HelloRetry | Server flight |
|---|---:|---:|---:|---:|---|---:|
| X25519 | 103.7 ms | 255.4 ms | 44.7 ms | 1 | no | 5,272 B (4 segs) |
| X25519MLKEM768 | 178.5 ms | 291.8 ms | 68.0 ms | 1 | no | 6,348 B (5 segs) |

Both handshakes complete in one TLS round trip, with no HelloRetryRequest and a server flight only 1,076 B larger, so
the extra ~75 ms is spent on the server side. That points to the hybrid group being served on a slower path at that
edge, which a client cannot observe directly. In the same re-run, cloudflare.com measured 102.1 ms vs 111.0 ms.

### 5. Interoperability with OpenSSL 3.5

`pqbench -suite openssl` runs real handshakes between this repo's Go code and the `openssl` binary in both directions:

```
OpenSSL interop (OpenSSL 3.5.3 16 Sep 2025)
  ok   Go client → openssl s_server     X25519MLKEM768     negotiated X25519MLKEM768, TLS_AES_128_GCM_SHA256
  ok   openssl s_client → Go server     X25519MLKEM768     Go server negotiated X25519MLKEM768; openssl reports X25519MLKEM768
  ok   Go client → openssl s_server     SecP256r1MLKEM768  negotiated SecP256r1MLKEM768, TLS_AES_128_GCM_SHA256
  ok   openssl s_client → Go server     SecP256r1MLKEM768  Go server negotiated SecP256r1MLKEM768; openssl reports SecP256r1MLKEM768
```

OpenSSL 3.5 ships ML-KEM, ML-DSA and the hybrid TLS groups natively. The oqs-provider is not needed for these groups.

### 6. Scanner accuracy and security tests

**Accuracy corpus.** [`examples/vulnerable-app`](examples/vulnerable-app) is hand-written test code in 8 languages,
plus nginx, Terraform, shell and sshd configs and real OpenSSL-generated certificates. Every expected finding is marked
`EXPECT: <rule>`. Result: `expected=67 found=67 TP=67 FP=0 FN=0 precision=1.000 recall=1.000`. It is a regression
test, not a claim about real-world precision; that comes from §1 above.

**Protocol attack tests** ([`internal/pqhs/pqhs_test.go`](internal/pqhs/pqhs_test.go)):

| Test | Result |
|---|---|
| All 5 signature schemes × all 9 KEMs, encrypted echo | pass |
| Man-in-the-middle strips the PQ schemes from the ClientHello | **detected**: transcript signature fails |
| Client with `RequireQuantumSafe`, server picks X25519 | **refused** with `ErrDowngrade` |
| Server key does not match the pin | **refused** |
| Tampered record ciphertext | **rejected** (AES-GCM) |
| Hybrid KEM with either half tampered | shared secret differs |
| TLS wire sizes of every hybrid KEM match the IANA/IETF encoding | pass |

```
$ go test ./...
ok   pqcmigrate/internal/bench
ok   pqcmigrate/internal/kem
ok   pqcmigrate/internal/pqhs
ok   pqcmigrate/internal/report
ok   pqcmigrate/internal/scan
```

---

## What is new here

1. **One inventory across every layer.** Source code (14 languages and config formats), certificates and keys at
   rest, live TLS and live SSH all feed one finding model, one risk ranking and one report. Most tools cover only one
   of these layers.
2. **Ranked by quantum risk.** Findings are sorted into four waves by what an attacker can do and when:
   - **Wave 1**, key exchange in transit: harvest-now-decrypt-later.
   - **Wave 2**, long-lived keys and certificates valid past 2030.
   - **Wave 3**, signatures and authentication.
   - **Wave 4**, hygiene.

   Severity is driven by usage and lifetime as well as the algorithm. A certificate valid past NIST's 2030 deprecation
   date is High. A TLS server that never negotiates a PQ group is Critical. The readiness score weights key exchange
   ×2 and test code ×0.25.
3. **Hybrid-aware.** The classical half of a hybrid (X25519 next to ML-KEM, Ed25519 inside a composite ML-DSA key) is
   recognised and set to Info, so code that has migrated doesn't come out looking like code that hasn't.
4. **Live probes that verify rather than assume.**
   - It probes each PQ group on its own.
   - It checks whether the server *prefers* classical when offered both.
   - It flags TLS 1.2 fallback.
   - It reports static-RSA key transport only after the server actually negotiated it.
5. **Measures the cost of the fix, not just the problem.**
   - The benchmark counts TCP segments as well as bytes. That surfaces concrete deployment issues: SecP256r1MLKEM768's
     2-segment ClientHello, and ML-DSA-65 chains overflowing a 10-segment initial window.
   - It compares classical and hybrid on real servers, with interleaved samples.
6. **Crypto-agility built in.** KEMs and signature schemes are chosen by name at run time from a registry. A new
   algorithm (a liboqs KEM, X-Wing-style SHA3 combiner) is a registration, not a protocol change. See
   [Crypto-agility](#crypto-agility).
7. **CI-ready.** SARIF 2.1.0 output goes straight into GitHub code scanning. `--fail-on high` gates a pipeline.
   Single static binary with zero dependencies.

---

## Architecture

```mermaid
flowchart LR
    SRC["Source code<br/>14 languages + configs"] --> RULES["98 YAML rules<br/>regex, either, not, named groups"]
    SRC --> AST["Go AST matcher<br/>import aliases, tls.Config checks"]
    CRT["Certificates and keys<br/>PEM, DER, OpenSSH"] --> X509["X.509 and key parser<br/>RSA, EC, Ed25519, ML-DSA, ML-KEM, SLH-DSA, LMS"]
    TLS["Live TLS servers"] --> PROBE["TLS prober<br/>per group, preference, TLS 1.2, RSA kex"]
    SSH["Live SSH servers<br/>and sshd_config"] --> KEX["SSH KEXINIT reader"]
    RULES --> F["Findings"]
    AST --> F
    X509 --> F
    PROBE --> F
    KEX --> F
    KB[("Knowledge base<br/>quantum status, remediation<br/>NIST IR 8547 dates")] --> F
    F --> RANK["Severity, waves, readiness score"]
    RANK --> OUT["HTML dashboard, Markdown, JSON, SARIF"]
```

```mermaid
flowchart TB
    CL["X25519, P-256, P-384"] --> HY["Hybrid KEMs<br/>X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024<br/>X25519MLKEM768-SHA3"]
    ML["ML-KEM-768, ML-KEM-1024<br/>Go crypto/mlkem"] --> HY
    OQS["liboqs back end<br/>build tag liboqs"] --> REG["KEM registry<br/>names, aliases, wire IDs"]
    HY --> REG
    SIG["Signatures<br/>ML-DSA-44/65/87, Ed25519, ECDSA"] --> PQHS
    REG --> PQHS["pqhs 1-RTT channel<br/>HKDF-SHA256, AES-256-GCM"]
    REG --> BENCH["pqbench"]
    PQHS --> BENCH
    BENCH --> R1["crypto/tls: classical, hybrid, full-PQ chains"]
    BENCH --> R2["Real internet servers, interleaved"]
    BENCH --> R3["OpenSSL 3.5 interop"]
    BENCH --> R4["KEM micro-benchmarks"]
```

**`pqhs` handshake**

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server (ML-DSA identity)
    C->>S: ClientHello { KEMs [X25519MLKEM768, X25519], sigs, key share (1,216 B) }
    Note over S: pick first mutually supported KEM<br/>(HelloRetry if the client guessed wrong)
    S->>C: ServerHello { ciphertext (1,120 B) }
    S->>C: ServerAuth { ML-DSA-65 sig over transcript hash }
    S->>C: ServerFinished { HMAC }
    Note over C: verify pinned key + signature<br/>RequireQuantumSafe → reject classical
    C->>S: ClientFinished { HMAC }
    C-->>S: AES-256-GCM application data
```

Downgrade protection: the server signs the hash of the *entire* transcript, including the client's original KEM list.
An attacker who strips ML-KEM from the ClientHello therefore breaks the signature. Separately, a client can demand a
quantum-safe KEM with `--require-pq`.

### Repository layout

```
cmd/
  pqscan/     scanner CLI
  pqhs/       hybrid channel: keygen, server, client
  pqbench/    benchmark CLI
internal/
  kem/        KEM interface, X25519/ECDH, ML-KEM, hybrid combiners, registry, liboqs back end
  pqhs/       protocol, identities (ML-DSA / Ed25519 / ECDSA), tests incl. MITM and downgrade
  scan/       rules engine, YAML rules, Go AST, certs, TLS & SSH probes, knowledge base
  report/     HTML dashboard, Markdown, SARIF 2.1.0, JSON
  bench/      TLS / pqhs / KEM / internet / OpenSSL benchmarks and SVG charts
examples/vulnerable-app/   labelled accuracy corpus (hand-written test code, no private keys)
results/      raw outputs of every run quoted in this README
scripts/demo.sh            end-to-end demo
```

---

## Quick start

Requires **Go 1.26+** (for `crypto/mldsa`; the scanner alone builds with 1.24+).

```bash
git clone https://github.com/Funkevi/pqc-migrate && cd pqc-migrate
go build -o bin/ ./cmd/...

# inventory a codebase, a server and an SSH host
bin/pqscan scan ./your-repo --tls example.com --ssh example.com:22 --out report --format html,md,sarif

# hybrid PQ channel
bin/pqhs keygen --sig ml-dsa-65 --out server
bin/pqhs server --key server.key &
bin/pqhs client --pin server.pub --require-pq

# benchmarks
bin/pqbench -out results -remote cloudflare.com,www.google.com
```

## End-to-end demo

[`scripts/demo.sh`](scripts/demo.sh) runs the whole toolkit against real targets in seven steps. Recorded output is in
[`results/demo-output.ansi`](results/demo-output.ansi).

The [demo video](docs/demo.mp4) is rendered from a timed recording of one live run, which is committed as
[`results/demo-recording.json`](results/demo-recording.json): every output line with its real arrival time.
[`scripts/video/record.py`](scripts/video/record.py) makes the recording. [`scripts/video/render.py`](scripts/video/render.py)
draws the frames from it and from screenshots of the reports and charts that the same run wrote. No terminal text is
typed in or edited.

1. Build the three tools.
2. Run the test suite.
3. Measure scanner accuracy on the corpus.
4. Scan a fresh clone of pyjwt.
5. Scan cloudflare.com, google.com and github.com over TLS, plus github.com over SSH.
6. Open an ML-DSA-65-authenticated hybrid channel, then show a classical-only client being refused.
7. Run the benchmark, including real servers and OpenSSL interop.

```bash
bash scripts/demo.sh            # or: bash scripts/demo.sh path/to/any/repo
```

<details>
<summary><b>Recorded demo output (screenshot)</b></summary>

![demo](docs/img/demo-terminal.png)

</details>

---

## The scanner (`pqscan`)

```
pqscan scan [paths...] [--tls host[:port],...] [--ssh host[:port],...]
            [--out prefix] [--format html,md,json,sarif] [--fail-on high]
            [--skip-tests] [--rules extra.yaml] [--top N] [--timeout 10s]
pqscan rules          # list all rules
```

**Coverage**

| Area | What is detected |
|---|---|
| Go | `crypto/rsa`, `ecdsa`, `ecdh`, `ed25519`, `elliptic`, `dsa`, `x/crypto/curve25519`, `x/crypto/ssh` kex, JWT libraries. Also `tls.Config` literals: `MaxVersion < 1.3`, `TLS_RSA_*` suites, `CurvePreferences` without a PQ group (AST-based, alias-aware). |
| Python | `cryptography` (RSA, EC, Ed25519/448, X25519, DH, OAEP, PSS), PyCryptodome, PyNaCl, `ecdsa`, `rsa`, paramiko keys, PyJWT algorithms |
| Java / Kotlin / Scala | `KeyPairGenerator`, `KeyAgreement`, `Signature`, `Cipher` RSA, `KeyFactory`, BouncyCastle, JCA curve specs |
| JavaScript / TypeScript | Node `crypto` (generateKeyPair, ECDH, DH, publicEncrypt, sign), WebCrypto, `node-forge`, `elliptic`, `jsonwebtoken` |
| C / C++ / Rust | OpenSSL `EVP_PKEY` / `RSA_*` / `EC_*` / `ECDH`, libsodium, mbedTLS, wolfSSL, `rsa`, `p256`, `ed25519-dalek`, `x25519-dalek`, `ring`, rustls kx groups |
| C#, PHP, Ruby, Swift, Dart | platform RSA/ECDsa/ECDiffieHellman APIs, `openssl_*`, `OpenSSL::PKey`, CryptoKit, pointycastle |
| Config & infra | nginx / Apache `ssl_ecdh_curve`, `ssl_protocols`; OpenSSL `openssl.cnf`; Terraform `tls_private_key`; cloud KMS key specs; JWT `alg`; shell `openssl genrsa` / `ssh-keygen -t rsa` |
| Keys & certs | X.509 (PEM/DER), PKCS#1/#8, SPKI, OpenSSH public/private keys, `authorized_keys`. Recognises ML-DSA, ML-KEM, SLH-DSA, LMS/XMSS OIDs and reports key size and expiry relative to 2030/2035 |
| TLS (live) | negotiated group, every PQ group individually, classical preference, TLS 1.2 fallback, static-RSA key transport, chain algorithms and expiry |
| SSH | `sshd_config` / `ssh_config` (KexAlgorithms with `+`/`-`/`^`, HostKey, HostKeyAlgorithms, Ciphers, MACs). Live KEXINIT shows offered kex and host-key algorithms |

**Writing rules** uses the same shape as Semgrep:

```yaml
rules:
  - id: py-x25519
    languages: [python]
    algorithm: X25519
    usage: key-exchange
    message: X25519 key agreement
    pattern-either:
      - '\bX25519PrivateKey\.(?:generate|from_private_bytes)\s*\('
    pattern-not-regex: 'X25519MLKEM'
    hybrid-context-regex: '(?i)mlkem|ml_kem|kyber'
```

Severity is not hard-coded per rule. The knowledge base derives it from the algorithm, usage (key exchange ranks above
signature) and key size. Suppress a line with `pqscan:ignore` or the next one with `pqscan:ignore-next-line`.

**Reports.** The HTML report is a single self-contained file with:

- readiness score, severity and algorithm breakdown;
- a TLS/SSH endpoint table;
- the four-wave migration plan;
- a filterable table of findings.

Markdown adds a per-algorithm migration playbook. SARIF puts findings inline on pull requests via GitHub code
scanning:

```yaml
- run: go run ./cmd/pqscan scan . --format sarif --out pq --fail-on critical
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: pq.sarif }
```

## The hybrid channel (`pqhs`)

```
pqhs keygen --sig ml-dsa-65 --out server             # ml-dsa-44|65|87, ed25519, ecdsa
pqhs server --listen 127.0.0.1:9443 --key server.key --kem X25519MLKEM768,X25519
pqhs client --connect 127.0.0.1:9443 --pin server.pub --kem X25519MLKEM768,X25519 --require-pq
pqhs schemes                                          # list KEMs and signature schemes
```

The hybrid shared secret uses the same construction as the IETF TLS hybrid design: `ss = ss_mlkem ‖ ss_x25519`, fed
to HKDF together with the transcript hash. It is secure as long as *either* component holds. The
`X25519MLKEM768-SHA3` variant instead hashes both secrets with both ciphertexts and public keys under SHA3-256, as
X-Wing does. That binds the combined key to the exact encapsulation. Wire sizes match the TLS codepoints:

- X25519MLKEM768 key share = 1,216 B (ML-KEM first);
- ciphertext = 1,120 B;
- SecP256r1MLKEM768 and SecP384r1MLKEM1024 put the ECDH share first.

## Crypto-agility

The KEM layer is one small interface:

```go
type Scheme interface {
    Name() string; ID() uint16; QuantumSafe() bool; Hybrid() bool
    PublicKeySize() int; CiphertextSize() int; SharedSecretSize() int
    GenerateKeyPair() (PrivateKey, error)
    Encapsulate(pk []byte) (ct, ss []byte, err error)
}
```

- **Negotiated, not compiled-in.** Every scheme sits in a registry with names, aliases and wire IDs.
  `kem.ParseList("X25519MLKEM768,x25519")` turns a config string into a preference list. The protocol negotiates
  from it, so adding or retiring an algorithm is a config change.
- **New hybrids from existing parts.** `NewHybrid(a, b, combiner)` builds a hybrid from any two schemes with either
  combiner.
- **liboqs.** Build with `-tags liboqs` and liboqs schemes (HQC, etc.) register under `oqs:` names. No other code changes.
- **Signatures.** Pluggable the same way (ML-DSA-44/65/87, Ed25519, ECDSA-P256), with TLS SignatureScheme codepoints.
- **Policy on the client side.** `--require-pq` / `RequireQuantumSafe` refuses a classical-only session.

## The benchmark (`pqbench`)

```
pqbench [-n 300] [-warmup 20] [-suite tls,pqhs,kem,openssl] [-remote host,...] [-n-remote 20] [-out dir]
```

- **What is counted:** full TLS 1.3 handshakes with no session resumption, measured at the TCP layer. Bytes are
  counted per direction and per flight, with TCP segments at MSS 1460 and round trips.
- **Certificate chains:** generated fresh for each run (ECDSA, RSA-2048, ML-DSA-44/65/87). The server sends leaf +
  intermediate, as in production.
- **`-remote`:** runs interleaved X25519 / X25519MLKEM768 handshakes against real servers, with certificate
  verification.
- **`-out`:** writes `bench.json`, `bench.md` and four SVG charts.

---

## Limitations

- **Pattern matching, not data flow.** The scanner finds where vulnerable algorithms are *named or called*. It does
  not track keys through variables across files. Crypto implemented behind a native binding the rules don't model is
  not seen. Most of pyca/cryptography's primitives live in its Rust/OpenSSL layer, which is why its production-source
  count (5) is low.
- **Recall on real repositories is not measured.** It would need a hand-labelled ground truth for a whole repository.
  The 100% figure applies to the labelled corpus only. Precision on real repositories was checked by manually
  reviewing all 85 production findings.
- **`pqhs` is a research protocol** for measuring and demonstrating a hybrid design. It is not externally audited.
  Use TLS 1.3 with X25519MLKEM768 in production.
- **Internet timings come from one vantage point** (one residential connection, one evening). They show relative
  overhead, not global latency.

## Standards

- FIPS 203: ML-KEM · FIPS 204: ML-DSA · FIPS 205: SLH-DSA
- NIST IR 8547 (draft): transition to PQC, deprecate 2030 and disallow 2035 for 112-bit classical
- IETF `draft-ietf-tls-ecdhe-mlkem`: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024
- IETF `draft-ietf-tls-mldsa`: ML-DSA in TLS 1.3 · `draft-connolly-cfrg-xwing-kem`: X-Wing
- OpenSSH 10 `mlkem768x25519-sha256` · NSA CNSA 2.0 timelines
- SARIF 2.1.0 (OASIS)

## License

[MIT](LICENSE)

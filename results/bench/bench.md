# pqbench results

2026-12-18 23:00 · go1.27.5 · windows/amd64, 12 CPUs · 300 handshakes per configuration

## TLS 1.3 (Go crypto/tls), loopback

### Network: loopback

| Configuration | Class | p50 ms | p95 ms | Δ p50 | C→S bytes | S→C bytes | Δ bytes | ClientHello (segs) | Server flight (segs) | RTT |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| X25519 + ECDSA-P256 | classical | 2.03 | 4.05 | ±0% | 313 | 1285 | ±0% | 249 (1) | 1285 (1) | 1 |
| P-256 + ECDSA-P256 | classical | 1.52 | 2.53 | -25% | 346 | 1316 | +4% | 282 (1) | 1316 (1) | 1 |
| X25519 + RSA-2048 | classical | 4.03 | 5.53 | +99% | 313 | 2256 | +61% | 249 (1) | 2256 (2) | 1 |
| X25519MLKEM768 + ECDSA-P256 | hybrid-kex | 2.51 | 3.52 | +24% | 1497 | 2371 | +142% | 1433 (1) | 2371 (2) | 1 |
| SecP256r1MLKEM768 + ECDSA-P256 | hybrid-kex | 2.53 | 4.67 | +25% | 1530 | 2405 | +146% | 1466 (2) | 2405 (2) | 1 |
| X25519MLKEM768 + RSA-2048 | hybrid-kex | 4.95 | 7.16 | +144% | 1497 | 3344 | +203% | 1433 (1) | 3344 (3) | 1 |
| MLKEM1024 + ECDSA-P256 | hybrid-kex | 1.53 | 2.55 | -25% | 1849 | 2820 | +192% | 1785 (2) | 2820 (2) | 1 |
| X25519MLKEM768 + ML-DSA-44 | full-pq | 3.27 | 5.53 | +61% | 1497 | 11911 | +739% | 1433 (1) | 11911 (9) | 1 |
| X25519MLKEM768 + ML-DSA-65 | full-pq | 4.51 | 7.25 | +122% | 1497 | 15858 | +986% | 1433 (1) | 15858 (11) | 1 |
| X25519MLKEM768 + ML-DSA-87 | full-pq | 4.47 | 6.66 | +121% | 1497 | 21092 | +1314% | 1433 (1) | 21092 (15) | 1 |

## Real public servers (internet)

| Server | TCP connect p50 ms | X25519 p50 ms | X25519MLKEM768 p50 ms | Δ | X25519 bytes | Hybrid bytes | ClientHello X25519 → hybrid | Chain |
|---|---:|---:|---:|---:|---:|---:|---|---|
| cloudflare.com:443 | 29.4 | 53.5 | 44.5 | -17% | 3178 | 5449 | 252 B → 1436 B | cloudflare.com (ECDSA) → WE1 (ECDSA) → GTS Root R4 (ECDSA) |
| www.google.com:443 | 18.7 | 59.7 | 62.8 | +5% | 4381 | 6655 | 252 B → 1436 B | www.google.com (ECDSA) → WR2 (RSA) → GTS Root R1 (RSA) |
| www.wikipedia.org:443 | 54.6 | 81.2 | 77.6 | -4% | 4818 | 7077 | 255 B → 1439 B | *.wikipedia.org (ECDSA) → YE1 (ECDSA) → Root YE (ECDSA) → ISRG Root X2 (ECDSA) |
| www.amazon.com:443 | 33.6 | 46.7 | 45.7 | -2% | 5634 | 7906 | 252 B → 1436 B | www.amazon.com (RSA) → Amazon RSA 2048 M04 (RSA) → Amazon Root CA 1 (RSA) |
| www.apple.com:443 | 83.4 | 94.3 | 182.7 | +94% | 5603 | 7863 | 251 B → 1435 B | www.apple.com (RSA) → Apple Public EV Server RSA CA 1 - G1 (RSA) |
| github.com:443 | 32.8 | 52.3 | not supported |  | 3407 |  |  | github.com (ECDSA) → Sectigo Public Server Authentication CA DV E36 (ECDSA) → Sectigo Public Server Authentication Root E46 (ECDSA) |

## pqhs demo protocol

### Network: loopback

| Configuration | Class | p50 ms | p95 ms | Δ p50 | C→S bytes | S→C bytes | Δ bytes | ClientHello (segs) | Server flight (segs) | RTT |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| X25519 + Ed25519 | classical | 1.01 | 1.70 | ±0% | 125 | 232 | ±0% | 89 (1) | 232 (1) | 1 |
| P256 + Ed25519 | classical | 1.02 | 1.53 | +1% | 158 | 265 | +18% | 122 (1) | 265 (1) | 1 |
| ML-KEM-768 + Ed25519 | hybrid-kex | 1.01 | 2.01 | ±0% | 1277 | 1288 | +618% | 1241 (1) | 1288 (1) | 1 |
| X25519MLKEM768 + Ed25519 | hybrid-kex | 1.51 | 2.52 | +50% | 1309 | 1320 | +636% | 1273 (1) | 1320 (1) | 1 |
| X25519MLKEM768-SHA3 + Ed25519 | hybrid-kex | 1.51 | 2.53 | +50% | 1309 | 1320 | +636% | 1273 (1) | 1320 (1) | 1 |
| X25519MLKEM768 + ML-DSA-65 | full-pq | 3.51 | 7.10 | +248% | 1309 | 6495 | +2086% | 1273 (1) | 6495 (5) | 1 |
| ML-KEM-1024 + ML-DSA-87 | full-pq | 4.07 | 9.06 | +303% | 1661 | 8901 | +2859% | 1625 (2) | 8901 (7) | 1 |
| HRR: X25519 guess -> X25519MLKEM768 | full-pq | 4.66 | 11.03 | +362% | 1402 | 6501 | +2114% | 91 (1) | 6495 (5) | 2 |

## KEM operations

| Scheme | PQ | Hybrid | pk B | ct B | keygen µs | encaps µs | decaps µs | total µs |
|---|---|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-1024 | true | false | 1568 | 1568 | 153.8 | 141.6 | 117.3 | 412.8 |
| ML-KEM-768 | true | false | 1184 | 1088 | 118.4 | 115.4 | 81.5 | 315.3 |
| P256 | false | false | 65 | 65 | 18.6 | 196.6 | 190.8 | 406.0 |
| P384 | false | false | 97 | 97 | 346.3 | 1431.0 | 1045.4 | 2822.7 |
| SecP256r1MLKEM768 | true | true | 1249 | 1153 | 135.7 | 187.7 | 150.0 | 473.4 |
| SecP384r1MLKEM1024 | true | true | 1665 | 1665 | 329.4 | 1192.2 | 702.8 | 2224.3 |
| X25519 | false | false | 32 | 32 | 49.2 | 96.4 | 49.8 | 195.4 |
| X25519MLKEM768 | true | true | 1216 | 1120 | 122.6 | 156.9 | 112.1 | 391.6 |
| X25519MLKEM768-SHA3 | true | true | 1216 | 1120 | 124.2 | 173.5 | 128.5 | 426.2 |

## OpenSSL interop (OpenSSL 3.5.3 16 Sep 2025 (Library: OpenSSL 3.5.3 16 Sep 2025))

| Direction | Group | Result | Detail |
|---|---|---|---|
| Go client → openssl s_server | X25519MLKEM768 | true | negotiated X25519MLKEM768, TLS_AES_128_GCM_SHA256 |
| openssl s_client → Go server | X25519MLKEM768 | true | Go server negotiated X25519MLKEM768; openssl reports X25519MLKEM768 |
| Go client → openssl s_server | SecP256r1MLKEM768 | true | negotiated SecP256r1MLKEM768, TLS_AES_128_GCM_SHA256 |
| openssl s_client → Go server | SecP256r1MLKEM768 | true | Go server negotiated SecP256r1MLKEM768; openssl reports SecP256r1MLKEM768 |

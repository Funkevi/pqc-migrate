# pqbench results

2026-12-19 14:34 · go1.27.5 · windows/amd64, 12 CPUs · 300 handshakes per configuration

## Real public servers (internet)

| Server | TCP connect p50 ms | X25519 p50 ms | X25519MLKEM768 p50 ms | Δ | X25519 bytes | Hybrid bytes | ClientHello X25519 → hybrid | Chain |
|---|---:|---:|---:|---:|---:|---:|---|---|
| www.apple.com:443 | 90.5 | 103.7 | 178.5 | +72% | 5603 | 7863 | 251 B → 1435 B | www.apple.com (RSA) → Apple Public EV Server RSA CA 1 - G1 (RSA) |
| cloudflare.com:443 | 42.3 | 102.1 | 111.0 | +9% | 3177 | 5449 | 252 B → 1436 B | cloudflare.com (ECDSA) → WE1 (ECDSA) → GTS Root R4 (ECDSA) |


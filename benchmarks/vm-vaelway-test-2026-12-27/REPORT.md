# Vaelway Blood vs Rust Benchmark Report (`vm-vaelway-test`, 2026-12-27)

Reproducible apples-to-apples comparison between the archived Rust implementation (`archive/rust`, commit `7342a3a`) and the Blood port (`blood`, commits `290276e` "blood v1" and `926fea2` "blood v2") on `vm-vaelway-test`.

## Environment & Methodology

- **Host:** `vm-vaelway-test` (Debian 13 `x86_64`, Docker CE `29.10.1`)
- **Container limits:** `cpus: 1.0`, `mem_limit: 256m` (identical `/srv/stacks/vaelway/compose.yml` & `/srv/stacks/vaelway/vaelway.ucl`)
- **Runtime base:** `debian:trixie-slim` (identical packages, UID `65532:65532`, `cap_net_bind_service=+ep`)
- **TLS certificate:** Live Let's Encrypt ECDSA P-256 (`prime256v1`, `issuer=Let's Encrypt YE1`, TLS 1.3)
- **Harness:** `eng/bench-vm.py` (`--duration 5 --warmup 0.5`, loopback `127.0.0.1`, zero WAN RTT)
- **Raw data:**
  - `bench-rust.json` (`archive/rust`, `7342a3a`)
  - `bench-blood.json` (`blood` v1, `290276e`)
  - `bench-blood-v2.json` (`blood` v2, `926fea2`)

## 1. Binary, Docker Image, Build Time & Memory

| Metric | Rust (`archive/rust`) | Blood Debian (`926fea2`) | Blood Alpine (`926fea2`) | Blood Scratch (`926fea2`) |
| --- | ---: | ---: | ---: | ---: |
| Binary size (unstripped) | 46,584,760 B (44.43 MiB) | 4,462,920 B (4.26 MiB) | 4,531,656 B (4.32 MiB) | 4,531,656 B (4.32 MiB) |
| Binary size (stripped) | 35,030,096 B (33.41 MiB) | 4,462,920 B (4.26 MiB) | 4,531,656 B (4.32 MiB) | 4,531,656 B (4.32 MiB) |
| Binary size (gzipped, stripped) | 13,927,542 B (13.28 MiB) | 2,134,555 B (2.04 MiB) | — | — |
| Linking | glibc dynamic | glibc dynamic | static musl | static musl |
| Docker image (disk usage) | 277 MB | 166 MB (-40%) | 36.3 MB (-87%) | 7.25 MB (-97.4%) |
| Docker image (compressed) | 70.9 MB | 43.5 MB | 10.7 MB | 2.39 MB |
| Release compile time (Docker) | 284.1 s | 28.2 s (10.1x faster) | — | — |
| Idle container RAM | 13.03 MiB | 7.50 MiB (-42%) | — | — |
| Post-benchmark RAM (~354k reqs) | 85.09 MiB | 12.98 MiB (6.6x lower) | — | — |

## 2. Request Throughput & Latency (`duration=5.0s`, `warmup=0.5s`)

| Scenario | Rust RPS | Rust p50 / p95 / p99 (ms) | Blood v1 RPS | Blood v2 RPS | Blood v2 p50 / p95 / p99 (ms) | Blood v2 vs Rust |
| --- | ---: | --- | ---: | ---: | --- | --- |
| `admin_healthz_c1` | 10,595.8 | 0.09 / 0.13 / 0.17 | 3,475.2* | **10,800.6** | 0.09 / 0.12 / 0.17 | **+1.9% RPS** (0 err) |
| `admin_healthz_c16` | 14,248.8 | 0.87 / 2.81 / 4.03 | 4,671.6* | **14,344.8** | 0.86 / 2.80 / 4.02 | **+0.7% RPS** (0 err) |
| `http_redirect_c16` | 13,913.6 | 0.91 / 2.83 / 4.08 | 4,576.2* | **13,684.6** | 0.92 / 2.92 / 4.18 | **98.4% RPS** (0 err) |
| `https_respond_c1` | 8,125.4 | 0.11 / 0.17 / 0.21 | 6,833.6 | **7,564.6** | 0.13 / 0.17 / 0.23 | **93.1% RPS** (0 err) |
| `https_respond_c16` | 12,662.0 | 1.09 / 2.78 / 3.83 | 11,640.6 | **11,901.4** | **0.59 / 1.38 / 1.87** | **94.0% RPS, 2.0x lower p99** |
| `https_proxy_whoami_c1` | 3,311.8 | 0.29 / 0.38 / 0.45 | 2,582.0 | **3,474.2** | **0.28 / 0.35 / 0.43** | **+4.9% RPS, lower p99** |
| `https_proxy_whoami_c16` | 8,664.8 | 1.61 / 3.85 / 5.40 | 1,201.8 | **8,781.8** | **0.82 / 1.65 / 2.31** | **+1.4% RPS, 2.3x lower p99** |
| `https_tls_handshake_c8` | 2,520.4 | 3.04 / 4.64 / 5.66 | 176.4 | **176.0** | 44.16 / 48.35 / 51.52 | **0.07x** (pure-Blood ECC vs `ring` ASM) |

*\*Blood v1 closed plaintext HTTP/1.1 keep-alive connections after each response; fixed in Blood v2 (`0` errors across all 354,640 benchmark requests).*

## 3. `https_tls_handshake_c8` Analysis

- **Single-handshake latency is ~5.7 ms (not 44 ms):** The `vaelway` container is capped at `cpus: 1.0`. Running 8 concurrent full TLS 1.3 handshakes on 1 vCPU yields `176 handshakes/s` (`~5.7 ms` CPU/handshake × 8 workers ≈ `44.2 ms` p50). Single-connection cold TLS handshakes in `eng/test-vm-live.py` measured `6.6 ms` (`https_tls_cert`) and `7.9 ms` (`http2_alpn_check`).
- **Why Rust is 14.3x faster here:** The cert is ECDSA P-256 (`prime256v1`). Rust's `ring` uses hand-written x86-64 ADX/BMI2 assembly for X25519 + P-256 (~0.4 ms/handshake), whereas Blood's `pkg/tls` executes pure-Blood constant-time field arithmetic compiled with `BLOOD_CPU=generic` (~5.7 ms/handshake).
- **Practical impact:** Negligible for normal web/API/HTTP2 traffic (browsers and HTTP/2 clients reuse connections and pay the ~6 ms handshake once per session; steady-state TLS traffic runs at **11,901 RPS** with **0.59 ms** p50). Relevant only under extreme cold-connection churn (>175 new TLS sessions/sec per core) or TLS-handshake floods without session resumption.
- **Future levers:** (1) TLS 1.3 session ticket resumption in `pkg/tls` (avoids ECDSA signing on reconnects), (2) upstream `blood-lang/pkg/tls` P-256/X25519 optimization or optional `BLOOD_CPU=x86-64-v3` builds, (3) scaling container `cpus` linearly increases handshake capacity (`~176/s` per vCPU).

## 4. Follow-Up TODOs

- [ ] **TODO (TLS Handshake Assembly / Fast ECC):** Evaluate adding hardware-accelerated x86-64 (ADX/BMI2/AVX2) and ARM64 assembly (or an optional `aws-lc` `CryptoProvider` FFI backend — see `docs/tls-crypto-provider.md`) for P-256, X25519, and AES-GCM in upstream `blood-lang/pkg/tls` to close the 14.3x cold TLS 1.3 handshake gap (`~5.7 ms` pure-Blood vs `~0.4 ms` `ring` assembly).


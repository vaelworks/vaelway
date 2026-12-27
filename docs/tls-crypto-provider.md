# TLS Crypto Provider Notes (`pure-blood` vs optional `aws-lc` FFI)

## Current State

Vaelway on Blood uses `blood-lang/pkg/tls` (100% pure Blood, zero C dependencies, zero `unsafe`).

- **Strengths:** 4.3 MiB static musl binary, 7.25 MB `scratch` container image, 28s release builds, 8-target Linux cross-compilation without CMake/C crypto toolchains, and steady-state TLS throughput matching/beating Rust (`11,901 RPS` static TLS at `0.59 ms` p50; `8,782 RPS` proxied TLS at `0.82 ms` p50 / `2.31 ms` p99; `12.98 MiB` RAM under load).
- **Known gap:** Cold TLS 1.3 handshakes with ECDSA P-256 (`prime256v1`) take `~5.7 ms` CPU per handshake in pure Blood (`BLOOD_CPU=generic`) vs `~0.4 ms` in Rust's `ring` (hand-written x86-64 ADX/BMI2 assembly).

## Pure-Blood Optimizations (Zero C Dependencies)

1. **Eliminate handshake serialization in Vaelway (`TlsServer` pool + worker count):**
   - `tls.TlsServer` is a linear handle without `.share()`; pooling `N` `TlsServer` instances in `SharedRuntime` eliminates single-slot checkout serialization and `2 ms` `Poll.wait` backoff under concurrent handshakes.
   - Raising `run_tls_listener` worker count from `8` to `32` avoids queueing when >8 persistent TLS clients connect simultaneously.
2. **Upstream `blood-lang/pkg/tls` improvements (no C FFI):**
   - TLS 1.3 session ticket resumption (skips ECDSA signing on reconnects).
   - Targeted P-256 and X25519 field arithmetic optimization (`u128` carry chains, Montgomery reduction tuning, or optional `BLOOD_CPU=x86-64-v3` builds).

## Future Option: Optional `aws-lc` `CryptoProvider` (FFI)

If a deployment later requires >500 cold TLS handshakes/sec per core, DoS-hardened handshake capacity, or **FIPS 140-3** validation, prefer an optional **`aws-lc`** backend behind a pluggable `CryptoProvider` service in `blood-lang/pkg/tls` rather than porting Rust's `ring`:

- **Why `aws-lc` over `ring`:**
  - Clean C ABI (`libcrypto.a`) — directly bindable via Blood FFI without a Rust shim.
  - Formally verified (SAW/Coq) x86-64 (ADX/BMI2/AVX2/AES-NI) and ARM64 (NEON/crypto extensions) assembly for P-256, X25519, AES-GCM, and SHA-2.
  - Active maintenance and FIPS 140-3 certification path (`rustls` itself moved its default from `ring` to `aws-lc-rs`).
- **Recommended boundary:**
  - Keep pure-Blood `pkg/tls` as the **default** provider so default builds stay zero-C, tiny, and trivially cross-compiled.
  - Define a narrow `tls.CryptoProvider` service covering only the hot primitives:
    - Key exchange: `x25519_keygen`, `x25519_dh`, `p256_keygen`, `p256_dh`
    - Signatures: `ecdsa_p256_sign/verify`, `ecdsa_p384_sign/verify`, `rsa_pss_sign/verify`, `ed25519_sign/verify`
    - AEAD & hash: `aes_gcm_seal/open`, `chacha20_poly1305_seal/open`, `sha256`, `sha384`
  - Gate the `aws-lc` provider behind a separate optional package/build profile (`vaelway-tls-awslc`) so CI/Release default targets and `scratch`/`alpine` builds remain unaffected unless explicitly opted in.

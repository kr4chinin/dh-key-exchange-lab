# Diffie-Hellman Key Exchange Workbench

An interactive cryptographic workbench reimagining [`kr4chinin/dh-key-exchange`](https://github.com/kr4chinin/dh-key-exchange) — preserving the original beige CRT Client vs. charcoal-steel Rack Server tactile hardware identity while upgrading the mathematics, cryptography, cryptanalysis, and architecture from first principles.

**Live demo:** [https://kr4chinin.github.io/dh-key-exchange-lab/](https://kr4chinin.github.io/dh-key-exchange-lab/)

## What changed vs. the original project

| Aspect | Original (`dh-key-exchange`) | Workbench (`dh-key-exchange-lab`) |
| --- | --- | --- |
| **DH Parameters** | Client & Server independently picked random 1000–2000 primes (`c_public` acting as `g`, `s_public` as `p`) | Explicit open parameter agreement `(p, g)` using verified **safe primes `p = 2q + 1`** and **prime-order-`q` subgroup generators** across 3 tiers (Toy 11-bit, Classroom 32-bit, RFC 3526 Group 14 2048-bit) plus Custom `(p, g)` validation |
| **Exponentiation** | `bignumber.js` direct `.pow().mod()` (non-modular) | Native `BigInt` iterative binary square-and-multiply (`modPow`) + live step-by-step trace inspector |
| **Peer Key Validation** | None | Always checks `2 ≤ Y ≤ p − 2`; on safe-prime order-`q` groups additionally enforces `Y^q ≡ 1 (mod p)` to catch small-subgroup confinement (`Y = p − 1`) and quadratic non-residue traps (custom `2q` / non-safe groups explicitly badge `Range OK (no order-q)`) |
| **Eavesdropper (Eve)** | Mentioned in README only | Live strictly read-only **Wiretap Notebook** running a real **Baby-step Giant-step (BSGS)** Web Worker solver — cracks Toy in milliseconds and Classroom 32-bit in ~40k steps, independently derives HKDF keys off the wire, and decrypts captured messages; reports benchmarked generic interval/subgroup bounds plus the ~112-bit Number Field Sieve (NFS) bottleneck on Group 14 |
| **Active Attacker (Mallory)** | None | Physical **MitM Splice Switch** splitting the wire into two legs (`s_CM`, `s_MS`), supporting both live in-flight plaintext rewriting and a `Y = p − 1` small-subgroup trap — contrasted with out-of-band **48-bit SAS (4-word + 5×5 identicon)** verification |
| **Message Encryption** | Caesar shift mod 26 (ASCII only) with double-decrypt modal & state-spread bug | **Transcript-bound HKDF-SHA-256** deriving direction-separated **AES-256-GCM** keys (`K_cs`, `K_sc`) with random 96-bit IV, 128-bit auth tag, AAD binding `(epoch, direction, seq)` against tampering & direction reflection, and non-mutating **Frame Inspector + Tamper Copy** test — plus **2019 Homage Mode** (Toy prime + Caesar shift + Eve's 26-shift chi-squared cracker) |
| **State & Layout** | Fixed-width desktop + `zoom: 97%`, scattered boolean flags | Responsive desktop/mobile layout, explicit epoch-based single-phase state machine, immutable wire frames, pure read-time decryption, optional Web Audio tactile switch/modem sounds |

## Cryptographic notes & educational scope

- **Subgroup design:** All built-in tiers operate in the order-`q` quadratic-residue subgroup of safe prime `p = 2q + 1` (RFC 3526 Group 14 uses `g = 2`, which has order `q` since `p ≡ 7 mod 8`, with 256-bit ephemeral exponents per RFC 3526 §8). This eliminates the 1-bit Legendre parity leak present when using a full primitive root of order `2q`.
- **Canonical HKDF & SAS binding:** The shared secret `s` is encoded as fixed-length big-endian bytes padded to `byteLength(p)`. The HKDF salt is `SHA-256(len || p || g || A || B)` (fixed-width big-endian). The 48-bit SAS (`sasHex`) covers both the 4 words (bytes 0–3) and the 15-bit 5×5 identicon (bytes 4–5), so matching SAS guarantees both words and art match bit-for-bit.
- **AAD scope:** Every AES-256-GCM frame binds `dh-workbench-v1|epoch:<e>|from:<dir>|seq:<n>` as Additional Authenticated Data and recomputes expected AAD on read-time decryption to stop tampering and cross-direction reflection. (Production transport protocols additionally track stateful monotonic replay windows.)
- **Timing side-channel disclaimer:** JavaScript `BigInt` modular exponentiation is **not constant-time**. This workbench is built for interactive cryptographic education and visualization, not production key transport.

## Local development & deployment

```bash
pnpm install
pnpm dev
pnpm typecheck
pnpm test
pnpm build
```

Deployment uses `.github/workflows/deploy.yml` with GitHub Pages source set to **GitHub Actions** and fork-safe relative asset paths (`base: './'`).

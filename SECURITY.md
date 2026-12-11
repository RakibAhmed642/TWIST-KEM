# Security Policy

## Research-Only Disclaimer

**TWIST-KEM** (including **TWIST-KEM v4**) is an experimental, open-source cryptographic research project. It has **not** undergone third-party formal verification, physical power/EM side-channel certification (DPA/CPA), or multi-year public standardization cryptanalysis.

- **DO NOT** use TWIST-KEM v1, v2, or v3 in any security-sensitive system — **v1** is broken by Sampled-Span Linear Decomposition and **v2/v3** are broken by our **Involution-Folding Half-Dimension Attack**.
- **DO NOT** use TWIST-KEM v4 standalone in production systems where standardized post-quantum cryptography is required. Use **NIST FIPS 203 ML-KEM** (preferably in a **NIST SP 800-227** hybrid with X25519 or Classic McEliece).

## Supported Versions

| Version | Status | Notes |
|---|---|---|
| `v4` (`src/v4_c`, `src/v4_python`) | Active Research | Constant-time C11, TVLA $t=0.1958$, Langlois-Stehlé 2015 MLWE foundation |
| `v3` (`src/v3_c`, `src/v3_python`) | **Deprecated / Broken** | Archived for reproducibility of the Involution-Folding Attack |
| `v1` / `v2` (`src/v2_baseline`) | **Deprecated / Broken** | Archived historical baseline |

## Verifying Repository Authenticity

Every source file, benchmark CSV, and PDF report in this repository is indexed in `SHA256SUMS.txt`. After cloning or unpacking, verify integrity with:

```bash
sha256sum -c SHA256SUMS.txt
```

For tagged GitHub releases, we strongly recommend signing commits and tags with GPG or SSH (`git tag -s v4.0.0 -m "TWIST-KEM v4.0.0"`).

## Reporting Cryptanalytic Breaks or Implementation Bugs

We actively welcome mathematical attacks, side-channel findings, and implementation bug reports!
- Open a GitHub Security Advisory (private report) or an Issue with a reproducible PoC script.
- Include exact parameter set, compiler/CPU environment, and deterministic seed/KAT if applicable.

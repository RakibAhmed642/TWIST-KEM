# Contributing to TWIST-KEM

We welcome contributions from cryptographers, cryptanalysts, and systems engineers—especially **adversarial cryptanalysis**, **formal verification**, **SIMD/AVX2/NEON optimizations**, and **independent benchmark reproductions**.

## Scientific Integrity Rules

1. **Never fabricate or cherry-pick benchmarks.** Always report hardware model, OS, compiler flags, warm-up count, and mean/SD/P99 latencies. Keep Python reference and Native C-vs-C benchmarks strictly separated.
2. **Never delete historical broken baselines.** `src/v2_baseline/` and `src/v3_c/` are preserved intentionally so researchers can reproduce the Sampled-Span Linear Decomposition and Involution-Folding attacks.
3. **Every change to `v4_c` or `v4_python` must pass 100% byte-for-byte differential KAT testing** (`make test`) and compile with zero warnings under `-Wall -Wextra`.

## Submitting a Pull Request

1. Fork the repository and create a feature or cryptanalysis branch.
2. Run `make clean && make all && make test` locally.
3. If you modified tracked files, regenerate `SHA256SUMS.txt` via `make checksums`.
4. Open a Pull Request describing the mathematical or engineering rationale and exact test outputs.

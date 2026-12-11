"""
run_all.py — Master Reproducible Experiment Runner & Publication Chart Generator
for the TWIST-KEM Cryptographic Research Project.
"""

from __future__ import annotations
import json
import os
import platform
import sys
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

# Ensure local modules resolve cleanly
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import attacks
import benchmarks
import validation

OUT_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))


def generate_charts(results: dict, out_dir: str) -> None:
    """Generate 4 publication-grade vector PDF figures for the LaTeX research paper."""
    plt.rcParams.update({
        "font.family": "serif",
        "font.size": 9.5,
        "axes.titlesize": 10.5,
        "axes.titleweight": "bold",
        "axes.labelsize": 9.5,
        "xtick.labelsize": 8.5,
        "ytick.labelsize": 8.5,
        "legend.fontsize": 8.2,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.alpha": 0.25,
        "grid.linestyle": "--",
    })

    # Palette: Deep Navy, Teal, Slate Amber, Crimson
    NAVY = "#1B365D"
    TEAL = "#008080"
    AMBER = "#C87D28"
    CRIMSON = "#B83A3A"
    SLATE = "#5B6C7D"

    b = results["benchmarks"]
    algos = ["TWIST-512", "TWIST-768", "TWIST-1024", "RSA-2048", "RSA-3072", "RSA-4096"]
    labels = ["TWIST-512\n(Py/NumPy)", "TWIST-768\n(Py/NumPy)", "TWIST-1024\n(Py/NumPy)",
              "RSA-2048\n(OpenSSL C)", "RSA-3072\n(OpenSSL C)", "RSA-4096\n(OpenSSL C)"]

    # -------------------------------------------------------------------------
    # Figure 1: Latency Comparison (Log Scale: KeyGen, Encaps, Decaps)
    # -------------------------------------------------------------------------
    fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.6))
    x = np.arange(len(algos))

    kg_means = [b[a]["keygen"]["mean_ms"] for a in algos]
    kg_stds = [b[a]["keygen"]["std_ms"] for a in algos]
    colors_kg = [NAVY, NAVY, NAVY, CRIMSON, CRIMSON, CRIMSON]
    bars = axes[0].bar(x, kg_means, yerr=kg_stds, capsize=3, color=colors_kg, alpha=0.88, width=0.6)
    axes[0].set_yscale("log")
    axes[0].set_xticks(x)
    axes[0].set_xticklabels(labels, fontsize=7.5)
    axes[0].set_ylabel("Mean Latency (ms, log scale)")
    axes[0].set_title("A. Key Generation Latency")
    for bar, val in zip(bars, kg_means):
        axes[0].text(bar.get_x() + bar.get_width() / 2, val * 1.18, f"{val:.2f}",
                     ha="center", va="bottom", fontsize=7.2, fontweight="bold")
    axes[0].set_ylim(top=max(kg_means) * 2.8)

    w = 0.34
    enc_means = [b[a]["encaps"]["mean_ms"] for a in algos]
    dec_means = [b[a]["decaps"]["mean_ms"] for a in algos]
    axes[1].bar(x - w / 2, enc_means, width=w, label="Encaps / RSA-OAEP Enc", color=TEAL, alpha=0.88)
    axes[1].bar(x + w / 2, dec_means, width=w, label="Decaps / RSA-OAEP Dec", color=AMBER, alpha=0.88)
    axes[1].set_yscale("log")
    axes[1].set_xticks(x)
    axes[1].set_xticklabels(labels, fontsize=7.5)
    axes[1].set_ylabel("Mean Latency (ms, log scale)")
    axes[1].set_title("B. Encapsulation & Decapsulation Latency")
    axes[1].legend(frameon=False, loc="upper right")
    axes[1].set_ylim(top=max(max(enc_means), max(dec_means)) * 3.0)

    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "fig1_latency.pdf"), bbox_inches="tight")
    plt.close(fig)

    # -------------------------------------------------------------------------
    # Figure 2: Key & Ciphertext Sizes (TWIST-KEM v2 vs RSA vs ML-KEM FIPS 203)
    # -------------------------------------------------------------------------
    ml = b["ML-KEM-FIPS203-Reference"]
    size_names = ["TWIST-512", "ML-KEM-512", "TWIST-768", "ML-KEM-768", "TWIST-1024", "ML-KEM-1024",
                  "RSA-2048", "RSA-3072", "RSA-4096"]
    pk_s = [b["TWIST-512"]["pk_bytes"], ml["ML-KEM-512"]["pk_bytes"],
            b["TWIST-768"]["pk_bytes"], ml["ML-KEM-768"]["pk_bytes"],
            b["TWIST-1024"]["pk_bytes"], ml["ML-KEM-1024"]["pk_bytes"],
            b["RSA-2048"]["pk_bytes"], b["RSA-3072"]["pk_bytes"], b["RSA-4096"]["pk_bytes"]]
    sk_s = [b["TWIST-512"]["sk_bytes"], ml["ML-KEM-512"]["sk_bytes"],
            b["TWIST-768"]["sk_bytes"], ml["ML-KEM-768"]["sk_bytes"],
            b["TWIST-1024"]["sk_bytes"], ml["ML-KEM-1024"]["sk_bytes"],
            b["RSA-2048"]["sk_bytes"], b["RSA-3072"]["sk_bytes"], b["RSA-4096"]["sk_bytes"]]
    ct_s = [b["TWIST-512"]["ct_bytes"], ml["ML-KEM-512"]["ct_bytes"],
            b["TWIST-768"]["ct_bytes"], ml["ML-KEM-768"]["ct_bytes"],
            b["TWIST-1024"]["ct_bytes"], ml["ML-KEM-1024"]["ct_bytes"],
            b["RSA-2048"]["ct_bytes"], b["RSA-3072"]["ct_bytes"], b["RSA-4096"]["ct_bytes"]]

    fig, ax = plt.subplots(figsize=(9.2, 3.6))
    xs = np.arange(len(size_names))
    w = 0.26
    ax.bar(xs - w, pk_s, width=w, label="Public Key (bytes)", color=NAVY)
    ax.bar(xs, sk_s, width=w, label="Private Key (bytes)", color=TEAL)
    ax.bar(xs + w, ct_s, width=w, label="Ciphertext (bytes)", color=AMBER)
    ax.set_xticks(xs)
    ax.set_xticklabels(size_names, rotation=22, ha="right", fontsize=8.2)
    ax.set_ylabel("Size (bytes)")
    ax.set_title("Key and Ciphertext Footprint: TWIST-KEM v2 vs. ML-KEM (FIPS 203) vs. RSA-OAEP")
    ax.legend(frameon=False, ncol=3, loc="upper left")
    ax.set_ylim(top=max(sk_s) * 1.18)
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "fig2_sizes.pdf"), bbox_inches="tight")
    plt.close(fig)

    # -------------------------------------------------------------------------
    # Figure 3: Attack Outcomes (v1 vs v2) & Empirical Decoding Noise Margin
    # -------------------------------------------------------------------------
    atk = results["attacks"]
    noise = results["validation"]["noise_analysis"]

    fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.5))
    atk_labels = [
        "Linear Decomp.\n(v1 Exact)",
        "Linear Decomp.\n(v2 Noisy)",
        "CCA Malleability\n(v2 Raw PKE)",
        "CCA Malleability\n(v2 FO-KEM)",
        "Nonce Reuse\n(v2 Bad RNG)",
    ]
    atk_rates = [
        atk["v1_linear_decomp"]["success_rate"] * 100.0,
        atk["v2_linear_decomp"]["success_rate"] * 100.0,
        atk["cca_malleability"]["raw_pke_bitflip_success_rate"] * 100.0,
        atk["cca_malleability"]["fo_kem_forgery_rate"] * 100.0,
        atk["weak_randomness_reuse"]["xor_recovery_rate"] * 100.0,
    ]
    atk_colors = [CRIMSON, TEAL, AMBER, TEAL, CRIMSON]
    xb = np.arange(len(atk_labels))
    bars_a = axes[0].bar(xb, atk_rates, color=atk_colors, width=0.58, alpha=0.9)
    axes[0].set_xticks(xb)
    axes[0].set_xticklabels(atk_labels, fontsize=7.3)
    axes[0].set_ylabel("Attack Success Rate (%)")
    axes[0].set_ylim(0, 118)
    axes[0].set_title("A. Adversarial Attack Simulation Outcomes")
    for bar, val in zip(bars_a, atk_rates):
        axes[0].text(bar.get_x() + bar.get_width() / 2, val + 2.5, f"{val:.0f}%",
                     ha="center", va="bottom", fontsize=8, fontweight="bold")

    # Right panel: Noise distribution vs +/- q/4 threshold
    edges = np.array(noise["hist_edges"])
    centers = 0.5 * (edges[:-1] + edges[1:])
    counts = np.array(noise["hist_counts"])
    axes[1].bar(centers, counts, width=(edges[1] - edges[0]) * 0.9, color=NAVY, alpha=0.72, label="Empirical Noise")
    xs_g = np.linspace(-500, 500, 300)
    sig = noise["empirical_std"]
    gauss = (1.0 / (sig * np.sqrt(2 * np.pi))) * np.exp(-0.5 * (xs_g / sig) ** 2)
    axes[1].plot(xs_g, gauss, color=CRIMSON, lw=1.6, label=f"Gaussian Fit ($\\sigma={sig:.1f}$)")
    axes[1].axvline(-noise["empirical_max_abs"], color=AMBER, ls=":", lw=1.2,
                    label=f"Max |err| = {noise['empirical_max_abs']} (vs. $q/4=832$)")
    axes[1].axvline(noise["empirical_max_abs"], color=AMBER, ls=":", lw=1.2)
    axes[1].set_xlabel("Centered Post-Decryption Noise (mod 3329)")
    axes[1].set_ylabel("Probability Density")
    axes[1].set_title("B. TWIST-768 Decryption Noise Distribution")
    axes[1].legend(frameon=False, fontsize=7.6, loc="upper right")

    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "fig3_attacks_noise.pdf"), bbox_inches="tight")
    plt.close(fig)

    # -------------------------------------------------------------------------
    # Figure 4: Ciphertext Byte Uniformity & Core-SVP Security Scaling
    # -------------------------------------------------------------------------
    stat_r = results["validation"]["statistical_randomness"]
    core = atk["core_svp_estimates"]

    fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.4))
    byte_counts = np.array(stat_r["ct_byte_counts"])
    expected = byte_counts.mean()
    axes[0].bar(np.arange(256), byte_counts, width=1.0, color=SLATE, alpha=0.8)
    axes[0].axhline(expected, color=CRIMSON, ls="--", lw=1.3, label=f"Ideal Uniform ({expected:.1f})")
    axes[0].set_xlabel("Byte Value (0–255)")
    axes[0].set_ylabel("Observed Frequency")
    axes[0].set_title(f"A. Ciphertext Byte Uniformity ($H={stat_r['ct_shannon_entropy_bits_per_byte']:.4f}$ b/B)")
    axes[0].legend(frameon=False, loc="lower right")

    p_names = ["TWIST-512", "TWIST-768", "TWIST-1024"]
    c_bits = [core[p]["classical_core_svp_bits"] for p in p_names]
    q_bits = [core[p]["quantum_core_svp_bits"] for p in p_names]
    xc = np.arange(len(p_names))
    w = 0.32
    b1 = axes[1].bar(xc - w / 2, c_bits, width=w, color=NAVY, label="Classical Core-SVP (0.292$\\beta$)")
    b2 = axes[1].bar(xc + w / 2, q_bits, width=w, color=TEAL, label="Quantum Core-SVP (0.265$\\beta$)")
    axes[1].axhline(128, color=SLATE, ls=":", lw=1.0, alpha=0.7)
    axes[1].axhline(192, color=SLATE, ls=":", lw=1.0, alpha=0.7)
    axes[1].axhline(256, color=SLATE, ls=":", lw=1.0, alpha=0.7)
    for bar, val in zip(b1, c_bits):
        axes[1].text(bar.get_x() + bar.get_width() / 2, val + 4, f"{val:.0f}", ha="center", va="bottom", fontsize=8)
    for bar, val in zip(b2, q_bits):
        axes[1].text(bar.get_x() + bar.get_width() / 2, val + 4, f"{val:.0f}", ha="center", va="bottom", fontsize=8)
    axes[1].set_xticks(xc)
    axes[1].set_xticklabels(p_names)
    axes[1].set_ylabel("Estimated Security (bits)")
    axes[1].set_ylim(0, 310)
    axes[1].set_title("B. Estimated Core-SVP Security vs. Parameter Set")
    axes[1].legend(frameon=False, loc="upper left", fontsize=7.8)

    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "fig4_entropy_security.pdf"), bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    t_start = time.perf_counter()
    print("=== [1/3] Running Mathematical & Statistical Validation ===")
    val_res = validation.run_all_validations()
    print("  Algebra axioms:", val_res["algebra_axioms"])
    print("  Correctness:", val_res["correctness"])
    print(f"  Noise (TWIST-768): std={val_res['noise_analysis']['empirical_std']:.2f}, "
          f"max={val_res['noise_analysis']['empirical_max_abs']}, "
          f"margin={val_res['noise_analysis']['margin_in_sigmas']:.2f} sigma, "
          f"approx log2(DFR)={val_res['noise_analysis']['approx_log2_dfr']:.1f}")
    print(f"  Ciphertext Shannon H={val_res['statistical_randomness']['ct_shannon_entropy_bits_per_byte']:.5f} b/B, "
          f"chi2 p={val_res['statistical_randomness']['ct_chi2_p_value']:.4f}, "
          f"avalanche={val_res['statistical_randomness']['avalanche_mean_flip_ratio']*100:.2f}%")

    print("\n=== [2/3] Running Adversarial Cryptanalysis Suite ===")
    atk_res = attacks.run_all_attacks()
    print(f"  v1 Linear Decomp Attack: {atk_res['v1_linear_decomp']['successes']}/{atk_res['v1_linear_decomp']['trials']} "
          f"({atk_res['v1_linear_decomp']['success_rate']*100:.1f}%) in {atk_res['v1_linear_decomp']['mean_time_ms']:.2f} ms")
    print(f"  v2 Linear Decomp Attack: {atk_res['v2_linear_decomp']['successes']}/{atk_res['v2_linear_decomp']['trials']} "
          f"(bit agree={atk_res['v2_linear_decomp']['mean_bit_agreement']*100:.2f}%)")
    print(f"  CCA Malleability: raw PKE={atk_res['cca_malleability']['raw_pke_bitflip_success_rate']*100:.1f}%, "
          f"FO-KEM={atk_res['cca_malleability']['fo_kem_forgery_rate']*100:.1f}%")
    print(f"  Weak RNG Reuse XOR recovery: {atk_res['weak_randomness_reuse']['xor_recovery_rate']*100:.1f}%")
    print(f"  Timing Side-Channel Welch t={atk_res['timing_side_channel']['welch_t_stat']:.3f} "
          f"(p={atk_res['timing_side_channel']['p_value']:.4f})")
    for k_name, est in atk_res["core_svp_estimates"].items():
        print(f"  Core-SVP {k_name}: beta={est['bkz_blocksize_beta']}, "
              f"classical={est['classical_core_svp_bits']}b, quantum={est['quantum_core_svp_bits']}b")

    print("\n=== [3/3] Running Benchmarks (TWIST-KEM v2 vs RSA-2048/3072/4096) ===")
    bench_res = benchmarks.run_all_benchmarks()
    for k_name in ["TWIST-512", "TWIST-768", "TWIST-1024", "RSA-2048", "RSA-3072", "RSA-4096"]:
        r = bench_res[k_name]
        print(f"  {k_name:10s} | KG={r['keygen']['mean_ms']:7.2f} ms | "
              f"Enc={r['encaps']['mean_ms']:6.2f} ms | Dec={r['decaps']['mean_ms']:6.2f} ms | "
              f"PK={r['pk_bytes']:4d}B SK={r['sk_bytes']:4d}B CT={r['ct_bytes']:4d}B")

    results = {
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor(),
            "numpy": np.__version__,
        },
        "validation": val_res,
        "attacks": atk_res,
        "benchmarks": bench_res,
        "total_runtime_s": round(time.perf_counter() - t_start, 2),
    }

    res_path = os.path.join(OUT_DIR, "results.json")
    with open(res_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\nSaved full experimental results to {res_path}")

    generate_charts(results, OUT_DIR)
    print(f"Generated 4 PDF figures in {OUT_DIR}")
    print(f"Total experiment runtime: {results['total_runtime_s']} s")


if __name__ == "__main__":
    main()

"""Performance benchmark for SecureShare across controlled payload sizes.

Measures hybrid encrypt+sign and verify+decrypt latency (ms) and throughput (MB/s)
across 1 KB, 100 KB, 1 MB, and 10 MB payloads with 20 repetitions each.
"""

from __future__ import annotations

import csv
import json
import os
import platform
import statistics
import time
from pathlib import Path

import cryptography
import matplotlib.pyplot as plt

from src.crypto_engine import decrypt_bytes, encrypt_bytes
from src.keys import generate_rsa_keypair


PAYLOAD_SIZES = [
    ("1 KB", 1024),
    ("100 KB", 100 * 1024),
    ("1 MB", 1024 * 1024),
    ("10 MB", 10 * 1024 * 1024),
]
REPETITIONS = 20


def run_benchmark(results_dir: Path) -> dict:
    results_dir.mkdir(parents=True, exist_ok=True)
    alice_priv, alice_pub = generate_rsa_keypair(2048)
    bob_priv, bob_pub = generate_rsa_keypair(2048)

    # Measure RSA-2048 key generation separately (5 trials)
    keygen_times_ms = []
    for _ in range(5):
        t0 = time.perf_counter()
        generate_rsa_keypair(2048)
        keygen_times_ms.append((time.perf_counter() - t0) * 1000.0)

    rows = []
    for label, size_bytes in PAYLOAD_SIZES:
        payload = os.urandom(size_bytes)
        enc_times_ms = []
        dec_times_ms = []

        # Warm-up iteration
        pkg = encrypt_bytes(payload, bob_pub, alice_priv, f"bench_{label}.bin", "alice", "bob")
        decrypt_bytes(pkg, bob_priv, alice_pub, "bob", "alice")

        for _ in range(REPETITIONS):
            t0 = time.perf_counter()
            pkg = encrypt_bytes(payload, bob_pub, alice_priv, f"bench_{label}.bin", "alice", "bob")
            enc_times_ms.append((time.perf_counter() - t0) * 1000.0)

            t1 = time.perf_counter()
            recovered, _ = decrypt_bytes(pkg, bob_priv, alice_pub, "bob", "alice")
            dec_times_ms.append((time.perf_counter() - t1) * 1000.0)
            assert len(recovered) == size_bytes

        enc_mean = statistics.mean(enc_times_ms)
        enc_std = statistics.stdev(enc_times_ms)
        dec_mean = statistics.mean(dec_times_ms)
        dec_std = statistics.stdev(dec_times_ms)

        size_mb = size_bytes / (1024.0 * 1024.0)
        enc_tp = size_mb / (enc_mean / 1000.0)
        dec_tp = size_mb / (dec_mean / 1000.0)

        rows.append(
            {
                "size_label": label,
                "size_bytes": size_bytes,
                "repetitions": REPETITIONS,
                "enc_mean_ms": round(enc_mean, 3),
                "enc_std_ms": round(enc_std, 3),
                "dec_mean_ms": round(dec_mean, 3),
                "dec_std_ms": round(dec_std, 3),
                "enc_throughput_mbs": round(enc_tp, 2),
                "dec_throughput_mbs": round(dec_tp, 2),
            }
        )

    env_info = {
        "os": platform.platform(),
        "python_version": platform.python_version(),
        "cryptography_version": cryptography.__version__,
        "cpu_count": os.cpu_count(),
        "rsa_keygen_mean_ms": round(statistics.mean(keygen_times_ms), 2),
        "rsa_keygen_std_ms": round(statistics.stdev(keygen_times_ms), 2),
    }

    summary = {"environment": env_info, "benchmarks": rows}

    # Save JSON and CSV
    (results_dir / "benchmark_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    with (results_dir / "benchmark_results.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    # Generate publication-quality chart
    labels = [r["size_label"] for r in rows]
    enc_ms = [r["enc_mean_ms"] for r in rows]
    dec_ms = [r["dec_mean_ms"] for r in rows]
    enc_tp = [r["enc_throughput_mbs"] for r in rows]
    dec_tp = [r["dec_throughput_mbs"] for r in rows]

    plt.rcParams.update({"font.family": "serif", "font.size": 9})
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.2, 2.8), dpi=300)

    x = range(len(labels))
    width = 0.35

    ax1.bar([i - width / 2 for i in x], enc_ms, width, label="Encrypt + Sign", color="#1F4E79")
    ax1.bar([i + width / 2 for i in x], dec_ms, width, label="Verify + Decrypt", color="#4F81BD")
    ax1.set_xticks(list(x))
    ax1.set_xticklabels(labels)
    ax1.set_ylabel("Mean Latency (ms)")
    ax1.set_title("(a) Processing Latency")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(frameon=False, fontsize=8)

    ax2.plot(labels, enc_tp, marker="o", linewidth=2, label="Encrypt + Sign", color="#1F4E79")
    ax2.plot(labels, dec_tp, marker="s", linewidth=2, label="Verify + Decrypt", color="#C0504D")
    ax2.set_ylabel("Throughput (MB/s)")
    ax2.set_title("(b) Effective Throughput")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.legend(frameon=False, fontsize=8)

    plt.tight_layout()
    fig.savefig(results_dir / "performance_chart.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    return summary


if __name__ == "__main__":
    out = Path("results")
    data = run_benchmark(out)
    print(json.dumps(data, indent=2))

# SecureShare: Hybrid Cryptographic File Sharing System

**Course:** Cryptography and Information Security (`MKL1304132`) — Department of Informatics Engineering, University of Mataram  
**Student Name:** `[Your Full Name]`  
**Student ID (NIM):** `[Your Student ID]`  
**Version / Tag:** `v1.0.0`

---

## 1. Objectives

SecureShare is a lightweight, command-line hybrid cryptographic file sharing prototype designed to protect files exchanged over untrusted networks or cloud storage. Its primary goals are:

1. **Confidentiality:** Ensure only the designated recipient holding the matching private key can read the file payload.
2. **Integrity and Authenticity:** Detect any single-byte modification to the ciphertext, authentication tag, wrapped key, nonce, or file metadata.
3. **Sender Authentication and Non-Repudiation:** Cryptographically bind each package to the sender's identity using an Encrypt-then-Sign construction.
4. **Empirical Evaluation:** Verify security properties through automated negative testing and quantify latency and throughput across controlled file sizes.

---

## 2. Cryptographic Mechanisms and Parameters

SecureShare relies exclusively on the audited Python `cryptography` (OpenSSL-backed) library—no custom cryptographic primitives are implemented.

| Security Function | Algorithm | Key / Parameter Configuration | Role in SecureShare |
| :--- | :--- | :--- | :--- |
| Authenticated Encryption | **AES-256-GCM** | 256-bit random DEK per file, 96-bit CSPRNG nonce (`os.urandom(12)`), 128-bit GCM tag | Encrypts file payload and authenticates canonical JSON header as AAD |
| Key Encapsulation | **RSA-2048-OAEP** | 2048-bit modulus, `e = 65537`, MGF1-SHA256, SHA-256 | Wraps the per-file AES-256 DEK under the recipient's public key |
| Digital Signature | **RSA-2048-PSS** | 2048-bit modulus, MGF1-SHA256, SHA-256, max salt length | Signs SHA-256 transcript digest (header + wrapped key + nonce + ciphertext + tag) |
| Integrity Hashing | **SHA-256** | 256-bit digest | Hashes original plaintext (stored in AAD) and builds the canonical signing transcript |

---

## 3. System Architecture

![SecureShare System Architecture](docs/architecture.png)

**Package Lifecycle:**
- **Sender (Encrypt-then-Sign):** Generates a fresh 256-bit AES DEK and 96-bit nonce, builds a canonical JSON header (filename, sender/recipient IDs, UTC timestamp, plaintext size, and SHA-256 digest), encrypts the payload with AES-256-GCM using the canonical header as AAD, wraps the DEK with the recipient's RSA-2048-OAEP public key, and signs the SHA-256 digest of all package components with the sender's RSA-2048-PSS private key.
- **Recipient (Verify-then-Decrypt):** Enforces optional expected sender/recipient IDs, verifies the RSA-PSS signature first (preventing unauthenticated decryption attempts), unwraps the DEK with the recipient's RSA private key, authenticates the AAD and 128-bit GCM tag while decrypting, and confirms the decrypted plaintext SHA-256 matches the header.

---

## 4. Repository Structure

```text
secureshare/
├── src/
│   ├── __init__.py
│   ├── keys.py              # RSA-2048 key generation and PEM persistence
│   ├── crypto_engine.py     # Hybrid AES-GCM + RSA-OAEP + RSA-PSS engine
│   └── cli.py               # CLI entry point (keygen, encrypt, decrypt, inspect)
├── tests/
│   ├── test_secureshare.py  # 10 functional and negative security tests
│   └── benchmark.py         # Performance benchmark (1 KB to 10 MB, 20 reps)
├── results/
│   ├── test_report.txt      # Actual unittest output
│   ├── benchmark_results.csv
│   ├── benchmark_summary.json
│   └── performance_chart.png
├── docs/
│   └── architecture.png     # System architecture diagram
├── examples/
│   ├── sample_input.txt
│   └── run_demo.sh
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## 5. Prerequisites, Installation, and Configuration

- **Python:** 3.10 or newer
- **Dependencies:** `cryptography>=38.0.0`, `matplotlib>=3.7.0`

```bash
python3 -m venv .venv
source .venv/bin/activate      # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Optional environment configuration can be copied from `.env.example` to `.env` (`.env` and `*.pem` files are excluded by `.gitignore` so private keys and secrets are never committed).

---

## 6. User Manual (CLI Usage)

### 6.1 Generate Key Pairs
```bash
python3 -m src.cli keygen --name alice --out-dir keys
python3 -m src.cli keygen --name bob --out-dir keys
```
*(Optional: add `--passphrase "YourStrongPassphrase"` to encrypt the private key at rest in PKCS#8 PEM format.)*

### 6.2 Encrypt and Sign a File
```bash
python3 -m src.cli encrypt \
  --input examples/sample_input.txt \
  --output sample.sspkg \
  --recipient-pub keys/bob_public.pem \
  --sender-priv keys/alice_private.pem \
  --sender-id alice \
  --recipient-id bob
```

### 6.3 Inspect Package Metadata
```bash
python3 -m src.cli inspect --input sample.sspkg
```

### 6.4 Verify and Decrypt a Package
```bash
python3 -m src.cli decrypt \
  --input sample.sspkg \
  --output recovered.txt \
  --recipient-priv keys/bob_private.pem \
  --sender-pub keys/alice_public.pem \
  --expect-sender alice \
  --expect-recipient bob
```

---

## 7. Testing and Benchmark Reproduction

Run all 10 automated functional and security tests:
```bash
python3 -m unittest discover -s tests -v
```

Run the end-to-end CLI demo:
```bash
sh examples/run_demo.sh
```

Reproduce performance benchmarks (1 KB, 100 KB, 1 MB, 10 MB × 20 repetitions):
```bash
python3 -m tests.benchmark
```

Recorded outputs are stored in `results/test_report.txt`, `results/benchmark_results.csv`, `results/benchmark_summary.json`, and `results/performance_chart.png`.

---

## 8. Security Limitations

1. **No Public Key Infrastructure (PKI):** Public keys are assumed to be exchanged out-of-band; the prototype does not validate X.509 certificate chains or revocation lists (CRLs/OCSP).
2. **In-Memory Processing:** Entire file payloads are read into RAM and Base64-encoded in JSON, which adds ~33% storage overhead and limits practical single-file sizes compared to chunked streaming encryption.
3. **Unencrypted Metadata:** Header fields (`filename`, `sender_id`, `recipient_id`, `timestamp_utc`) are authenticated via AAD and RSA-PSS but remain visible to observers.
4. **No Post-Quantum Resistance:** RSA-2048 is vulnerable to large-scale quantum computers (Shor's algorithm); future work should migrate key encapsulation and signatures to ML-KEM and ML-DSA.

---

## 9. AI Assistance Disclosure

In accordance with course academic integrity guidelines, AI assistance (Gemini) was used as a development and writing aid for structuring code modules, drafting test scaffolding, and refining technical documentation. All source code, cryptographic parameters, automated security tests, and benchmark measurements were executed, verified, and reviewed independently.

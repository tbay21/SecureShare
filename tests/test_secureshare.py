"""Automated functional and security test suite for SecureShare.

Covers all required RTM test scenarios:
1. Normal functionality (round-trip file encryption/decryption & SHA-256 match)
2. Wrong key / unauthorized recipient rejection
3. Data, authentication tag, and signature tampering detection
4. Application-specific threats (metadata/AAD tampering, sender impersonation,
   recipient mismatch, nonce uniqueness across identical plaintexts)
"""

from __future__ import annotations

import base64
import copy
import hashlib
import tempfile
import unittest
from pathlib import Path

from src.crypto_engine import (
    IntegrityVerificationError,
    KeyDecapsulationError,
    SignatureVerificationError,
    decrypt_bytes,
    decrypt_file,
    encrypt_bytes,
    encrypt_file,
)
from src.keys import generate_rsa_keypair, load_private_key, load_public_key, save_keypair


def _flip_first_byte_b64(b64_str: str) -> str:
    raw = bytearray(base64.b64decode(b64_str.encode("ascii")))
    raw[0] ^= 0xFF
    return base64.b64encode(bytes(raw)).decode("ascii")


def _flip_last_byte_b64(b64_str: str) -> str:
    raw = bytearray(base64.b64decode(b64_str.encode("ascii")))
    raw[-1] ^= 0xFF
    return base64.b64encode(bytes(raw)).decode("ascii")


class TestSecureShare(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.alice_priv, cls.alice_pub = generate_rsa_keypair(2048)
        cls.bob_priv, cls.bob_pub = generate_rsa_keypair(2048)
        cls.eve_priv, cls.eve_pub = generate_rsa_keypair(2048)
        cls.sample_data = (
            b"Confidential financial report Q4 - University of Mataram Cryptography Lab.\n"
            * 16
        )

    # 1. Normal functionality
    def test_01_normal_round_trip_file(self) -> None:
        """Valid sender/recipient keys produce exact plaintext and matching SHA-256."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_file = tmp_path / "report.txt"
            pkg_file = tmp_path / "report.sspkg"
            out_file = tmp_path / "recovered.txt"
            src_file.write_bytes(self.sample_data)

            enc_header = encrypt_file(
                src_file, pkg_file, self.bob_pub, self.alice_priv, "alice", "bob"
            )
            dec_header = decrypt_file(
                pkg_file, out_file, self.bob_priv, self.alice_pub, "bob", "alice"
            )

            recovered = out_file.read_bytes()
            self.assertEqual(recovered, self.sample_data)
            self.assertEqual(
                hashlib.sha256(recovered).hexdigest(), enc_header["plaintext_sha256"]
            )
            self.assertEqual(dec_header["filename"], "report.txt")

    def test_02_key_persistence_with_passphrase(self) -> None:
        """Encrypted PEM private key loads with correct passphrase and rejects wrong one."""
        with tempfile.TemporaryDirectory() as tmp:
            priv_p = Path(tmp) / "alice_priv.pem"
            pub_p = Path(tmp) / "alice_pub.pem"
            save_keypair(self.alice_priv, priv_p, pub_p, passphrase=b"S3curePass!")

            loaded_priv = load_private_key(priv_p, passphrase=b"S3curePass!")
            loaded_pub = load_public_key(pub_p)
            self.assertEqual(loaded_priv.key_size, 2048)
            self.assertEqual(loaded_pub.key_size, 2048)

            with self.assertRaises(ValueError):
                load_private_key(priv_p, passphrase=b"WrongPass")

    # 2. Wrong key / credentials
    def test_03_wrong_recipient_private_key_rejected(self) -> None:
        """Unauthorized recipient (Eve) cannot unwrap the AES-256 DEK."""
        pkg = encrypt_bytes(self.sample_data, self.bob_pub, self.alice_priv, "doc.txt", "alice", "bob")
        with self.assertRaises(KeyDecapsulationError):
            decrypt_bytes(pkg, self.eve_priv, self.alice_pub)

    def test_04_wrong_sender_public_key_rejected(self) -> None:
        """Verifying with an imposter sender public key fails RSA-PSS check."""
        pkg = encrypt_bytes(self.sample_data, self.bob_pub, self.alice_priv, "doc.txt", "alice", "bob")
        with self.assertRaises(SignatureVerificationError):
            decrypt_bytes(pkg, self.bob_priv, self.eve_pub)

    # 3. Data, tag, and signature tampering
    def test_05_ciphertext_tampering_detected(self) -> None:
        """Flipping 1 byte in ciphertext is caught prior to decryption."""
        pkg = encrypt_bytes(self.sample_data, self.bob_pub, self.alice_priv, "doc.txt", "alice", "bob")
        tampered = copy.deepcopy(pkg)
        tampered["ciphertext_b64"] = _flip_first_byte_b64(tampered["ciphertext_b64"])
        with self.assertRaises(SignatureVerificationError):
            decrypt_bytes(tampered, self.bob_priv, self.alice_pub)

    def test_06_gcm_tag_tampering_detected_even_if_resigned(self) -> None:
        """Flipping 1 byte in the 128-bit GCM tag fails AES-GCM authentication even if re-signed."""
        pkg = encrypt_bytes(self.sample_data, self.bob_pub, self.alice_priv, "doc.txt", "alice", "bob")
        # Simulate attacker modifying GCM tag (last 16 bytes of ciphertext_with_tag) and signing with own key
        tampered = copy.deepcopy(pkg)
        tampered["ciphertext_b64"] = _flip_last_byte_b64(tampered["ciphertext_b64"])
        from src.crypto_engine import _b64d, _b64e, _signing_digest
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        digest = _signing_digest(
            tampered["header"],
            _b64d(tampered["wrapped_key_b64"]),
            _b64d(tampered["nonce_b64"]),
            _b64d(tampered["ciphertext_b64"]),
        )
        tampered["signature_b64"] = _b64e(
            self.eve_priv.sign(
                digest,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )
        )
        # Even if Eve's public key were trusted, AES-GCM tag rejects the corrupted ciphertext/tag
        with self.assertRaises(IntegrityVerificationError):
            decrypt_bytes(tampered, self.bob_priv, self.eve_pub)

    def test_07_signature_tampering_detected(self) -> None:
        """Flipping 1 byte in the RSA-PSS signature fails verification."""
        pkg = encrypt_bytes(self.sample_data, self.bob_pub, self.alice_priv, "doc.txt", "alice", "bob")
        tampered = copy.deepcopy(pkg)
        tampered["signature_b64"] = _flip_first_byte_b64(tampered["signature_b64"])
        with self.assertRaises(SignatureVerificationError):
            decrypt_bytes(tampered, self.bob_priv, self.alice_pub)

    # 4. Application-specific threats
    def test_08_metadata_aad_tampering_detected(self) -> None:
        """Altering filename or recipient_id in header breaks both signature and AAD."""
        pkg = encrypt_bytes(self.sample_data, self.bob_pub, self.alice_priv, "invoice.pdf", "alice", "bob")
        tampered = copy.deepcopy(pkg)
        tampered["header"]["filename"] = "malicious.exe"
        with self.assertRaises(SignatureVerificationError):
            decrypt_bytes(tampered, self.bob_priv, self.alice_pub)

    def test_09_recipient_identity_mismatch_rejected(self) -> None:
        """Package addressed to 'charlie' is rejected when Bob enforces expected_recipient_id='bob'."""
        pkg = encrypt_bytes(self.sample_data, self.bob_pub, self.alice_priv, "memo.txt", "alice", "charlie")
        with self.assertRaises(IntegrityVerificationError):
            decrypt_bytes(pkg, self.bob_priv, self.alice_pub, expected_recipient_id="bob")

    def test_10_nonce_and_ciphertext_uniqueness(self) -> None:
        """Encrypting identical plaintext twice yields distinct nonces, wrapped keys, and ciphertexts."""
        pkg1 = encrypt_bytes(self.sample_data, self.bob_pub, self.alice_priv, "same.txt", "alice", "bob")
        pkg2 = encrypt_bytes(self.sample_data, self.bob_pub, self.alice_priv, "same.txt", "alice", "bob")
        self.assertNotEqual(pkg1["nonce_b64"], pkg2["nonce_b64"])
        self.assertNotEqual(pkg1["wrapped_key_b64"], pkg2["wrapped_key_b64"])
        self.assertNotEqual(pkg1["ciphertext_b64"], pkg2["ciphertext_b64"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Core hybrid cryptographic engine for SecureShare.

Cryptographic design:
- Symmetric payload encryption : AES-256-GCM (fresh 256-bit DEK, 96-bit CSPRNG nonce, 128-bit tag)
- Key encapsulation            : RSA-2048-OAEP with MGF1-SHA256 and SHA-256
- Digital signature            : RSA-2048-PSS with MGF1-SHA256 (Encrypt-then-Sign)
- Integrity hashing            : SHA-256 over plaintext and canonical package transcript
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


PACKAGE_VERSION = "1.0"
AES_KEY_BYTES = 32   # 256-bit Data Encryption Key (DEK)
GCM_NONCE_BYTES = 12 # 96-bit nonce (NIST SP 800-38D recommendation)
GCM_TAG_BYTES = 16   # 128-bit authentication tag


class SecureShareError(Exception):
    """Base exception for SecureShare cryptographic verification failures."""


class SignatureVerificationError(SecureShareError):
    """Raised when the sender's RSA-PSS signature fails verification."""


class KeyDecapsulationError(SecureShareError):
    """Raised when RSA-OAEP decryption of the wrapped DEK fails."""


class IntegrityVerificationError(SecureShareError):
    """Raised when AES-GCM authentication or SHA-256 verification fails."""


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _canonical_json(obj: Dict[str, Any]) -> bytes:
    """Deterministic UTF-8 JSON encoding for AAD and signature transcripts."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _signing_digest(header: Dict[str, Any], wrapped_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Compute SHA-256 transcript digest binding header, wrapped key, nonce, and ciphertext."""
    hasher = hashlib.sha256()
    hasher.update(_canonical_json(header))
    hasher.update(wrapped_key)
    hasher.update(nonce)
    hasher.update(ciphertext)
    return hasher.digest()


def encrypt_bytes(
    plaintext: bytes,
    recipient_public_key: rsa.RSAPublicKey,
    sender_private_key: rsa.RSAPrivateKey,
    filename: str = "payload.bin",
    sender_id: str = "sender",
    recipient_id: str = "recipient",
) -> Dict[str, Any]:
    """Encrypt and sign raw bytes into a self-contained SecureShare package."""
    dek = AESGCM.generate_key(bit_length=AES_KEY_BYTES * 8)
    nonce = os.urandom(GCM_NONCE_BYTES)
    plaintext_sha256 = hashlib.sha256(plaintext).hexdigest()

    header: Dict[str, Any] = {
        "version": PACKAGE_VERSION,
        "cipher": "AES-256-GCM",
        "key_wrap": "RSA-OAEP-SHA256",
        "signature_alg": "RSA-PSS-SHA256",
        "filename": filename,
        "sender_id": sender_id,
        "recipient_id": recipient_id,
        "plaintext_size": len(plaintext),
        "plaintext_sha256": plaintext_sha256,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    aad = _canonical_json(header)

    aesgcm = AESGCM(dek)
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, aad)

    wrapped_key = recipient_public_key.encrypt(
        dek,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    transcript_digest = _signing_digest(header, wrapped_key, nonce, ciphertext_with_tag)
    signature = sender_private_key.sign(
        transcript_digest,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    return {
        "header": header,
        "wrapped_key_b64": _b64e(wrapped_key),
        "nonce_b64": _b64e(nonce),
        "ciphertext_b64": _b64e(ciphertext_with_tag),
        "signature_b64": _b64e(signature),
    }


def decrypt_bytes(
    package: Dict[str, Any],
    recipient_private_key: rsa.RSAPrivateKey,
    sender_public_key: rsa.RSAPublicKey,
    expected_recipient_id: Optional[str] = None,
    expected_sender_id: Optional[str] = None,
) -> Tuple[bytes, Dict[str, Any]]:
    """Verify signature, unwrap DEK, authenticate AAD/tag, and decrypt payload."""
    try:
        header = package["header"]
        wrapped_key = _b64d(package["wrapped_key_b64"])
        nonce = _b64d(package["nonce_b64"])
        ciphertext_with_tag = _b64d(package["ciphertext_b64"])
        signature = _b64d(package["signature_b64"])
    except (KeyError, ValueError, TypeError) as exc:
        raise IntegrityVerificationError(f"Malformed SecureShare package: {exc}") from exc

    if len(nonce) != GCM_NONCE_BYTES:
        raise IntegrityVerificationError("Invalid AES-GCM nonce length.")

    if expected_sender_id is not None and header.get("sender_id") != expected_sender_id:
        raise IntegrityVerificationError(
            f"Unexpected sender_id: got '{header.get('sender_id')}', expected '{expected_sender_id}'."
        )
    if expected_recipient_id is not None and header.get("recipient_id") != expected_recipient_id:
        raise IntegrityVerificationError(
            f"Unexpected recipient_id: got '{header.get('recipient_id')}', expected '{expected_recipient_id}'."
        )

    # Step 1: Verify RSA-PSS signature before decrypting (Encrypt-then-Sign)
    transcript_digest = _signing_digest(header, wrapped_key, nonce, ciphertext_with_tag)
    try:
        sender_public_key.verify(
            signature,
            transcript_digest,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
    except InvalidSignature as exc:
        raise SignatureVerificationError("RSA-PSS signature verification failed.") from exc

    # Step 2: Unwrap 256-bit DEK with recipient's RSA private key
    try:
        dek = recipient_private_key.decrypt(
            wrapped_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except ValueError as exc:
        raise KeyDecapsulationError(
            "RSA-OAEP key unwrapping failed (wrong recipient key or corrupted wrapped key)."
        ) from exc

    # Step 3: Decrypt and authenticate ciphertext + canonical header AAD
    aad = _canonical_json(header)
    aesgcm = AESGCM(dek)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, aad)
    except InvalidTag as exc:
        raise IntegrityVerificationError(
            "AES-256-GCM authentication tag verification failed."
        ) from exc

    # Step 4: Verify plaintext SHA-256 digest against authenticated header
    actual_sha256 = hashlib.sha256(plaintext).hexdigest()
    if actual_sha256 != header.get("plaintext_sha256"):
        raise IntegrityVerificationError("Plaintext SHA-256 digest mismatch.")

    return plaintext, header


def encrypt_file(
    input_path: Path,
    output_path: Path,
    recipient_public_key: rsa.RSAPublicKey,
    sender_private_key: rsa.RSAPrivateKey,
    sender_id: str = "sender",
    recipient_id: str = "recipient",
) -> Dict[str, Any]:
    """Read a file from disk, encrypt/sign it, and write the JSON package."""
    plaintext = input_path.read_bytes()
    package = encrypt_bytes(
        plaintext=plaintext,
        recipient_public_key=recipient_public_key,
        sender_private_key=sender_private_key,
        filename=input_path.name,
        sender_id=sender_id,
        recipient_id=recipient_id,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(package, indent=2), encoding="utf-8")
    return package["header"]


def decrypt_file(
    package_path: Path,
    output_path: Path,
    recipient_private_key: rsa.RSAPrivateKey,
    sender_public_key: rsa.RSAPublicKey,
    expected_recipient_id: Optional[str] = None,
    expected_sender_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify and decrypt a SecureShare JSON package back to disk."""
    package = json.loads(package_path.read_text(encoding="utf-8"))
    plaintext, header = decrypt_bytes(
        package=package,
        recipient_private_key=recipient_private_key,
        sender_public_key=sender_public_key,
        expected_recipient_id=expected_recipient_id,
        expected_sender_id=expected_sender_id,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(plaintext)
    return header

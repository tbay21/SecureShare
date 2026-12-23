"""RSA-2048 key management utilities for SecureShare."""

from pathlib import Path
from typing import Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


DEFAULT_KEY_SIZE = 2048
PUBLIC_EXPONENT = 65537


def generate_rsa_keypair(
    key_size: int = DEFAULT_KEY_SIZE,
) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Generate a fresh RSA private/public key pair."""
    if key_size < 2048:
        raise ValueError("RSA key size must be at least 2048 bits.")
    private_key = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT,
        key_size=key_size,
    )
    return private_key, private_key.public_key()


def save_keypair(
    private_key: rsa.RSAPrivateKey,
    private_path: Path,
    public_path: Path,
    passphrase: Optional[bytes] = None,
) -> None:
    """Persist an RSA key pair in PEM format."""
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)

    encryption = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_path.write_bytes(priv_pem)
    try:
        private_path.chmod(0o600)
    except OSError:
        pass
    public_path.write_bytes(pub_pem)


def load_private_key(
    private_path: Path, passphrase: Optional[bytes] = None
) -> rsa.RSAPrivateKey:
    """Load an RSA private key from a PEM file."""
    data = private_path.read_bytes()
    key = serialization.load_pem_private_key(data, password=passphrase)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("Loaded key is not an RSA private key.")
    return key


def load_public_key(public_path: Path) -> rsa.RSAPublicKey:
    """Load an RSA public key from a PEM file."""
    data = public_path.read_bytes()
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, rsa.RSAPublicKey):
        raise TypeError("Loaded key is not an RSA public key.")
    return key

"""Command-line interface for SecureShare."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from src.crypto_engine import SecureShareError, decrypt_file, encrypt_file
from src.keys import generate_rsa_keypair, load_private_key, load_public_key, save_keypair


def cmd_keygen(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    priv_path = out_dir / f"{args.name}_private.pem"
    pub_path = out_dir / f"{args.name}_public.pem"
    passphrase = args.passphrase.encode("utf-8") if args.passphrase else None

    priv, _ = generate_rsa_keypair(key_size=args.bits)
    save_keypair(priv, priv_path, pub_path, passphrase=passphrase)
    print(f"[OK] Generated RSA-{args.bits} keypair:")
    print(f"  Private key: {priv_path}")
    print(f"  Public key : {pub_path}")
    return 0


def cmd_encrypt(args: argparse.Namespace) -> int:
    passphrase = args.sender_passphrase.encode("utf-8") if args.sender_passphrase else None
    recipient_pub = load_public_key(Path(args.recipient_pub))
    sender_priv = load_private_key(Path(args.sender_priv), passphrase=passphrase)

    header = encrypt_file(
        input_path=Path(args.input),
        output_path=Path(args.output),
        recipient_public_key=recipient_pub,
        sender_private_key=sender_priv,
        sender_id=args.sender_id,
        recipient_id=args.recipient_id,
    )
    print(f"[OK] Encrypted and signed '{args.input}' -> '{args.output}'")
    print(f"  Plaintext size  : {header['plaintext_size']} bytes")
    print(f"  Plaintext SHA256: {header['plaintext_sha256']}")
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    passphrase = args.recipient_passphrase.encode("utf-8") if args.recipient_passphrase else None
    recipient_priv = load_private_key(Path(args.recipient_priv), passphrase=passphrase)
    sender_pub = load_public_key(Path(args.sender_pub))

    try:
        header = decrypt_file(
            package_path=Path(args.input),
            output_path=Path(args.output),
            recipient_private_key=recipient_priv,
            sender_public_key=sender_pub,
            expected_recipient_id=args.expect_recipient,
            expected_sender_id=args.expect_sender,
        )
    except SecureShareError as exc:
        print(f"[REJECTED] Security verification failed: {exc}", file=sys.stderr)
        return 1

    print(f"[OK] Verified and decrypted '{args.input}' -> '{args.output}'")
    print(f"  Original filename: {header['filename']}")
    print(f"  Sender ID        : {header['sender_id']}")
    print(f"  Plaintext SHA256 : {header['plaintext_sha256']}")
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    package = json.loads(Path(args.input).read_text(encoding="utf-8"))
    print(json.dumps(package.get("header", {}), indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secureshare",
        description="SecureShare: Hybrid AES-256-GCM + RSA-OAEP + RSA-PSS File Sharing CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_kg = sub.add_parser("keygen", help="Generate an RSA key pair in PEM format.")
    p_kg.add_argument("--name", required=True, help="Key prefix (e.g., alice, bob).")
    p_kg.add_argument("--out-dir", default="keys", help="Output directory for PEM files.")
    p_kg.add_argument("--bits", type=int, default=2048, help="RSA modulus size (default: 2048).")
    p_kg.add_argument("--passphrase", default=None, help="Optional private key passphrase.")
    p_kg.set_defaults(func=cmd_keygen)

    p_enc = sub.add_parser("encrypt", help="Encrypt and sign a file for a recipient.")
    p_enc.add_argument("--input", required=True, help="Path to plaintext file.")
    p_enc.add_argument("--output", required=True, help="Path to output .sspkg file.")
    p_enc.add_argument("--recipient-pub", required=True, help="Recipient RSA public key PEM.")
    p_enc.add_argument("--sender-priv", required=True, help="Sender RSA private key PEM.")
    p_enc.add_argument("--sender-passphrase", default=None, help="Sender key passphrase.")
    p_enc.add_argument("--sender-id", default="alice", help="Logical sender identifier.")
    p_enc.add_argument("--recipient-id", default="bob", help="Logical recipient identifier.")
    p_enc.set_defaults(func=cmd_encrypt)

    p_dec = sub.add_parser("decrypt", help="Verify signature and decrypt a package.")
    p_dec.add_argument("--input", required=True, help="Path to encrypted .sspkg file.")
    p_dec.add_argument("--output", required=True, help="Path to recovered plaintext file.")
    p_dec.add_argument("--recipient-priv", required=True, help="Recipient RSA private key PEM.")
    p_dec.add_argument("--sender-pub", required=True, help="Sender RSA public key PEM.")
    p_dec.add_argument("--recipient-passphrase", default=None, help="Recipient key passphrase.")
    p_dec.add_argument("--expect-sender", default=None, help="Require specific sender ID.")
    p_dec.add_argument("--expect-recipient", default=None, help="Require specific recipient ID.")
    p_dec.set_defaults(func=cmd_decrypt)

    p_ins = sub.add_parser("inspect", help="Display unencrypted header metadata of a package.")
    p_ins.add_argument("--input", required=True, help="Path to encrypted .sspkg file.")
    p_ins.set_defaults(func=cmd_inspect)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

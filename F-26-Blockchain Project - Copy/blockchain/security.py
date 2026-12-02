
"""Cryptographic security functions for MediChain."""

import base64
import hashlib
import json

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss


def canonical_json(data):
    """Convert data into consistent JSON bytes."""

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")


def sha256_hash(data):
    """Generate a SHA-256 hash."""

    if isinstance(data, bytes):
        raw_data = data

    elif isinstance(data, str):
        raw_data = data.encode("utf-8")

    else:
        raw_data = canonical_json(data)

    return hashlib.sha256(raw_data).hexdigest()


def generate_rsa_key_pair(bits=2048):
    """Generate an RSA public and private key pair."""

    if bits < 2048:
        raise ValueError(
            "RSA keys must be at least 2048 bits."
        )

    key = RSA.generate(bits)

    private_key = key.export_key().decode("utf-8")

    public_key = key.publickey().export_key().decode("utf-8")

    return private_key, public_key


def sign_payload(payload, private_key_pem):
    """Sign audit data using RSA-PSS and SHA-256."""

    key = RSA.import_key(private_key_pem)

    digest = SHA256.new(canonical_json(payload))

    signature = pss.new(key).sign(digest)

    return base64.b64encode(signature).decode("ascii")


def verify_signature(payload, signature_b64, public_key_pem):
    """Verify an RSA digital signature."""

    try:
        key = RSA.import_key(public_key_pem)

        signature = base64.b64decode(
            signature_b64,
            validate=True
        )

        digest = SHA256.new(canonical_json(payload))

        pss.new(key).verify(digest, signature)

        return True

    except (ValueError, TypeError, IndexError, KeyError):
        return False



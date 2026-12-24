"""Educational ML-KEM-768 + ML-DSA-65 authenticated encryption demo."""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_LABEL = b"ml-kem-ml-dsa-demo-v1"


@dataclass(frozen=True)
class Envelope:
    kem_ciphertext: bytes
    salt: bytes
    nonce: bytes
    ciphertext: bytes
    signature: bytes


def _derive_key(shared_secret: bytes, salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=PROTOCOL_LABEL,
    ).derive(shared_secret)


def _signed_payload(
    kem_ciphertext: bytes, salt: bytes, nonce: bytes, ciphertext: bytes
) -> bytes:
    parts = (PROTOCOL_LABEL, kem_ciphertext, salt, nonce, ciphertext)
    return b"".join(len(part).to_bytes(8, "big") + part for part in parts)


def seal_message(
    recipient_key: MLKEM768PublicKey,
    signing_key: MLDSA65PrivateKey,
    plaintext: bytes,
) -> Envelope:
    shared_secret, kem_ciphertext = recipient_key.encapsulate()
    salt = os.urandom(16)
    nonce = os.urandom(12)
    ciphertext = AESGCM(_derive_key(shared_secret, salt)).encrypt(
        nonce, plaintext, kem_ciphertext
    )
    signature = signing_key.sign(
        _signed_payload(kem_ciphertext, salt, nonce, ciphertext)
    )
    return Envelope(kem_ciphertext, salt, nonce, ciphertext, signature)


def open_message(
    recipient_key: MLKEM768PrivateKey,
    signing_key: MLDSA65PublicKey,
    envelope: Envelope,
) -> bytes:
    signing_key.verify(
        envelope.signature,
        _signed_payload(
            envelope.kem_ciphertext,
            envelope.salt,
            envelope.nonce,
            envelope.ciphertext,
        ),
    )
    shared_secret = recipient_key.decapsulate(envelope.kem_ciphertext)
    return AESGCM(_derive_key(shared_secret, envelope.salt)).decrypt(
        envelope.nonce, envelope.ciphertext, envelope.kem_ciphertext
    )


def main() -> None:
    recipient_key = MLKEM768PrivateKey.generate()
    signing_key = MLDSA65PrivateKey.generate()
    message = b"Post-quantum key establishment and signatures in Python."

    envelope = seal_message(recipient_key.public_key(), signing_key, message)
    recovered = open_message(
        recipient_key, signing_key.public_key(), envelope
    )

    print("ML-KEM-768: shared key established")
    print("ML-DSA-65: signature verified")
    print(f"AES-256-GCM: message recovered ({recovered == message})")


if __name__ == "__main__":
    main()

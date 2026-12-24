# ML-KEM + ML-DSA demo

A small Python starter project for **Bryan Womble** demonstrating post-quantum key establishment and signatures with the standardized algorithms ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204). AES-256-GCM encrypts the example message after HKDF derives a symmetric key from the ML-KEM shared secret.

## Requirements

- Python 3.10+
- `cryptography` 47.0.0 or newer with ML-KEM and ML-DSA support in its backend

## Run

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python demo.py
python -m unittest discover -s tests -v
```

The demo generates fresh, in-memory keys, seals a short example message, verifies its ML-DSA signature, and opens it. It does not write or print private keys or shared secrets.

## Important security note

This is an educational example, not a production protocol or a security audit. It does not provide key distribution or identity trust: the demo verifies against the signing public key supplied by the caller, which must be authenticated out of band in a real system. It also omits persistent key protection, replay handling, and operational hardening. Do not use it to protect real data without expert review.

- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

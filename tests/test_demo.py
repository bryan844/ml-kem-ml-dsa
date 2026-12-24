import unittest
from dataclasses import replace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from demo import open_message, seal_message


class ExchangeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.recipient_key = MLKEM768PrivateKey.generate()
        self.signing_key = MLDSA65PrivateKey.generate()
        self.message = b"test message"
        self.envelope = seal_message(
            self.recipient_key.public_key(), self.signing_key, self.message
        )

    def test_round_trip(self) -> None:
        recovered = open_message(
            self.recipient_key,
            self.signing_key.public_key(),
            self.envelope,
        )
        self.assertEqual(recovered, self.message)

    def test_tampered_envelope_is_rejected(self) -> None:
        changed = replace(
            self.envelope,
            ciphertext=self.envelope.ciphertext[:-1]
            + bytes([self.envelope.ciphertext[-1] ^ 1]),
        )
        with self.assertRaises(InvalidSignature):
            open_message(
                self.recipient_key,
                self.signing_key.public_key(),
                changed,
            )


if __name__ == "__main__":
    unittest.main()

"""Public synthetic v1 fixture. Keep it unchanged when adding new versions."""
import unittest
from unittest.mock import patch

from PIL import Image

from core import DecryptionError, ReferenceCipher, ReferenceImage


PACKET = bytes.fromhex(
    "494e454d017999405f41aa1dd142f01e7e8fa38046dfc1a2c8ca004e0695a47e"
    "29297e4aec6c5d197708bb9db1a4e02cf593989e37b2c418f07dd5e19e380fae"
    "0ef3516fe94ffb06dc061b6dedffa6bddb16cc99"
)


class PacketTests(unittest.TestCase):
    def setUp(self):
        image = Image.frombytes("RGB", (3, 2), bytes(range(18)))
        self.cipher = ReferenceCipher(ReferenceImage().process(image))

    def test_v1_unicode_and_canonical_equivalence(self):
        # The original encryption used composed é.
        self.assertEqual(self.cipher.decrypt(PACKET, "cafe\u0301"), "Hello سلام 🌍")

    def test_spaces_are_significant(self):
        with self.assertRaises(DecryptionError):
            self.cipher.decrypt(PACKET, "café ")

    def test_invalid_framing_skips_expensive_derivation(self):
        with patch("core.Argon2id") as derive:
            for data in (b"", PACKET[:64], b"X" + PACKET[1:], b"INEM\x02" + PACKET[5:]):
                with self.assertRaises(DecryptionError):
                    self.cipher.decrypt(data, "café")
            derive.assert_not_called()

    def test_authenticated_fields(self):
        for field, offset in (("salt", 5), ("nonce", 37), ("body", 49), ("tag", -1)):
            with self.subTest(field=field):
                altered = bytearray(PACKET)
                altered[offset] ^= 1
                with self.assertRaises(DecryptionError):
                    self.cipher.decrypt(bytes(altered), "café")

    def test_empty_text_and_fresh_randomness(self):
        first = self.cipher.encrypt("", "example")
        second = self.cipher.encrypt("", "example")
        self.assertEqual(len(first), 65)
        self.assertNotEqual(first[5:37], second[5:37])
        self.assertNotEqual(first[37:49], second[37:49])
        self.assertEqual(self.cipher.decrypt(first, "example"), "")

    def test_blank_phrase(self):
        for phrase in ("", " \t\n", "\u2003"):
            with self.assertRaises(ValueError):
                self.cipher.encrypt("text", phrase)

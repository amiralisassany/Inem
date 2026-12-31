import tempfile
import unittest
from pathlib import Path

from PIL import Image

from core import DecryptionError, ReferenceCipher, ReferenceImage, normalize


class ReferenceTests(unittest.TestCase):
    def test_strict_png_and_area_average(self):
        image = Image.new("RGB", (128, 128))
        image.putpixel((0, 0), (255, 8, 3))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.png"
            image.save(path)
            result = normalize(path)
            self.assertEqual(result.pixel(0, 0), (63, 2, 0))
            self.assertEqual(result.size, 12288)
            image.convert("RGBA").save(path)
            with self.assertRaises(ValueError):
                normalize(path)

    def test_recovery_and_authentication(self):
        image = Image.new("RGB", (128, 128))
        engine = ReferenceImage()
        sender = ReferenceCipher(engine.process(image))
        secret = sender.generate_secret()
        text = "Hello 🌎" # Emoji for test
        packet = sender.encrypt(text, secret)
        self.assertEqual(len(packet), 65 + len(text.encode()))
        self.assertNotEqual(packet, sender.encrypt(text, secret))
        reader = ReferenceCipher(engine.process(image))
        self.assertEqual(reader.decrypt(packet, secret), text)

        image.putpixel((0, 0), (1, 0, 0))
        changed = ReferenceCipher(engine.process(image))
        self.assertEqual(sender.reference.matrix, changed.reference.matrix)
        damaged = packet[:-1] + bytes([packet[-1] ^ 1])
        for cipher, data, phrase in [
            (changed, packet, secret),
            (reader, packet, secret + "!"),
            (reader, damaged, secret),
            (reader, packet[:20], secret),
        ]:
            with self.assertRaises(DecryptionError):
                cipher.decrypt(data, phrase)

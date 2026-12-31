import tempfile
import unittest
from pathlib import Path

from PIL import Image, PngImagePlugin

from core import NearestNormalizer, ReferenceConfig, ReferenceImage, normalize


class ImageTests(unittest.TestCase):
    def test_fractional_area(self):
        # Independent oracle: expand each pixel, then average whole blocks.
        for w, h, dx, dy in [(7, 3, 4, 5), (1, 1, 2, 7), (11, 13, 3, 2)]:
            raw = bytes((n * 71) % 256 for n in range(w * h * 3))
            image = Image.frombytes("RGB", (w, h), raw)
            result = ReferenceImage(ReferenceConfig(dx, dy)).process(image)
            large = image.resize((w * dx, h * dy), Image.Resampling.NEAREST)
            expected = bytearray()
            for y in range(0, large.height, h):
                for x in range(0, large.width, w):
                    block = large.crop((x, y, x + w, y + h)).tobytes()
                    expected.extend(sum(block[c::3]) // (w * h) for c in range(3))
            self.assertEqual(result.matrix, expected)
            self.assertEqual(image.tobytes(), raw)

    def test_layout_and_accessors(self):
        raw = bytes(range(18))
        image = Image.frombytes("RGB", (3, 2), raw)
        for strategy in (None, NearestNormalizer()):
            result = ReferenceImage(ReferenceConfig(3, 2), strategy).process(image)
            self.assertEqual(result.to_image().tobytes(), raw)
            self.assertEqual(result.pixel(1, 1), (12, 13, 14))
            self.assertEqual(result.channel(2), raw[2::3])
            self.assertEqual(list(result.pixels())[-1], (15, 16, 17))
            for xy in [(-1, 0), (0, -1), (3, 0), (0, 2)]:
                with self.assertRaises(IndexError):
                    result.pixel(*xy)
            with self.assertRaises(ValueError):
                result.channel(3)

    def test_invalid_dimensions(self):
        for bad in (0, -1, 1.5, True):
            with self.assertRaises(ValueError):
                ReferenceConfig(3, bad)

    def test_dimensions_in_fingerprint(self):
        engine = ReferenceImage()
        a, b = [engine.process(Image.new("RGB", size)) for size in [(2, 3), (3, 2)]]
        self.assertEqual(a.matrix, b.matrix)
        self.assertNotEqual(a.fingerprint, b.fingerprint)

    def test_metadata_and_compression(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "image.png"
            image = Image.new("RGB", (23, 19), (1, 2, 3))
            image.save(path, compress_level=0)
            first = normalize(path)
            info = PngImagePlugin.PngInfo()
            info.add_text("Comment", "ignored")
            image.save(path, compress_level=9, pnginfo=info)
            self.assertEqual(normalize(path), first)

    def test_unsupported_png_inputs(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "image.png"
            for mode in ("P", "L", "RGBA", "I;16"):
                Image.new(mode, (2, 2)).save(path)
                with self.assertRaises(ValueError):
                    normalize(path)
            image = Image.new("RGB", (2, 2))
            image.save(path, transparency=(0, 0, 0))
            with self.assertRaises(ValueError):
                normalize(path)
            image.save(path, save_all=True, append_images=[Image.new("RGB", (2, 2), "red")])
            with self.assertRaises(ValueError):
                normalize(path)

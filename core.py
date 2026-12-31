
import hashlib
import secrets
import unicodedata
import struct
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from PIL import Image
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


@dataclass(frozen=True, slots=True)
class ReferenceConfig:
    width: int = 64
    height: int = 64

    def __post_init__(self) -> None:
        if any(type(n) is not int or n <= 0 for n in self.dimensions):
            raise ValueError("Dimensions must be positive integers")

    @property
    def dimensions(self) -> tuple[int, int]:
        return self.width, self.height

    @property
    def pixel_count(self) -> int:
        return self.width * self.height

    @property
    def byte_count(self) -> int:
        return 3 * self.pixel_count


class Normalizer(ABC):
    @abstractmethod
    def normalize(self, image: Image.Image, config: ReferenceConfig) -> bytes:
        """Return row-major RGB bytes without modifying the source image."""


class Fingerprinter(ABC):
    @abstractmethod
    def compute(self, image: Image.Image) -> bytes:
        """Return a digest of the original image without modifying it."""


class SHA256Fingerprinter(Fingerprinter):
    def compute(self, image: Image.Image) -> bytes:
        digest = hashlib.sha256(struct.pack(">II", *image.size))
        digest.update(image.tobytes())
        return digest.digest()


class NearestNormalizer(Normalizer):
    def normalize(self, image: Image.Image, config: ReferenceConfig) -> bytes:
        return image.resize(config.dimensions, Image.Resampling.NEAREST).tobytes()


class AreaNormalizer(Normalizer):
    """Integer area averaging with a single floor division per channel."""

    @staticmethod
    def _span(length: int, cell: int, target: int) -> Iterator[tuple[int, int]]:
        """Yield indices and overlaps measured in 1/target source pixels."""
        left = cell * length
        right = left + length
        for index in range(left // target, (right - 1) // target + 1):
            start = max(left, index * target)
            end = min(right, (index + 1) * target)
            yield index, end - start

    def normalize(self, image: Image.Image, config: ReferenceConfig) -> bytes:
        width, height = image.size
        pixels = image.tobytes()
        columns = [
            tuple(self._span(width, x, config.width)) for x in range(config.width)
        ]
        output = bytearray()
        for y in range(config.height):
            totals = [0] * (3 * config.width)
            for row, dy in self._span(height, y, config.height):
                row_start = row * width * 3
                for x, overlaps in enumerate(columns):
                    red = green = blue = 0
                    for column, dx in overlaps:
                        offset = row_start + 3 * column
                        red += pixels[offset] * dx
                        green += pixels[offset + 1] * dx
                        blue += pixels[offset + 2] * dx
                    totals[3 * x] += red * dy
                    totals[3 * x + 1] += green * dy
                    totals[3 * x + 2] += blue * dy
            # The overlap weights on each axis sum to its source length.
            output.extend(value // (width * height) for value in totals)
        return bytes(output)


@dataclass(frozen=True, slots=True)
class ReferenceResult:
    matrix: bytes = field(repr=False)
    fingerprint: bytes = field(repr=False)
    config: ReferenceConfig

    def __post_init__(self) -> None:
        if not isinstance(self.matrix, bytes) or not isinstance(self.fingerprint, bytes):
            raise TypeError("Strategies must return bytes")
        if len(self.matrix) != self.config.byte_count:
            raise ValueError("Matrix length does not match configured dimensions")

    @property
    def fingerprint_hex(self) -> str:
        return self.fingerprint.hex()

    @property
    def size(self) -> int:
        return len(self.matrix)

    def pixel(self, x: int, y: int) -> tuple[int, int, int]:
        if not (0 <= x < self.config.width and 0 <= y < self.config.height):
            raise IndexError("Pixel outside matrix")
        return struct.unpack_from("3B", self.matrix, 3 * (y * self.config.width + x))

    def channel(self, index: int) -> bytes:
        """Return red (0), green (1), or blue (2) samples in row order."""
        if index not in (0, 1, 2):
            raise ValueError("Channel must be 0, 1 or 2")
        return self.matrix[index::3]

    def pixels(self) -> Iterator[tuple[int, int, int]]:
        return struct.iter_unpack("3B", self.matrix)

    def to_image(self) -> Image.Image:
        return Image.frombytes("RGB", self.config.dimensions, self.matrix)


class ReferenceImage:
    """Reusable engine. Inject custom strategies through the constructor."""

    def __init__(
        self,
        config: ReferenceConfig | None = None,
        normalizer: Normalizer | None = None,
        fingerprinter: Fingerprinter | None = None,
    ) -> None:
        self.config = ReferenceConfig() if config is None else config
        self.normalizer = AreaNormalizer() if normalizer is None else normalizer
        self.fingerprinter = SHA256Fingerprinter() if fingerprinter is None else fingerprinter

    def process(self, image: Image.Image) -> ReferenceResult:
        """Process stored RGB samples without orientation or color conversion."""
        if image.mode != "RGB" or min(image.size) <= 0:
            raise ValueError("Expected a nonempty RGB image")
        if "transparency" in image.info or getattr(image, "is_animated", False):
            raise ValueError("Transparency and animation are unsupported")
        return ReferenceResult(
            matrix=self.normalizer.normalize(image, self.config),
            fingerprint=self.fingerprinter.compute(image),
            config=self.config,
        )

    def process_png(self, path: str | Path) -> ReferenceResult:
        """Validate original PNG format before Pillow can reduce RGB16 to RGB8."""
        with open(path, "rb") as source:
            header = source.read(26)
            if (header[:16] != b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"
                    or header[24:26] != bytes((8, 2))):
                raise ValueError("Expected an 8-bit truecolor RGB PNG")
            source.seek(0)
            with Image.open(source, formats=["PNG"]) as image:
                if "loop" in image.info:
                    raise ValueError("Animated PNG is unsupported")
                return self.process(image)


def normalize(path: str | Path) -> ReferenceResult:
    """Shortcut for the default RGB64 v1 settings."""
    return ReferenceImage().process_png(path)


class DecryptionError(ValueError):
    """The packet is invalid or could not be authenticated."""


@dataclass(frozen=True, slots=True)
class ReferenceCipher:

    reference: ReferenceResult = field(repr=False)
    _HEADER = struct.Struct(">5s32s12s")
    _VERSION = b"INEM\x01"

    @staticmethod
    def generate_secret() -> str:
        """Return 64 random bytes encoded as URL-safe text. Store securely."""
        return secrets.token_urlsafe(64)

    def _cipher(self, phrase: str, salt: bytes) -> AESGCM:
        phrase = unicodedata.normalize("NFC", phrase)
        if not phrase.strip():
            raise ValueError("A nonblank passphrase is required")

        ref = self.reference
        context = hashlib.sha512(b"INEM/v1/reference")
        context.update(struct.pack(">II", *ref.config.dimensions))
        context.update(ref.matrix)
        context.update(ref.fingerprint)

        # Bind the image before the expensive step. Parameters are part of v1.
        material = Argon2id(
            salt=salt, length=64, iterations=3, lanes=4,
            memory_cost=256 * 1024,  # KiB
            ad=context.digest(),
        ).derive(phrase.encode("utf-8"))
        key = HKDF(
            algorithm=hashes.SHA512(), length=32, salt=salt,
            info=b"INEM/v1/text/AES-256-GCM",
        ).derive(material)
        return AESGCM(key)

    def encrypt(self, text: str, passphrase: str) -> bytes:
        """Return a fresh binary packet. No files are created."""
        salt = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        header = self._HEADER.pack(self._VERSION, salt, nonce)
        cipher = self._cipher(passphrase, salt)
        return header + cipher.encrypt(nonce, text.encode("utf-8"), header)

    def decrypt(self, packet: bytes, passphrase: str) -> str:
        """Authenticate before returning plaintext. Reject invalid packets."""
        start = self._HEADER.size
        if len(packet) < start + 16 or not packet.startswith(self._VERSION):
            raise DecryptionError("Invalid or unauthenticated packet")
        header = packet[:start]
        _, salt, nonce = self._HEADER.unpack(header)
        cipher = self._cipher(passphrase, salt)
        try:
            plaintext = cipher.decrypt(nonce, packet[start:], header)
        except InvalidTag:
            raise DecryptionError("Invalid or unauthenticated packet") from None
        return plaintext.decode("utf-8")

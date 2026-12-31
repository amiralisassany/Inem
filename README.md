# Inem

Inem is a Python module for encrypting UTF-8 text with a passphrase and a reference image. It returns an authenticated binary packet and leaves the image untouched.

## Run locally

Use Python 3.10+ and allow 256 MiB of working memory per concurrent key derivation, plus image processing overhead.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

On Windows PowerShell, activate with `.\.venv\Scripts\Activate.ps1`. The checks generate synthetic images in memory or temporary storage.

## Encrypt and recover a message

Place a private, static 8-bit RGB PNG without transparency at `private/reference.png`. Run this example from the project root. It creates a new packet and refuses to overwrite an existing one.

```python
from getpass import getpass
from pathlib import Path
from core import ReferenceCipher, normalize

reference = Path("private/reference.png")
packet = Path("private/message.txt")
sender = ReferenceCipher(normalize(reference))
encrypted = sender.encrypt("Hello", getpass("New passphrase: "))
with packet.open("xb") as output:
    output.write(encrypted)

# These lines can also run later with the same imports and paths.
reader = ReferenceCipher(normalize(reference))
print(reader.decrypt(packet.read_bytes(), getpass("Passphrase: ")))
```

Catch `core.DecryptionError` when authentication fails or the packet format is invalid. Blank phrases raise `ValueError`. Passphrases use Unicode NFC and preserve spaces. Back up the entire packet, original image and passphrase separately. There is no recovery service.

## In-memory API

```python
from PIL import Image
from core import ReferenceImage, ReferenceConfig

image = Image.new("RGB", (100, 75), (44, 55, 66))
result = ReferenceImage(ReferenceConfig(64, 64)).process(image)
assert result.pixel(0, 0) == (44, 55, 66)
assert result.size == 12288
```

Use `process_png(path)` for original PNG bit-depth validation. The `process(image)` method accepts decoded RGB data. Custom dimensions, normalizers and fingerprinters must be reproduced at decryption. Keep their settings separately from the packet.

## Version 1 format

The default engine uses exact integer area averaging. SHA-256 covers the original width and height as two unsigned big-endian 32-bit integers followed by the stored RGB samples in row order. Metadata is ignored. Even changes lost in averaging can change the fingerprint.

Argon2id binds the reference digest as associated data and derives 64 bytes with three passes, four lanes and 256 MiB. HKDF-SHA-512 derives the AES-256-GCM key. Each encryption generates a fresh salt and nonce.

| Field in wire order | Bytes |
| --- | ---: |
| ASCII INEM and version byte 1 | 5 |
| Salt | 32 |
| Nonce | 12 |
| Ciphertext | UTF-8 message length |
| Authentication tag | 16 |

The first 49 bytes are authenticated as the header. Packet length reveals message length. See [security guidance](SECURITY.md) before using real data.

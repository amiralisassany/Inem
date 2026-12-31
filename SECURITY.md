# Security

Inem is experimental and has had no independent security audit. Avoid relying on it as the sole protection for sensitive data.

- Use a long, unique, randomly generated passphrase or store the output of `ReferenceCipher.generate_secret()` in a password manager. A 512-bit intermediate value cannot add entropy to a weak phrase.
- A public photo provides little additional secrecy. Treat the processed matrix and fingerprint together as equivalent to the original reference for decryption.
- Keep secrets out of source, logs and issue reports. Review staged files even with ignore rules. Python cannot guarantee immediate erasure of secrets from memory.
- Bound input sizes and concurrency before exposing processing to untrusted clients. Each derivation allocates 256 MiB. Authentication does not establish sender identity or prevent replay.

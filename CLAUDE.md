# aes-256

Pure Python AES-256-CTR file encryption tool. Single file, zero dependencies.

## Quick Reference

```bash
./aes-256.py <file>          # Encrypt -> file.enc
./aes-256.py -d <file>.enc   # Decrypt -> file
./aes-256.py --test          # FIPS-197 self-test
```

## Architecture

Single file `aes-256.py` with:
- AES-256 core: S-box, key expansion, forward block cipher only (CTR needs no inverse)
- CTR mode: nonce (12B) + counter (4B big-endian)
- HMAC-SHA256 Encrypt-then-MAC authentication
- PBKDF2 key derivation (600K iterations, derives separate AES + HMAC keys)

## File Format

`MAGIC(8) + VERSION(1) + SALT(32) + NONCE(12) + CIPHERTEXT(N) + HMAC(32)`

## Conventions

- All crypto internals prefixed with `_` (private)
- Only stdlib imports: `sys, os, struct, getpass, hashlib, hmac`
- Lookup tables (SBOX, MUL2, MUL3) precomputed as tuples for performance

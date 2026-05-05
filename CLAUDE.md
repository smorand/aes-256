# aes-256

Pure Python AES-256-CTR file encryption tool with optional PNG-LSB steganography. Single file, zero dependencies.

## Quick Reference

```bash
./aes-256.py <file>                                            # Encrypt -> file.enc
./aes-256.py -d <file>.enc                                     # Decrypt -> file
./aes-256.py --images <covers> [--threshold 10] -o <out> <f>   # Encrypt and embed into PNGs
./aes-256.py -d --images <stego_dir> -o <out>                  # Extract from PNGs and decrypt
./aes-256.py --test                                            # FIPS-197 + stego self-test
```

## Architecture

Single file `aes-256.py` with:
- AES-256 core: S-box, key expansion, forward block cipher only (CTR needs no inverse)
- CTR mode: nonce (12B) + counter (4B big-endian)
- HMAC-SHA256 Encrypt-then-MAC authentication
- PBKDF2 key derivation (600K iterations, derives separate AES + HMAC keys)
- PNG codec (RGB / RGBA, 8-bit, non-interlaced): hand-rolled IHDR/IDAT parser, all five PNG filters on read, filter 0 on write
- Stego pipeline: per-image 20 B header (`STG1` + chunk_idx + total + chunk_len + CRC32), payload greedily split across covers under a `threshold_pct` cap, content-derived PRNG permutation drives LSB positions

## File Format (file mode)

`MAGIC(8) + VERSION(1) + SALT(32) + NONCE(12) + CIPHERTEXT(N) + HMAC(32)`

## Stego Format (per cover image)

LSBs at PRNG-permuted RGB positions hold:
`STG1(4) + chunk_idx(4 BE) + total_chunks(4 BE) + chunk_len(4 BE) + crc32(4 BE) + chunk_bytes`

PRNG seed = `sha256(b"AES256-STG-V1" + width || height || R/G/B-with-LSB-zeroed)`. Reproducible by the decoder because LSBs are the only bits modified.

## Conventions

- All crypto / codec internals prefixed with `_` (private)
- Stdlib imports only: `sys, os, struct, getpass, hashlib, hmac, zlib, random, shutil`
- Lookup tables (SBOX, MUL2, MUL3) precomputed as tuples for performance
- Stego: never touches alpha channel (R/G/B only) to keep screenshots' opacity intact and avoid the obvious detection vector

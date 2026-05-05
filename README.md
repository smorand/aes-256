# aes-256.py

Pure Python AES-256-CTR file encryption tool with HMAC-SHA256 authentication. Single file, zero external dependencies.

## Usage

```bash
# Encrypt a file (creates file.enc)
./aes-256.py myfile.pdf

# Decrypt a file (restores myfile.pdf)
./aes-256.py -d myfile.pdf.enc

# Encrypt and hide payload across PNG covers (LSB steganography)
./aes-256.py --images covers/ --threshold 10 -o stego_out/ myfile.pdf

# Extract from PNGs and decrypt
./aes-256.py -d --images stego_out/ -o myfile.pdf

# Run self-test (FIPS-197 vectors + PNG stego round-trip)
./aes-256.py --test
```

The password is prompted interactively with no echo.

## PNG Steganography Mode

Spread the encrypted payload (`MAGIC + VERSION + SALT + NONCE + CIPHERTEXT + HMAC`) across multiple PNG cover images via LSB embedding. Pure stdlib (a hand-rolled PNG codec on top of `zlib`).

| Aspect              | Detail                                                                  |
|---------------------|-------------------------------------------------------------------------|
| Supported covers    | PNG, 8-bit, RGB (color type 2) or RGBA (color type 6), non-interlaced   |
| Channels modified   | R, G, B only (alpha untouched, preserves screenshot opacity)            |
| Capacity per image  | `width * height * 3` bits (1 LSB per RGB sample)                        |
| Default threshold   | 10 % fill per image (configurable via `--threshold N`, range 1..50)     |
| Per-image header    | 20 B: `STG1` magic, chunk index, total chunks, chunk length, CRC32      |
| Bit ordering        | Pseudo-random permutation seeded from `sha256(pixels with LSBs zeroed)` |
| Decoys              | Untouched / unsupported covers are copied as-is into the output folder  |

### Capacity check

Pre-flight refuses to embed if the cumulative usable bits (across all candidate covers, after subtracting per-image headers) cannot hold the payload. The error message reports the byte deficit, e.g.:

```
Error: Capacite insuffisante : besoin 10485845 octets, dispo 5143620 octets,
       deficit 5342225 octets (augmente --threshold ou ajoute des images)
```

Increase `--threshold` (up to 50) or add larger covers.

### Why this seed scheme

The seed is derived from each image's own pixels (with R/G/B LSBs zeroed). Same dimensions across screenshots therefore yield different permutations: an attacker comparing same-sized stego images at the same pixel positions does not see a constant pattern. The scheme is independent of the password and the filename, so files can be renamed freely between embedding and extraction.

## How It Works

| Component        | Detail                                    |
|------------------|-------------------------------------------|
| Cipher           | AES-256 (pure Python, from scratch)       |
| Mode             | CTR (Counter mode, no padding needed)     |
| Authentication   | HMAC-SHA256 (Encrypt then MAC)            |
| Key derivation   | PBKDF2-HMAC-SHA256, 600,000 iterations    |
| Key separation   | 32B AES key + 32B HMAC key from PBKDF2    |
| Salt             | 32 bytes random per file                  |
| Nonce            | 12 bytes random per file                  |

## File Format

```
[MAGIC 8B: "AES256CT"] [VERSION 1B] [SALT 32B] [NONCE 12B] [CIPHERTEXT NB] [HMAC 32B]
```

Total overhead: 85 bytes.

## Security Properties

- **Encrypt then MAC**: HMAC verified before any decryption attempt
- **Timing safe comparison**: uses `hmac.compare_digest()`
- **Separate keys**: encryption and authentication keys derived independently
- **No padding oracle**: CTR mode eliminates this attack class
- **Fresh randomness**: unique salt and nonce per encryption

## Performance

This is a pure Python implementation. AES throughput is approximately 3 to 8 KB/s depending on hardware. Suitable for small to medium files (documents, keys, configs). For large files, consider a native implementation.

PNG stego embed/extract is dominated by per-byte filter handling on read and per-bit LSB writes; expect a few seconds per multi-megapixel image.

# aes-256.py

Pure Python AES-256-CTR file encryption tool with HMAC-SHA256 authentication. Single file, zero external dependencies.

## Usage

```bash
# Encrypt a file (creates file.enc)
./aes-256.py myfile.pdf

# Decrypt a file (restores myfile.pdf)
./aes-256.py -d myfile.pdf.enc

# Run self-test (FIPS-197 test vectors)
./aes-256.py --test
```

The password is prompted interactively with no echo.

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

This is a pure Python implementation. Performance is approximately 3 to 8 KB/s depending on hardware. Suitable for small to medium files (documents, keys, configs). For large files, consider a native implementation.

#!/usr/bin/env python3
"""Pure Python AES-256-CTR file encryption with HMAC-SHA256 authentication."""

import sys
import os
import struct
import getpass
import hashlib
import hmac as _hmac

# ── AES-256 Constants ────────────────────────────────────────────────────────

# Rijndael S-box (FIPS-197)
SBOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)

# Round constants for key expansion (AES-256 needs indices 1..7)
RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)

# Precomputed GF(2^8) multiplication tables for MixColumns
MUL2 = tuple((((x << 1) ^ 0x1b) if x & 0x80 else (x << 1)) & 0xff for x in range(256))
MUL3 = tuple(MUL2[x] ^ x for x in range(256))

# ── AES-256 Key Expansion ────────────────────────────────────────────────────

def _key_expand(key):
    """Expand 32-byte key into 15 round keys (each 16 bytes)."""
    # 8 initial 32-bit words from the key
    w = [int.from_bytes(key[i:i+4], 'big') for i in range(0, 32, 4)]
    sb = SBOX
    rc = RCON

    for i in range(8, 60):
        t = w[i - 1]
        if i % 8 == 0:
            # RotWord + SubWord + Rcon
            t = ((sb[(t >> 16) & 0xff] << 24) |
                 (sb[(t >>  8) & 0xff] << 16) |
                 (sb[ t        & 0xff] <<  8) |
                  sb[(t >> 24) & 0xff])
            t ^= rc[i // 8] << 24
        elif i % 8 == 4:
            # SubWord only
            t = ((sb[(t >> 24) & 0xff] << 24) |
                 (sb[(t >> 16) & 0xff] << 16) |
                 (sb[(t >>  8) & 0xff] <<  8) |
                  sb[ t        & 0xff])
        w.append(w[i - 8] ^ t)

    # Pack into 15 round keys of 16 bytes each
    rk = []
    for r in range(15):
        base = r * 4
        rk.append(
            w[base].to_bytes(4, 'big') +
            w[base + 1].to_bytes(4, 'big') +
            w[base + 2].to_bytes(4, 'big') +
            w[base + 3].to_bytes(4, 'big')
        )
    return rk

# ── AES-256 Block Cipher (forward only, CTR needs no inverse) ────────────────

def _encrypt_block(block, round_keys):
    """Encrypt a single 16-byte block. Returns 16 bytes."""
    sb = SBOX
    m2 = MUL2
    m3 = MUL3

    # Load state (column-major order)
    s = bytearray(block)

    # Initial AddRoundKey
    rk = round_keys[0]
    for i in range(16):
        s[i] ^= rk[i]

    # Rounds 1..13: SubBytes, ShiftRows, MixColumns, AddRoundKey
    for r in range(1, 14):
        # SubBytes
        for i in range(16):
            s[i] = sb[s[i]]

        # ShiftRows (row i shifts left by i)
        s[1], s[5], s[9],  s[13] = s[5], s[9],  s[13], s[1]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2],  s[6]
        s[3], s[7], s[11], s[15] = s[15], s[3],  s[7],  s[11]

        # MixColumns
        for c in range(4):
            j = c * 4
            a0, a1, a2, a3 = s[j], s[j+1], s[j+2], s[j+3]
            s[j]   = m2[a0] ^ m3[a1] ^ a2     ^ a3
            s[j+1] = a0     ^ m2[a1] ^ m3[a2] ^ a3
            s[j+2] = a0     ^ a1     ^ m2[a2] ^ m3[a3]
            s[j+3] = m3[a0] ^ a1     ^ a2     ^ m2[a3]

        # AddRoundKey
        rk = round_keys[r]
        for i in range(16):
            s[i] ^= rk[i]

    # Final round (no MixColumns)
    for i in range(16):
        s[i] = sb[s[i]]
    s[1], s[5], s[9],  s[13] = s[5], s[9],  s[13], s[1]
    s[2], s[6], s[10], s[14] = s[10], s[14], s[2],  s[6]
    s[3], s[7], s[11], s[15] = s[15], s[3],  s[7],  s[11]
    rk = round_keys[14]
    for i in range(16):
        s[i] ^= rk[i]

    return bytes(s)

# ── CTR Mode ─────────────────────────────────────────────────────────────────

def _aes_ctr(data, key, nonce):
    """Encrypt or decrypt data using AES-256-CTR. Nonce: 12 bytes."""
    round_keys = _key_expand(key)
    out = bytearray()
    total = len(data)
    for offset in range(0, total, 16):
        counter_block = nonce + struct.pack('>I', offset // 16)
        keystream = _encrypt_block(counter_block, round_keys)
        chunk = data[offset:offset + 16]
        out.extend(b ^ k for b, k in zip(chunk, keystream))
        # Progress indicator for large files
        done = min(offset + 16, total)
        if total > 1_000_000 and done % (total // 20 + 1) < 16:
            pct = done * 100 // total
            print(f"\r  Processing... {pct}%", end='', flush=True)
    if total > 1_000_000:
        print(f"\r  Processing... 100%")
    return bytes(out)

# ── File Format Constants ────────────────────────────────────────────────────

MAGIC = b'AES256CT'
VERSION = 1
SALT_LEN = 32
NONCE_LEN = 12
HMAC_LEN = 32
HEADER_LEN = len(MAGIC) + 1 + SALT_LEN + NONCE_LEN  # 53
PBKDF2_ITERATIONS = 600_000

# ── Key Derivation ───────────────────────────────────────────────────────────

def _derive_keys(password, salt):
    """Derive AES key (32B) and HMAC key (32B) from password + salt."""
    km = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, PBKDF2_ITERATIONS, dklen=64)
    return km[:32], km[32:]

# ── Encrypt / Decrypt ────────────────────────────────────────────────────────

def encrypt_file(src, dst, password):
    with open(src, 'rb') as f:
        plaintext = f.read()

    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    aes_key, hmac_key = _derive_keys(password, salt)

    print("  Encrypting...")
    ciphertext = _aes_ctr(plaintext, aes_key, nonce)

    payload = MAGIC + struct.pack('B', VERSION) + salt + nonce + ciphertext
    mac = _hmac.new(hmac_key, payload, hashlib.sha256).digest()

    with open(dst, 'wb') as f:
        f.write(payload + mac)


def decrypt_file(src, dst, password):
    with open(src, 'rb') as f:
        data = f.read()

    if len(data) < HEADER_LEN + HMAC_LEN:
        _die("File too small to be a valid encrypted file")

    magic = data[:8]
    version = data[8]
    salt = data[9:9 + SALT_LEN]
    nonce = data[41:41 + NONCE_LEN]
    stored_mac = data[-HMAC_LEN:]
    payload = data[:-HMAC_LEN]
    ciphertext = payload[HEADER_LEN:]

    if magic != MAGIC:
        _die("Not a valid AES-256-CT encrypted file")
    if version != VERSION:
        _die(f"Unsupported version: {version}")

    aes_key, hmac_key = _derive_keys(password, salt)

    computed_mac = _hmac.new(hmac_key, payload, hashlib.sha256).digest()
    if not _hmac.compare_digest(stored_mac, computed_mac):
        _die("Authentication failed: wrong password or tampered file")

    print("  Decrypting...")
    plaintext = _aes_ctr(ciphertext, aes_key, nonce)

    with open(dst, 'wb') as f:
        f.write(plaintext)

# ── Self-test ────────────────────────────────────────────────────────────────

def _self_test():
    """Validate AES-256 against FIPS-197 known-answer test vector."""
    key = bytes.fromhex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')
    pt  = bytes.fromhex('00112233445566778899aabbccddeeff')
    expected = bytes.fromhex('8ea2b7ca516745bfeafc49904b496089')

    rk = _key_expand(key)
    ct = _encrypt_block(pt, rk)

    if ct != expected:
        print("FAIL: AES-256 ECB test vector")
        print(f"  Expected: {expected.hex()}")
        print(f"  Got:      {ct.hex()}")
        return False
    print("PASS: AES-256 ECB (FIPS-197 test vector)")

    # Round-trip CTR test
    nonce = os.urandom(12)
    test_key = os.urandom(32)
    test_data = b'The quick brown fox jumps over the lazy dog. 0123456789!?'
    encrypted = _aes_ctr(test_data, test_key, nonce)
    decrypted = _aes_ctr(encrypted, test_key, nonce)
    if decrypted != test_data:
        print("FAIL: CTR round-trip")
        return False
    print("PASS: AES-256-CTR round-trip")

    # HMAC tamper detection
    salt = os.urandom(SALT_LEN)
    aes_k, hmac_k = _derive_keys("testpassword", salt)
    nonce2 = os.urandom(NONCE_LEN)
    ct2 = _aes_ctr(b'secret data', aes_k, nonce2)
    payload = MAGIC + struct.pack('B', VERSION) + salt + nonce2 + ct2
    mac = _hmac.new(hmac_k, payload, hashlib.sha256).digest()
    full = bytearray(payload + mac)
    # Tamper with one ciphertext byte
    full[HEADER_LEN] ^= 0x01
    tampered_mac = _hmac.new(hmac_k, bytes(full[:-HMAC_LEN]), hashlib.sha256).digest()
    if _hmac.compare_digest(tampered_mac, bytes(full[-HMAC_LEN:])):
        print("FAIL: tamper detection")
        return False
    print("PASS: HMAC tamper detection")

    print("\nAll tests passed.")
    return True

# ── Utilities ────────────────────────────────────────────────────────────────

def _die(msg):
    print(f"Error: {msg}", file=sys.stderr)
    sys.exit(1)

def _usage():
    name = os.path.basename(sys.argv[0])
    print(f"""Usage:
  {name} [-o output] <file>          Encrypt file -> file.enc
  {name} [-o output] -d <file>.enc   Decrypt file.enc -> file
  {name} --test                      Run self-test (FIPS-197 vectors)

Options:
  -o <path>   Force output file path

Pure Python AES-256-CTR with HMAC-SHA256 authentication.
No external dependencies required.""")

# ── CLI ──────────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2 or sys.argv[1] in ('-h', '--help'):
        _usage()
        sys.exit(0)

    if sys.argv[1] == '--test':
        ok = _self_test()
        sys.exit(0 if ok else 1)

    args = sys.argv[1:]
    decrypt_mode = False
    forced_output = None
    positional = []

    i = 0
    while i < len(args):
        if args[i] == '-d':
            decrypt_mode = True
        elif args[i] == '-o':
            if i + 1 >= len(args):
                _die("Missing path after -o")
            forced_output = args[i + 1]
            i += 1
        else:
            positional.append(args[i])
        i += 1

    if not positional:
        _die("Missing file argument")
    file_arg = positional[0]

    if not os.path.isfile(file_arg):
        _die(f"File not found: {file_arg}")

    if decrypt_mode:
        if forced_output:
            output = forced_output
        elif file_arg.endswith('.enc'):
            output = file_arg[:-4]
        else:
            output = file_arg + '.dec'
        password = getpass.getpass("Password: ")
        decrypt_file(file_arg, output, password)
    else:
        output = forced_output if forced_output else file_arg + '.enc'
        password = getpass.getpass("Password: ")
        password2 = getpass.getpass("Confirm password: ")
        if password != password2:
            _die("Passwords do not match")
        if not password:
            _die("Password cannot be empty")
        encrypt_file(file_arg, output, password)

    print(f"  Output: {output}")


if __name__ == '__main__':
    main()

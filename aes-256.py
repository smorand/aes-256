#!/usr/bin/env python3
"""Pure Python AES-256-CTR file encryption with HMAC-SHA256 authentication.

Optional PNG steganography: spread the encrypted payload across multiple
PNG cover images via LSB embedding (RGB channels only).
"""

import sys
import os
import struct
import getpass
import hashlib
import hmac as _hmac
import zlib
import random
import shutil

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
    w = [int.from_bytes(key[i:i+4], 'big') for i in range(0, 32, 4)]
    sb = SBOX
    rc = RCON

    for i in range(8, 60):
        t = w[i - 1]
        if i % 8 == 0:
            t = ((sb[(t >> 16) & 0xff] << 24) |
                 (sb[(t >>  8) & 0xff] << 16) |
                 (sb[ t        & 0xff] <<  8) |
                  sb[(t >> 24) & 0xff])
            t ^= rc[i // 8] << 24
        elif i % 8 == 4:
            t = ((sb[(t >> 24) & 0xff] << 24) |
                 (sb[(t >> 16) & 0xff] << 16) |
                 (sb[(t >>  8) & 0xff] <<  8) |
                  sb[ t        & 0xff])
        w.append(w[i - 8] ^ t)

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

    s = bytearray(block)

    rk = round_keys[0]
    for i in range(16):
        s[i] ^= rk[i]

    for r in range(1, 14):
        for i in range(16):
            s[i] = sb[s[i]]

        s[1], s[5], s[9],  s[13] = s[5], s[9],  s[13], s[1]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2],  s[6]
        s[3], s[7], s[11], s[15] = s[15], s[3],  s[7],  s[11]

        for c in range(4):
            j = c * 4
            a0, a1, a2, a3 = s[j], s[j+1], s[j+2], s[j+3]
            s[j]   = m2[a0] ^ m3[a1] ^ a2     ^ a3
            s[j+1] = a0     ^ m2[a1] ^ m3[a2] ^ a3
            s[j+2] = a0     ^ a1     ^ m2[a2] ^ m3[a3]
            s[j+3] = m3[a0] ^ a1     ^ a2     ^ m2[a3]

        rk = round_keys[r]
        for i in range(16):
            s[i] ^= rk[i]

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

# ── Encrypted-Payload Build / Parse ──────────────────────────────────────────

def _build_payload(plaintext, password):
    """Produce MAGIC + VERSION + SALT + NONCE + CIPHERTEXT + HMAC."""
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    aes_key, hmac_key = _derive_keys(password, salt)
    print("  Encrypting...")
    ciphertext = _aes_ctr(plaintext, aes_key, nonce)
    body = MAGIC + struct.pack('B', VERSION) + salt + nonce + ciphertext
    mac = _hmac.new(hmac_key, body, hashlib.sha256).digest()
    return body + mac


def _parse_payload(blob, password):
    """Verify HMAC and return plaintext."""
    if len(blob) < HEADER_LEN + HMAC_LEN:
        _die("Blob too small to be a valid encrypted payload")
    magic = blob[:8]
    version = blob[8]
    salt = blob[9:9 + SALT_LEN]
    nonce = blob[41:41 + NONCE_LEN]
    stored_mac = blob[-HMAC_LEN:]
    body = blob[:-HMAC_LEN]
    ciphertext = body[HEADER_LEN:]
    if magic != MAGIC:
        _die("Not a valid AES-256-CT encrypted payload")
    if version != VERSION:
        _die(f"Unsupported version: {version}")
    aes_key, hmac_key = _derive_keys(password, salt)
    computed_mac = _hmac.new(hmac_key, body, hashlib.sha256).digest()
    if not _hmac.compare_digest(stored_mac, computed_mac):
        _die("Authentication failed: wrong password or tampered file")
    print("  Decrypting...")
    return _aes_ctr(ciphertext, aes_key, nonce)

# ── File-mode Encrypt / Decrypt ──────────────────────────────────────────────

def encrypt_file(src, dst, password):
    with open(src, 'rb') as f:
        plaintext = f.read()
    blob = _build_payload(plaintext, password)
    with open(dst, 'wb') as f:
        f.write(blob)


def decrypt_file(src, dst, password):
    with open(src, 'rb') as f:
        blob = f.read()
    plaintext = _parse_payload(blob, password)
    with open(dst, 'wb') as f:
        f.write(plaintext)

# ── PNG Codec (RGB / RGBA, 8-bit, non-interlaced) ────────────────────────────

PNG_SIGNATURE = b'\x89PNG\r\n\x1a\n'


def _png_read(path):
    """Return (width, height, color_type, pixels: bytearray). Raises ValueError if unsupported."""
    with open(path, 'rb') as f:
        data = f.read()
    if data[:8] != PNG_SIGNATURE:
        raise ValueError("not a PNG")

    width = height = bit_depth = color_type = interlace = None
    idat_parts = []

    i = 8
    while i + 8 <= len(data):
        length = struct.unpack('>I', data[i:i+4])[0]
        ctype = data[i+4:i+8]
        cdata = data[i+8:i+8+length]
        i += 12 + length
        if ctype == b'IHDR':
            width, height, bit_depth, color_type, _, _, interlace = struct.unpack('>IIBBBBB', cdata)
        elif ctype == b'IDAT':
            idat_parts.append(cdata)
        elif ctype == b'IEND':
            break

    if width is None:
        raise ValueError("missing IHDR")
    if bit_depth != 8:
        raise ValueError(f"unsupported bit depth {bit_depth} (need 8)")
    if color_type not in (2, 6):
        raise ValueError(f"unsupported color type {color_type} (need 2=RGB or 6=RGBA)")
    if interlace != 0:
        raise ValueError("interlaced PNG not supported")

    bpp = 3 if color_type == 2 else 4
    raw = zlib.decompress(b''.join(idat_parts))
    stride = width * bpp
    expected = (1 + stride) * height
    if len(raw) != expected:
        raise ValueError(f"unexpected raw size {len(raw)} (expected {expected})")

    pixels = bytearray(stride * height)
    prev = bytes(stride)
    pos = 0
    out_pos = 0
    for _ in range(height):
        ftype = raw[pos]
        line = bytearray(raw[pos+1:pos+1+stride])
        pos += 1 + stride

        if ftype == 0:
            pass
        elif ftype == 1:
            for x in range(bpp, stride):
                line[x] = (line[x] + line[x - bpp]) & 0xff
        elif ftype == 2:
            for x in range(stride):
                line[x] = (line[x] + prev[x]) & 0xff
        elif ftype == 3:
            for x in range(stride):
                left = line[x - bpp] if x >= bpp else 0
                line[x] = (line[x] + ((left + prev[x]) >> 1)) & 0xff
        elif ftype == 4:
            for x in range(stride):
                left = line[x - bpp] if x >= bpp else 0
                up = prev[x]
                upleft = prev[x - bpp] if x >= bpp else 0
                p = left + up - upleft
                pa = abs(p - left)
                pb = abs(p - up)
                pc = abs(p - upleft)
                if pa <= pb and pa <= pc:
                    pred = left
                elif pb <= pc:
                    pred = up
                else:
                    pred = upleft
                line[x] = (line[x] + pred) & 0xff
        else:
            raise ValueError(f"unknown filter type {ftype}")

        pixels[out_pos:out_pos+stride] = line
        out_pos += stride
        prev = bytes(line)

    return width, height, color_type, pixels


def _png_write(path, width, height, color_type, pixels):
    """Write a PNG. Uses filter 0 (None) on every scanline."""
    bpp = 3 if color_type == 2 else 4
    stride = width * bpp
    raw = bytearray(height * (1 + stride))
    for y in range(height):
        raw[y * (1 + stride)] = 0
        raw[y * (1 + stride) + 1: (y + 1) * (1 + stride)] = pixels[y * stride:(y + 1) * stride]
    compressed = zlib.compress(bytes(raw), 9)

    def _chunk(ctype, payload):
        crc = zlib.crc32(ctype + payload)
        return struct.pack('>I', len(payload)) + ctype + payload + struct.pack('>I', crc)

    ihdr = struct.pack('>IIBBBBB', width, height, 8, color_type, 0, 0, 0)
    with open(path, 'wb') as f:
        f.write(PNG_SIGNATURE)
        f.write(_chunk(b'IHDR', ihdr))
        f.write(_chunk(b'IDAT', compressed))
        f.write(_chunk(b'IEND', b''))

# ── Stego: LSB embedding into RGB channels ──────────────────────────────────

STG_MAGIC = b'STG1'
STG_HEADER_LEN = 20  # 4 + 4 + 4 + 4 + 4
STG_HEADER_BITS = STG_HEADER_LEN * 8

_LSB_CLEAR = bytes(b & 0xfe for b in range(256))


def _stego_seed(pixels, color_type, width, height):
    """Deterministic 32-byte seed derived from R/G/B with LSBs zeroed.

    The decoder recomputes the same seed because it operates on the same
    LSB-cleared content. Alpha (color_type=6) is excluded entirely.
    """
    h = hashlib.sha256()
    h.update(b"AES256-STG-V1")
    h.update(struct.pack('>II', width, height))
    if color_type == 2:
        h.update(bytes(pixels).translate(_LSB_CLEAR))
    else:
        h.update(bytes(pixels[0::4]).translate(_LSB_CLEAR))
        h.update(bytes(pixels[1::4]).translate(_LSB_CLEAR))
        h.update(bytes(pixels[2::4]).translate(_LSB_CLEAR))
    return h.digest()


class _IdxGen:
    """Stream of unique pseudo-random RGB-slot indices (0..capacity_bits-1).

    Stateful so that header indices and chunk indices are drawn from the same
    sequence: encoder and decoder both call next_n(160) then next_n(chunk_bits).
    """

    def __init__(self, seed_bytes, capacity_bits):
        self.rng = random.Random(int.from_bytes(seed_bytes, 'big'))
        self.cap = capacity_bits
        self.used = bytearray((capacity_bits + 7) // 8)

    def next_n(self, n):
        out = [0] * n
        rng = self.rng
        used = self.used
        cap = self.cap
        i = 0
        while i < n:
            idx = rng.randrange(cap)
            byte_pos = idx >> 3
            mask = 1 << (idx & 7)
            if not (used[byte_pos] & mask):
                used[byte_pos] = used[byte_pos] | mask
                out[i] = idx
                i += 1
        return out


def _slot_to_byte(slot, color_type):
    if color_type == 2:
        return slot
    return (slot // 3) * 4 + (slot % 3)


def _embed_bits(pixels, color_type, indices, data):
    """Write len(indices) bits from `data` (MSB-first per byte) into the LSBs at `indices`."""
    if color_type == 2:
        for i, slot in enumerate(indices):
            bit = (data[i >> 3] >> (7 - (i & 7))) & 1
            pixels[slot] = (pixels[slot] & 0xfe) | bit
    else:
        for i, slot in enumerate(indices):
            bit = (data[i >> 3] >> (7 - (i & 7))) & 1
            real = (slot // 3) * 4 + (slot % 3)
            pixels[real] = (pixels[real] & 0xfe) | bit


def _read_bits(pixels, color_type, indices):
    n = len(indices)
    out = bytearray((n + 7) // 8)
    if color_type == 2:
        for i, slot in enumerate(indices):
            out[i >> 3] |= (pixels[slot] & 1) << (7 - (i & 7))
    else:
        for i, slot in enumerate(indices):
            real = (slot // 3) * 4 + (slot % 3)
            out[i >> 3] |= (pixels[real] & 1) << (7 - (i & 7))
    return bytes(out)


def _build_stego_header(chunk_idx, total_chunks, chunk):
    return STG_MAGIC + struct.pack('>IIII', chunk_idx, total_chunks, len(chunk), zlib.crc32(chunk))


def _list_pngs(folder):
    return sorted(n for n in os.listdir(folder) if n.lower().endswith('.png'))

# ── Stego Pipeline ───────────────────────────────────────────────────────────

def embed_payload(blob, cover_folder, out_folder, threshold_pct):
    if not (1 <= threshold_pct <= 50):
        _die("--threshold must be between 1 and 50")
    if not os.path.isdir(cover_folder):
        _die(f"Cover folder not found: {cover_folder}")

    names = _list_pngs(cover_folder)
    if not names:
        _die(f"No PNG files in {cover_folder}")

    os.makedirs(out_folder, exist_ok=True)

    print(f"  Scanning {len(names)} PNG(s)...")
    candidates = []  # [name, w, h, ct, pixels, usable_bits]
    skipped = []
    for name in names:
        path = os.path.join(cover_folder, name)
        try:
            w, h, ct, px = _png_read(path)
        except (ValueError, OSError, zlib.error) as e:
            skipped.append((name, str(e)))
            continue
        cap_bits = w * h * 3
        usable = cap_bits * threshold_pct // 100 - STG_HEADER_BITS
        if usable <= 0:
            skipped.append((name, "too small for header"))
            continue
        candidates.append([name, w, h, ct, px, usable])

    for name, reason in skipped:
        print(f"  Skipping {name}: {reason}")

    if not candidates:
        _die("No usable PNG cover")

    total_usable_bits = sum(c[5] for c in candidates)
    needed_bits = len(blob) * 8

    if total_usable_bits < needed_bits:
        deficit_bytes = (needed_bits - total_usable_bits + 7) // 8
        _die(
            f"Capacite insuffisante : besoin {len(blob)} octets, "
            f"dispo {total_usable_bits // 8} octets, "
            f"deficit {deficit_bytes} octets "
            f"(augmente --threshold ou ajoute des images)"
        )

    chunks = []
    pos = 0
    for c in candidates:
        usable_bytes = c[5] // 8
        take = min(usable_bytes, len(blob) - pos)
        chunks.append(blob[pos:pos + take])
        pos += take
        if pos >= len(blob):
            break

    n_used = len(chunks)
    print(f"  Embedding {len(blob)} bytes across {n_used}/{len(candidates)} usable image(s)...")

    used_names = set()
    for i, chunk in enumerate(chunks):
        name, w, h, ct, px = candidates[i][0], candidates[i][1], candidates[i][2], candidates[i][3], candidates[i][4]
        used_names.add(name)
        header = _build_stego_header(i, n_used, chunk)
        cap_bits = w * h * 3
        seed = _stego_seed(px, ct, w, h)
        gen = _IdxGen(seed, cap_bits)
        n_bits = (STG_HEADER_LEN + len(chunk)) * 8
        indices = gen.next_n(n_bits)
        _embed_bits(px, ct, indices, header + chunk)
        out_path = os.path.join(out_folder, name)
        _png_write(out_path, w, h, ct, px)
        fill = n_bits * 100.0 / cap_bits
        print(f"    {name}: {len(chunk)} B  (fill {fill:.2f}%)")

    # Decoys: copy the leftover originals (untouched + skipped) to keep the folder visually complete.
    for c in candidates:
        if c[0] not in used_names:
            shutil.copy2(os.path.join(cover_folder, c[0]), os.path.join(out_folder, c[0]))
    for name, _ in skipped:
        shutil.copy2(os.path.join(cover_folder, name), os.path.join(out_folder, name))

    print(f"  Output folder: {out_folder}")


def extract_payload(stego_folder):
    if not os.path.isdir(stego_folder):
        _die(f"Stego folder not found: {stego_folder}")
    names = _list_pngs(stego_folder)
    if not names:
        _die(f"No PNG files in {stego_folder}")

    chunks = {}  # idx -> bytes
    total = None

    print(f"  Scanning {len(names)} PNG(s)...")
    for name in names:
        path = os.path.join(stego_folder, name)
        try:
            w, h, ct, px = _png_read(path)
        except (ValueError, OSError, zlib.error):
            continue
        cap_bits = w * h * 3
        if cap_bits < STG_HEADER_BITS:
            continue

        seed = _stego_seed(px, ct, w, h)
        gen = _IdxGen(seed, cap_bits)
        h_idx = gen.next_n(STG_HEADER_BITS)
        header = _read_bits(px, ct, h_idx)
        if header[:4] != STG_MAGIC:
            continue
        chunk_idx, total_chunks, chunk_len, crc_stored = struct.unpack('>IIII', header[4:20])
        if chunk_len * 8 > cap_bits - STG_HEADER_BITS:
            print(f"  Warning: {name} header claims {chunk_len} B but image too small. Skipping.")
            continue
        if total_chunks == 0 or chunk_idx >= total_chunks:
            print(f"  Warning: {name} header inconsistent. Skipping.")
            continue

        c_idx = gen.next_n(chunk_len * 8)
        chunk = _read_bits(px, ct, c_idx)
        if zlib.crc32(chunk) != crc_stored:
            print(f"  Warning: {name} CRC mismatch. Skipping.")
            continue

        if total is None:
            total = total_chunks
        elif total != total_chunks:
            _die(f"Inconsistent total_chunks across images ({total} vs {total_chunks})")

        if chunk_idx in chunks:
            _die(f"Duplicate chunk_idx {chunk_idx} (in {name})")
        chunks[chunk_idx] = chunk
        print(f"    {name}: chunk {chunk_idx + 1}/{total_chunks}, {len(chunk)} B")

    if total is None:
        _die("No carrier images found in folder")

    missing = [i for i in range(total) if i not in chunks]
    if missing:
        _die(f"Missing chunks: {missing}")

    return b''.join(chunks[i] for i in range(total))


def encrypt_to_images(src_file, cover_folder, out_folder, threshold_pct, password):
    with open(src_file, 'rb') as f:
        plaintext = f.read()
    blob = _build_payload(plaintext, password)
    embed_payload(blob, cover_folder, out_folder, threshold_pct)


def decrypt_from_images(stego_folder, out_file, password):
    blob = extract_payload(stego_folder)
    plaintext = _parse_payload(blob, password)
    with open(out_file, 'wb') as f:
        f.write(plaintext)

# ── Self-test ────────────────────────────────────────────────────────────────

def _self_test():
    """Validate AES-256 against FIPS-197 known-answer test vector + stego round-trip."""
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

    nonce = os.urandom(12)
    test_key = os.urandom(32)
    test_data = b'The quick brown fox jumps over the lazy dog. 0123456789!?'
    encrypted = _aes_ctr(test_data, test_key, nonce)
    decrypted = _aes_ctr(encrypted, test_key, nonce)
    if decrypted != test_data:
        print("FAIL: CTR round-trip")
        return False
    print("PASS: AES-256-CTR round-trip")

    salt = os.urandom(SALT_LEN)
    aes_k, hmac_k = _derive_keys("testpassword", salt)
    nonce2 = os.urandom(NONCE_LEN)
    ct2 = _aes_ctr(b'secret data', aes_k, nonce2)
    body = MAGIC + struct.pack('B', VERSION) + salt + nonce2 + ct2
    mac = _hmac.new(hmac_k, body, hashlib.sha256).digest()
    full = bytearray(body + mac)
    full[HEADER_LEN] ^= 0x01
    tampered_mac = _hmac.new(hmac_k, bytes(full[:-HMAC_LEN]), hashlib.sha256).digest()
    if _hmac.compare_digest(tampered_mac, bytes(full[-HMAC_LEN:])):
        print("FAIL: tamper detection")
        return False
    print("PASS: HMAC tamper detection")

    # PNG codec round-trip (in-memory via temp file)
    import tempfile
    w, h, color_type = 64, 48, 2  # RGB
    src_pixels = bytearray(os.urandom(w * h * 3))
    with tempfile.NamedTemporaryFile(suffix='.png', delete=False) as tmp:
        tmp_path = tmp.name
    try:
        _png_write(tmp_path, w, h, color_type, src_pixels)
        rw, rh, rct, rpx = _png_read(tmp_path)
        if (rw, rh, rct) != (w, h, color_type) or rpx != src_pixels:
            print("FAIL: PNG codec round-trip")
            return False
    finally:
        os.unlink(tmp_path)
    print("PASS: PNG codec round-trip")

    # Stego round-trip in memory
    w, h, color_type = 256, 256, 2
    pixels = bytearray(os.urandom(w * h * 3))
    payload = os.urandom(4096)
    header = _build_stego_header(0, 1, payload)
    cap_bits = w * h * 3
    seed = _stego_seed(pixels, color_type, w, h)
    gen_e = _IdxGen(seed, cap_bits)
    enc_idx = gen_e.next_n((STG_HEADER_LEN + len(payload)) * 8)
    _embed_bits(pixels, color_type, enc_idx, header + payload)

    # Decoder reseeds from the *modified* pixels (LSB-zeroed seed must match).
    seed2 = _stego_seed(pixels, color_type, w, h)
    if seed2 != seed:
        print("FAIL: stego seed not stable across LSB modification")
        return False
    gen_d = _IdxGen(seed2, cap_bits)
    h_idx = gen_d.next_n(STG_HEADER_BITS)
    h_bytes = _read_bits(pixels, color_type, h_idx)
    if h_bytes[:4] != STG_MAGIC:
        print("FAIL: stego header magic")
        return False
    ci, tot, clen, crc = struct.unpack('>IIII', h_bytes[4:20])
    if (ci, tot, clen, crc) != (0, 1, len(payload), zlib.crc32(payload)):
        print("FAIL: stego header values")
        return False
    c_idx = gen_d.next_n(clen * 8)
    extracted = _read_bits(pixels, color_type, c_idx)
    if extracted != payload:
        print("FAIL: stego round-trip payload mismatch")
        return False
    print("PASS: PNG stego round-trip (RGB 256x256, 4 KB payload)")

    print("\nAll tests passed.")
    return True

# ── Utilities ────────────────────────────────────────────────────────────────

def _die(msg):
    print(f"Error: {msg}", file=sys.stderr)
    sys.exit(1)

def _usage():
    name = os.path.basename(sys.argv[0])
    print(f"""Usage:
  {name} [-o output] <file>                            Encrypt file -> file.enc
  {name} [-o output] -d <file>.enc                     Decrypt file.enc -> file
  {name} --images <folder> [--threshold N] [-o out_dir] <file>
                                                       Encrypt and embed in PNG covers
  {name} -d --images <folder> -o <output> [...]        Extract from PNGs and decrypt
  {name} --test                                        Run self-test (FIPS-197 + stego)

Options:
  -o <path>          Force output file or output folder
  --images <folder>  PNG cover folder (encrypt) or stego folder (decrypt)
  --threshold <pct>  Max LSB fill per image, 1..50 (default 10)

Pure Python AES-256-CTR with HMAC-SHA256 authentication.
PNG steganography uses RGB LSB embedding (alpha untouched) with per-image
header + CRC32 and a content-derived PRNG permutation. No external deps.""")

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
    images_folder = None
    threshold = 10
    positional = []

    i = 0
    while i < len(args):
        a = args[i]
        if a == '-d':
            decrypt_mode = True
        elif a == '-o':
            if i + 1 >= len(args):
                _die("Missing path after -o")
            forced_output = args[i + 1]
            i += 1
        elif a == '--images':
            if i + 1 >= len(args):
                _die("Missing folder after --images")
            images_folder = args[i + 1]
            i += 1
        elif a == '--threshold':
            if i + 1 >= len(args):
                _die("Missing value after --threshold")
            try:
                threshold = int(args[i + 1])
            except ValueError:
                _die("--threshold must be an integer percentage")
            i += 1
        else:
            positional.append(a)
        i += 1

    if images_folder is not None:
        if decrypt_mode:
            if not forced_output:
                _die("-o is required in stego decrypt mode")
            password = getpass.getpass("Password: ")
            decrypt_from_images(images_folder, forced_output, password)
            print(f"  Output: {forced_output}")
        else:
            if not positional:
                _die("Missing input file argument")
            file_arg = positional[0]
            if not os.path.isfile(file_arg):
                _die(f"File not found: {file_arg}")
            out_folder = forced_output or (images_folder.rstrip('/') + '_stego')
            password = getpass.getpass("Password: ")
            password2 = getpass.getpass("Confirm password: ")
            if password != password2:
                _die("Passwords do not match")
            if not password:
                _die("Password cannot be empty")
            encrypt_to_images(file_arg, images_folder, out_folder, threshold, password)
            print(f"  Output folder: {out_folder}")
        return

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

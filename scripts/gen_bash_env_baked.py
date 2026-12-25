#!/usr/bin/env python3
"""Generate an encrypted C blob for src/BASH_ENV.sh.

The blob format is private to ast_pack.c:

    0..7     magic "ASTENV01"
    8..11    version (1)
    12..15   flags (0)
    16..23   plaintext length (u64)
    24..31   encrypted length (u64, same as plaintext length)
    32..43   nonce (12 bytes)
    44..47   CRC32 of plaintext (u32)
    48..111  scrambled key material area (64 bytes)
    112..115 actual key material length (u32, 24..64)
    116..127 reserved (zero)
    128..    ChaCha20 ciphertext of BASH_ENV.sh

The key material is a random 24..64-byte value; the 32-byte ChaCha20 master
key is SHA256(material || nonce || "BASHAST4"), and the stored key bytes are
permuted/reversed/XOR-masked with the same algorithm as ast_pack.c.
"""

import hashlib
import os
import struct
import sys
import zlib

MAGIC = b"ASTENV01"
VERSION = 1
HEADER_SIZE = 128
KEY_GROUP_SIZE = 4
KEY_MIN = 16
KEY_RANDOM_MIN = 24
KEY_RANDOM_MAX = 64
KEY_AREA = 64
MASK64 = (1 << 64) - 1


def key_next(state):
    state[0] = (state[0] + 0x9E3779B97F4A7C15) & MASK64
    z = state[0]
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    return (z ^ (z >> 31)) & MASK64


def key_schedule(nonce, key_len):
    s = 0x243F6A8885A308D3 ^ ((key_len * 0x9E3779B97F4A7C15) & MASK64)
    s &= MASK64
    for b in nonce:
        s = ((s ^ b) * 0x100000001B3) & MASK64
    if s == 0:
        s = 0x9E3779B97F4A7C15
    state = [s]
    ngroups = (key_len + KEY_GROUP_SIZE - 1) // KEY_GROUP_SIZE
    perm = list(range(ngroups))
    for i in range(ngroups, 1, -1):
        r = key_next(state)
        j = r % i
        perm[i - 1], perm[j] = perm[j], perm[i - 1]
    mask = [key_next(state) & 0xFF for _ in range(key_len)]
    return perm, mask


def scramble_key(material, nonce):
    key_len = len(material)
    perm, mask = key_schedule(nonce, key_len)
    out = bytearray(KEY_AREA)
    pos = 0
    for slot in range(len(perm)):
        g = perm[slot]
        origin = g * KEY_GROUP_SIZE
        glen = min(KEY_GROUP_SIZE, key_len - origin)
        for b in range(glen):
            out[pos + b] = material[origin + (glen - 1 - b)] ^ mask[pos + b]
        pos += glen
    return bytes(out)


def chacha_block(key, nonce, counter):
    st = [
        0x61707865,
        0x3320646E,
        0x79622D32,
        0x6B206574,
    ]
    st.extend(struct.unpack("<8I", key))
    st.append(counter & 0xFFFFFFFF)
    st.extend(struct.unpack("<3I", nonce))
    x = list(st)
    rotl = lambda v, n: ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF
    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF
        x[d] ^= x[a]
        x[d] = rotl(x[d], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF
        x[b] ^= x[c]
        x[b] = rotl(x[b], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF
        x[d] ^= x[a]
        x[d] = rotl(x[d], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF
        x[b] ^= x[c]
        x[b] = rotl(x[b], 7)
    for _ in range(10):
        qr(0, 4, 8, 12)
        qr(1, 5, 9, 13)
        qr(2, 6, 10, 14)
        qr(3, 7, 11, 15)
        qr(0, 5, 10, 15)
        qr(1, 6, 11, 12)
        qr(2, 7, 8, 13)
        qr(3, 4, 9, 14)
    out = [(x[i] + st[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def chacha_xor(data, key, nonce):
    out = bytearray(data)
    counter = 1
    for i in range(0, len(out), 64):
        block = chacha_block(key, nonce, counter)
        counter += 1
        n = min(64, len(out) - i)
        for j in range(n):
            out[i + j] ^= block[j]
    return bytes(out)


def make_blob(plaintext):
    if len(plaintext) > 0xFFFFFFFF:
        raise SystemExit("BASH_ENV.sh is too large")
    nonce = os.urandom(12)
    key_len = KEY_RANDOM_MIN + (os.urandom(1)[0] % (KEY_RANDOM_MAX - KEY_RANDOM_MIN + 1))
    material = os.urandom(key_len)
    key = hashlib.sha256(material + nonce + b"BASHAST4").digest()
    ciphertext = chacha_xor(plaintext, key, nonce)
    crc = zlib.crc32(plaintext) & 0xFFFFFFFF
    scrambled = scramble_key(material, nonce)
    hdr = bytearray(HEADER_SIZE)
    hdr[0:8] = MAGIC
    struct.pack_into("<I", hdr, 8, VERSION)
    struct.pack_into("<I", hdr, 12, 0)
    struct.pack_into("<Q", hdr, 16, len(plaintext))
    struct.pack_into("<Q", hdr, 24, len(ciphertext))
    hdr[32:44] = nonce
    struct.pack_into("<I", hdr, 44, crc)
    hdr[48:48 + KEY_AREA] = scrambled
    struct.pack_into("<I", hdr, 112, key_len)
    return bytes(hdr) + ciphertext


def c_escape_bytes(data):
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        lines.append("  " + ", ".join("0x%02x" % b for b in chunk) + ",")
    return "\n".join(lines)


def main():
    if len(sys.argv) != 3:
        print("usage: gen_bash_env_baked.py INPUT BASH_ENV.sh OUTPUT.c", file=sys.stderr)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, "rb") as f:
        plaintext = f.read()
    blob = make_blob(plaintext)
    text = """/* Generated by scripts/gen_bash_env_baked.py from src/BASH_ENV.sh. Do not edit. */
#include <stddef.h>

#if defined(__GNUC__) || defined(__clang__)
#  define AST_ENV_BAKED_ATTR __attribute__((used, visibility("hidden")))
#else
#  define AST_ENV_BAKED_ATTR
#endif

AST_ENV_BAKED_ATTR const unsigned char bash_env_baked_blob[] = {
%s
};

AST_ENV_BAKED_ATTR const unsigned char *
bash_env_baked_data (void)
{
  return bash_env_baked_blob;
}

AST_ENV_BAKED_ATTR size_t
bash_env_baked_size (void)
{
  return sizeof (bash_env_baked_blob);
}
""" % c_escape_bytes(blob)
    tmp = dst + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.replace(tmp, dst)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

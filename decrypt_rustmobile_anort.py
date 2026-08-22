#!/usr/bin/env python3
"""Static decryptor for Rust Mobile (Tencent anort) global-metadata.dat.

Cipher (from anort mmap-hook l0349 @0x3f834 -> sub_3C3A4):
    plaintext[i] = SBOX[ cipher[i] ^ 0x7C ]     (whole file)
    SBOX @ anort +0x5DA10 (256-byte table)
Then the first 128 bytes are overwritten with the precomputed plaintext
header baked into anort at +0x681A8 (8 xmmwords), magic -> 0xFAB11BAF.
Result: standard IL2CPP v29.

Usage: python3 decrypt_rustmobile_anort.py <enc_metadata> <anort_binary> [out]
"""
import sys, struct
enc, anortp = sys.argv[1], sys.argv[2]
out = sys.argv[3] if len(sys.argv) > 3 else "global-metadata.decrypted.dat"
KEY, SBOX_OFF, HDR_OFF = 0x7C, 0x5DA10, 0x681A8
anort = open(anortp, "rb").read()
sbox = anort[SBOX_OFF:SBOX_OFF+256]
tbl = bytes(sbox[x ^ KEY] for x in range(256))
d = bytearray(open(enc, "rb").read()).translate(tbl)
d = bytearray(d)
d[0:128] = anort[HDR_OFF:HDR_OFF+128]
d[0:4] = bytes([0xAF, 0x1B, 0xB1, 0xFA])
open(out, "wb").write(d)
print(f"OK -> {out}  magic={d[:4].hex()} version={struct.unpack_from('<i',d,4)[0]} size={len(d)}")

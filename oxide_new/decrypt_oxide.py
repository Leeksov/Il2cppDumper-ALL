#!/usr/bin/env python3
"""Oxide: Survival Island (com.catsbit.oxidesurvivalisland) metadata decryptor.

Two-layer cipher on global-metadata.dat:
  Layer 1: XOR wrapper (first 732 bytes) with 256-byte repeating key
  Layer 2: Per-section position-dependent XOR on 7 encrypted sections

Each section descriptor is a (size, count, file_offset) triple in the wrapper.
The file_offset is adjusted by a per-section constant before use.
"""
import struct, sys, os

WRAPPER_SIZE = 732

SECTIONS = [
    # (name, size_off, offset_off, adj, cipher_type)
    ("SEC1", 0x1F8, 0x200, -0x28, "A"),
    ("SEC2", 0x27C, 0x284, +0x2C, "A"),
    ("SEC3", 0x114, 0x11C, -0x1C, "B"),
    ("SEC4", 0x18C, 0x194, +0x18, "B"),
    ("SEC5", 0x12C, 0x134, -0x34, "B"),
    ("SEC6", 0x0FC, 0x104, -0x24, "A"),
    ("SEC7", 0x090, 0x098, +0x20, "A"),
]


def decrypt_wrapper(data: bytearray):
    """Layer 1: XOR first 732 bytes with repeating 256-byte key."""
    for i in range(WRAPPER_SIZE):
        data[i] ^= (0xAC - (i % 256)) & 0xFF


def decrypt_section(data: bytearray, offset: int, size: int, cipher_type: str):
    """Layer 2: Position-dependent XOR cipher on section bytes."""
    for i in range(size):
        if cipher_type == "A":
            key = (i - size - 0x1D) & 0xFF
        else:
            key = (i + size + 0x1D) & 0xFF
        data[offset + i] ^= key


def main():
    if len(sys.argv) < 2:
        src = os.path.join(os.path.dirname(__file__), "global-metadata.dat")
    else:
        src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) > 2 else src.replace(".dat", "-decrypted.dat")

    print(f"Reading {src}")
    data = bytearray(open(src, "rb").read())
    fsize = len(data)
    print(f"  File size: {fsize} bytes")

    # Layer 1: decrypt wrapper
    decrypt_wrapper(data)
    magic = struct.unpack_from("<I", data, 0)[0]
    print(f"  Wrapper magic after XOR: 0x{magic:08X}")

    # Layer 2: decrypt each section
    for name, sz_off, off_off, adj, ctype in SECTIONS:
        sec_size = struct.unpack_from("<i", data, sz_off)[0]
        raw_offset = struct.unpack_from("<i", data, off_off)[0]
        actual_offset = raw_offset + adj

        if sec_size <= 0 or actual_offset < 0 or actual_offset + sec_size > fsize:
            print(f"  {name}: SKIP (invalid size={sec_size} offset={actual_offset})")
            continue

        print(f"  {name}: size={sec_size:>10d}  offset=0x{actual_offset:08X}  type={ctype}")
        decrypt_section(data, actual_offset, sec_size, ctype)

    open(dst, "wb").write(data)
    print(f"Written {dst}")


if __name__ == "__main__":
    main()

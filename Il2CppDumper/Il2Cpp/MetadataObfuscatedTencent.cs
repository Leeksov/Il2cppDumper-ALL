using System;
using System.IO;

namespace Il2CppDumper
{
    /// <summary>
    /// Decryptor for Tencent ACE/anort (acert) encrypted global-metadata.dat.
    ///
    /// The acert framework encrypts the entire metadata file with an S-box
    /// substitution cipher: plain[i] = sbox[cipher[i] ^ key]. The first 128
    /// bytes of the header are additionally encrypted with a position-dependent
    /// cipher, but at runtime acert replaces them with a pre-computed cleartext
    /// header baked into the acert binary's __data segment.
    ///
    /// Detection: try each known profile's S-box key against bytes 128-255 of
    /// the file (which only have the S-box layer). Valid metadata has contiguous
    /// section pairs in this range, providing a zero-false-positive signal.
    ///
    /// To add support for a new Tencent game:
    ///   1. Extract the 256-byte S-box from the acert binary (look for byte_XXXXX
    ///      referenced by the decrypt loop in the mmap interceptor).
    ///   2. Find the S-box key: computed by sub_43898 as a1[1] ^ *a1 ^ 0x47618175,
    ///      or brute-force all 256 values against the known-contiguous section pairs.
    ///   3. Extract the 128-byte pre-computed header from acert's __data segment
    ///      (referenced by the mmap interceptor after S-box decryption).
    ///   4. Add a new entry to the Profiles array below.
    /// </summary>
    public static class MetadataObfuscatedTencent
    {
        // S-box from Tencent ACE/anort SDK (acert binary, byte_5DA10).
        // This is a property of the SDK version, not the individual game.
        private static readonly byte[] Sbox = new byte[256]
        {
            0x64, 0xCE, 0x13, 0xFB, 0x65, 0x3F, 0x60, 0x1F,
            0xF1, 0xB6, 0x37, 0xE9, 0x67, 0x5C, 0x45, 0x04,
            0xFF, 0x73, 0xB0, 0xED, 0xAE, 0x79, 0x2F, 0x33,
            0xA6, 0x48, 0x14, 0x2A, 0xA7, 0x26, 0x99, 0x42,
            0x12, 0x52, 0xD7, 0xE6, 0x9C, 0x44, 0xAD, 0x18,
            0xBA, 0xF2, 0xA4, 0x53, 0xDC, 0x9A, 0x0F, 0x08,
            0xA3, 0xCB, 0x17, 0x74, 0xFA, 0x72, 0x50, 0x56,
            0x68, 0xB9, 0x5A, 0x76, 0xCD, 0xD4, 0x9E, 0xEC,
            0x55, 0x2C, 0x7E, 0xDE, 0x98, 0x7F, 0x9D, 0xF5,
            0xE1, 0x0E, 0x70, 0x35, 0x27, 0xDA, 0x4D, 0x36,
            0xC5, 0x89, 0x25, 0xEE, 0x8A, 0x2E, 0x77, 0x51,
            0x91, 0xA2, 0xE4, 0x0C, 0xEA, 0xC8, 0x40, 0xAA,
            0xD1, 0xE3, 0xAC, 0x82, 0x1B, 0x49, 0x1C, 0x84,
            0x63, 0xB8, 0xA0, 0xE8, 0x59, 0xFE, 0xA1, 0xC1,
            0xD3, 0xA5, 0x9F, 0xC2, 0xDD, 0x66, 0xF9, 0x43,
            0xC0, 0x6A, 0x92, 0xFD, 0x5B, 0xF7, 0x81, 0xB4,
            0xBB, 0x4E, 0x01, 0x1A, 0x30, 0xF0, 0x05, 0x1E,
            0xAF, 0xC9, 0x07, 0x8C, 0xC3, 0x10, 0x54, 0x5F,
            0x16, 0xAB, 0x61, 0xFC, 0x6F, 0xCF, 0x7C, 0x20,
            0x6E, 0xA9, 0xE5, 0xB2, 0x00, 0xD2, 0x88, 0x85,
            0x0B, 0x62, 0x6B, 0x2B, 0x95, 0x09, 0x11, 0xF4,
            0xB1, 0xD9, 0xC4, 0x21, 0xDF, 0xA8, 0x87, 0xDB,
            0x38, 0x3E, 0x75, 0x96, 0x71, 0x7A, 0x34, 0x80,
            0x28, 0x8E, 0x83, 0x7D, 0x90, 0x4F, 0xEB, 0x02,
            0x6C, 0x8F, 0x58, 0x5E, 0xD5, 0xC7, 0xB7, 0x24,
            0x4C, 0x3D, 0xB3, 0x6D, 0x19, 0x15, 0x8D, 0xF3,
            0xF8, 0x3A, 0xF6, 0xE0, 0xC6, 0x03, 0x97, 0xCC,
            0x29, 0x4B, 0xCA, 0x78, 0xE7, 0xD6, 0x86, 0x41,
            0x22, 0x31, 0x32, 0x06, 0x57, 0x93, 0x3C, 0x94,
            0xE2, 0xD0, 0xD8, 0x23, 0x7B, 0x5D, 0xBC, 0x47,
            0x9B, 0xB5, 0x4A, 0xBD, 0xBE, 0x69, 0x0A, 0xEF,
            0x8B, 0x1D, 0x39, 0x46, 0x0D, 0x2D, 0x3B, 0xBF,
        };

        // Known per-game profiles.
        // Each entry: friendly name, S-box XOR key, 128-byte pre-computed header (magic already 0xFAB11BAF).
        private static readonly (string Name, byte Key, byte[] Header)[] Profiles = new[]
        {
            ("Chinese Rust Mobile 1.89.1 / HybridCLR v29", (byte)0x07, new byte[]
            {
                0xAF, 0x1B, 0xB1, 0xFA, 0x1D, 0x00, 0x00, 0x00,
                0x00, 0x01, 0x00, 0x00, 0x68, 0x91, 0x07, 0x00,
                0x68, 0x92, 0x07, 0x00, 0x98, 0x2B, 0x1B, 0x00,
                0x00, 0xBE, 0x22, 0x00, 0x94, 0xC9, 0x4A, 0x00,
                0x94, 0x87, 0x6D, 0x00, 0x38, 0x37, 0x00, 0x00,
                0xCC, 0xBE, 0x6D, 0x00, 0x08, 0x6D, 0x0D, 0x00,
                0xD4, 0x2B, 0x7B, 0x00, 0xE0, 0x9C, 0x7B, 0x00,
                0xB4, 0xC8, 0xF6, 0x00, 0xC0, 0x83, 0x01, 0x00,
                0x74, 0x4C, 0xF8, 0x00, 0xCC, 0xC0, 0x06, 0x00,
                0x40, 0x0D, 0xFF, 0x00, 0x08, 0xA4, 0x1A, 0x00,
                0x48, 0xB1, 0x19, 0x01, 0xA0, 0x1B, 0x02, 0x00,
                0xE8, 0xCC, 0x1B, 0x01, 0x00, 0xD7, 0x2E, 0x00,
                0xE8, 0xA3, 0x4A, 0x01, 0x74, 0xF2, 0x20, 0x00,
                0x5C, 0x96, 0x6B, 0x01, 0xC0, 0x01, 0x02, 0x00,
                0x1C, 0x98, 0x6D, 0x01, 0x18, 0x2B, 0x00, 0x00,
                0x34, 0xC3, 0x6D, 0x01, 0x70, 0x19, 0x01, 0x00,
            }),
        };

        /// <summary>
        /// Returns true if <paramref name="raw"/> is Tencent ACE encrypted metadata
        /// AND a known profile exists to fully decrypt it.
        /// </summary>
        public static bool IsObfuscated(byte[] raw)
        {
            return TryDetect(raw, out _, out _, out _);
        }

        /// <summary>
        /// S-box decrypt the file and overlay the pre-computed header.
        /// Returns standard il2cpp metadata ready for the Metadata reader.
        /// </summary>
        public static byte[] Decrypt(byte[] raw)
        {
            if (!TryDetect(raw, out byte key, out byte[] header, out string name))
                throw new InvalidDataException("Not Tencent ACE encrypted metadata");

            Console.WriteLine($"  Profile: {name}");
            Console.WriteLine($"  S-box key: 0x{key:X2}");

            var table = new byte[256];
            for (int i = 0; i < 256; i++)
                table[i] = Sbox[i ^ key];

            var output = new byte[raw.Length];
            for (int i = 0; i < raw.Length; i++)
                output[i] = table[raw[i]];

            Buffer.BlockCopy(header, 0, output, 0, 128);

            return output;
        }

        private static bool TryDetect(byte[] raw, out byte detectedKey,
                                       out byte[] detectedHeader, out string detectedName)
        {
            detectedKey = 0;
            detectedHeader = null;
            detectedName = null;

            if (raw.Length < 256) return false;
            if (BitConverter.ToUInt32(raw, 0) == 0xFAB11BAF) return false;

            foreach (var (name, key, header) in Profiles)
            {
                if (ValidateKey(raw, key))
                {
                    detectedKey = key;
                    detectedHeader = header;
                    detectedName = name;
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// S-box decrypt bytes 128-255 with the given key and verify they form
        /// contiguous, in-bounds section pairs that end exactly at the file size.
        /// For v29 metadata (31 pairs), bytes 128-255 contain pairs 15-30.
        /// 15 contiguity checks + bounds checks = effectively zero false-positive rate.
        /// </summary>
        private static bool ValidateKey(byte[] raw, byte key)
        {
            var table = new byte[256];
            for (int i = 0; i < 256; i++)
                table[i] = Sbox[i ^ key];

            var dec = new byte[128];
            for (int i = 0; i < 128; i++)
                dec[i] = table[raw[128 + i]];

            uint fileSize = (uint)raw.Length;
            uint prevEnd = 0;

            for (int p = 0; p < 16; p++)
            {
                uint off = BitConverter.ToUInt32(dec, p * 8);
                uint sz  = BitConverter.ToUInt32(dec, p * 8 + 4);

                if (off > fileSize || off + sz > fileSize)
                    return false;

                if (p == 0)
                {
                    if (off < 256) return false;
                }
                else
                {
                    if (off != prevEnd) return false;
                }
                prevEnd = off + sz;
            }

            return prevEnd == fileSize;
        }
    }
}

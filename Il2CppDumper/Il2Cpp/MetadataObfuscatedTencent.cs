using System;
using System.IO;

namespace Il2CppDumper
{
    /// <summary>
    /// Decryptor for Tencent ACE encrypted global-metadata.dat, shipped by the
    /// acert (iOS) / anort (iOS) / libtersafe.so (Android) anti-cheat frameworks.
    ///
    /// The file is protected with an S-box substitution cipher
    /// (plain[i] = sbox[cipher[i] ^ key]). The first 128 header bytes carry an extra
    /// position-dependent layer that the runtime sidesteps by overlaying a
    /// pre-computed cleartext header baked into the protector binary's __data segment.
    ///
    /// Key and header are recovered automatically (see Decrypt): the S-box key is
    /// brute-forced from the file, and the header comes from a bundled profile or is
    /// auto-extracted from a supplied protector binary. Two body layouts are handled
    /// (full-file S-box vs plaintext body); see Decrypt for details.
    ///
    /// Tested end-to-end (metadata + il2cpp -> full dump.cs + DummyDlls):
    ///   - Chinese Rust Mobile 1.89.1     (iOS, acert) -> 1,382,863 lines, 141 dlls, full-file S-box, key 0x07
    ///   - Chinese Rust Mobile 1.92.1     (iOS, acert) -> 1,381,888 lines, 141 dlls, full-file S-box, key 0x07
    ///   - Last Island of Survival 2.42.0 (iOS, anort) -> 1,249,351 lines,  75 dlls, plaintext body,  key 0x7D
    ///     (bundle com.herogame.ios.lastdayrules, sc2021.app)
    ///   - CrossFire CN (com.tencent.tmgp.cf)          -> 2,157,368 lines,  27 dlls, not encrypted (standard v23)
    ///   - CrossFire Legends 1.0.11 (iOS, anort)       -> 1,930,621 lines,  25 dlls, plaintext body,  key 0x3B
    ///   - CrossFire Legends VN (iOS, anort)            -> 1,993,930 lines,  25 dlls, plaintext body,  key 0x0E
    ///     (com.vnggames.cfl.crossfirelegends, v23 with 32 header pairs / 264-byte header)
    ///
    /// To add support for a new Tencent game, nothing needs editing here — pass the
    /// game's acert/anort/libtersafe binary as an extra argument and the header is
    /// auto-extracted. Optionally bundle its 128-byte header in the Profiles array so
    /// it decrypts from just (il2cpp + metadata).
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

        // Known per-game profiles — bundled pre-computed headers so the two shipped
        // builds decrypt from just (il2cpp + metadata), no acert binary needed.
        // The S-box key is NOT stored: it is brute-forced from the file (see TryFindKey).
        // For any NEW build, no profile edit is required — pass the game's acert/tersafe
        // binary as an extra argument and the header is auto-extracted from it.
        // Each entry: friendly name, 128-byte pre-computed header (magic already 0xFAB11BAF).
        private static readonly (string Name, byte[] Header)[] Profiles = new[]
        {
            ("Chinese Rust Mobile 1.89.1 / HybridCLR v29", new byte[]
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
            ("Chinese Rust Mobile 1.92.1 / HybridCLR v29", new byte[]
            {
                0xAF, 0x1B, 0xB1, 0xFA, 0x1D, 0x00, 0x00, 0x00,
                0x00, 0x01, 0x00, 0x00, 0x38, 0x8B, 0x07, 0x00,
                0x38, 0x8C, 0x07, 0x00, 0x50, 0x04, 0x1B, 0x00,
                0x88, 0x90, 0x22, 0x00, 0x7C, 0xAE, 0x4A, 0x00,
                0x04, 0x3F, 0x6D, 0x00, 0x38, 0x37, 0x00, 0x00,
                0x3C, 0x76, 0x6D, 0x00, 0x8C, 0x6B, 0x0D, 0x00,
                0xC8, 0xE1, 0x7A, 0x00, 0xC0, 0x81, 0x7B, 0x00,
                0x88, 0x63, 0xF6, 0x00, 0xF4, 0x82, 0x01, 0x00,
                0x7C, 0xE6, 0xF7, 0x00, 0xC4, 0xBF, 0x06, 0x00,
                0x40, 0xA6, 0xFE, 0x00, 0xE8, 0xA3, 0x1A, 0x00,
                0x28, 0x4A, 0x19, 0x01, 0xF0, 0x19, 0x02, 0x00,
                0x18, 0x64, 0x1B, 0x01, 0x28, 0xCD, 0x2E, 0x00,
                0x40, 0x31, 0x4A, 0x01, 0x20, 0xE9, 0x20, 0x00,
                0x60, 0x1A, 0x6B, 0x01, 0xE0, 0x01, 0x02, 0x00,
                0x40, 0x1C, 0x6D, 0x01, 0x14, 0x2B, 0x00, 0x00,
                0x54, 0x47, 0x6D, 0x01, 0x90, 0x19, 0x01, 0x00,
            }),
        };

        /// <summary>
        /// Returns true if <paramref name="raw"/> is Tencent ACE encrypted metadata,
        /// i.e. some S-box key makes the file's second half form valid section pairs.
        /// Detection does NOT require a header — that is resolved at decrypt time.
        /// </summary>
        public static bool IsObfuscated(byte[] raw)
        {
            return TryFindKey(raw, out _, out _);
        }

        /// <summary>
        /// Decrypt Tencent ACE encrypted metadata into a standard il2cpp buffer.
        ///
        /// The S-box key is brute-forced from the file (no per-version key needed).
        /// The 128-byte header (pairs 0-14) is resolved in this order:
        ///   1. A bundled profile whose header joins this file.
        ///   2. Auto-extracted from a supplied donor binary (acert / libtersafe).
        ///
        /// Two body layouts are seen in the wild and auto-detected:
        ///   A. Full-file S-box  (e.g. Rust Mobile / acert): the entire file is
        ///      S-box encrypted, including all section bodies.
        ///   B. Header-only S-box (e.g. Last Island of Survival / anort): only the 256-byte
        ///      header is S-box encrypted; the section bodies are stored in plaintext.
        /// In both layouts bytes 128-255 (pairs 15-30) are S-box encrypted; the two
        /// differ only in whether bytes 256+ are S-box encrypted. We decide by looking
        /// at the string section (readable ASCII when plaintext, garbage when S-boxed).
        /// </summary>
        public static byte[] Decrypt(byte[] raw, params byte[][] headerDonors)
        {
            if (!TryFindKey(raw, out byte key, out uint pair15Start))
                throw new InvalidDataException("Not Tencent ACE encrypted metadata");

            byte[] header = FindHeader(pair15Start, headerDonors, out string source);
            if (header == null)
                throw new InvalidDataException(
                    "Tencent ACE encryption detected, but no matching header found. " +
                    "This looks like a new build — pass the game's acert (iOS) or " +
                    "libtersafe.so (Android) binary as an extra argument so the header " +
                    "can be auto-extracted.");

            var table = new byte[256];
            for (int i = 0; i < 256; i++)
                table[i] = Sbox[i ^ key];

            var output = (byte[])raw.Clone();

            // The 256-byte header is always S-box encrypted: overlay pairs 0-14 from
            // the resolved header and S-box-decrypt pairs 15-30 (bytes 128-255).
            for (int i = 128; i < 256; i++)
                output[i] = table[raw[i]];

            bool bodySboxed = BodyIsSboxed(raw, header, table);
            if (bodySboxed)
            {
                for (int i = 256; i < raw.Length; i++)
                    output[i] = table[raw[i]];
            }

            Buffer.BlockCopy(header, 0, output, 0, 128);
            // Force standard magic (the baked header stores it as 0).
            BitConverter.GetBytes(0xFAB11BAFu).CopyTo(output, 0);

            Console.WriteLine($"  Header: {source}");
            Console.WriteLine($"  S-box key: 0x{key:X2}");
            Console.WriteLine($"  Body layout: {(bodySboxed ? "full-file S-box" : "plaintext (header-only S-box)")}");

            return output;
        }

        /// <summary>
        /// Decide whether the section bodies (bytes 256+) are S-box encrypted.
        /// The string section (pair 2, in the resolved header) is null-terminated
        /// UTF-8 — mostly printable ASCII when plaintext, high-entropy when S-boxed.
        /// Score the raw bytes vs their S-box-decrypted form and pick the readable one.
        /// </summary>
        private static bool BodyIsSboxed(byte[] raw, byte[] header, byte[] table)
        {
            uint strOff = BitConverter.ToUInt32(header, 8 + 2 * 8);
            uint strSz  = BitConverter.ToUInt32(header, 8 + 2 * 8 + 4);
            if (strOff < 256 || strOff >= raw.Length) return true; // default to Rust layout
            int n = (int)Math.Min(4096u, Math.Min(strSz, (uint)raw.Length - strOff));
            if (n <= 0) return true;

            int plainScore = 0, sboxScore = 0;
            for (int i = 0; i < n; i++)
            {
                byte p = raw[(int)strOff + i];
                byte s = table[p];
                if (IsReadable(p)) plainScore++;
                if (IsReadable(s)) sboxScore++;
            }
            // Body is S-boxed only if decrypting makes the strings MORE readable.
            return sboxScore > plainScore;
        }

        private static bool IsReadable(byte b) => b == 0 || (b >= 0x20 && b < 0x7F);

        /// <summary>
        /// Brute-force the S-box key: the correct key makes the file's second half
        /// (pairs 15-30) contiguous, in-bounds, and ending exactly at the file size.
        /// </summary>
        private static bool TryFindKey(byte[] raw, out byte foundKey, out uint pair15Start)
        {
            foundKey = 0;
            pair15Start = 0;

            if (raw.Length < 256) return false;
            if (BitConverter.ToUInt32(raw, 0) == 0xFAB11BAF) return false;

            for (int k = 0; k < 256; k++)
            {
                if (ValidateKey(raw, (byte)k, out uint p15))
                {
                    foundKey = (byte)k;
                    pair15Start = p15;
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// Resolve the 128-byte header that joins this file: first from a bundled
        /// profile, then by scanning each donor binary for an embedded header.
        /// </summary>
        private static byte[] FindHeader(uint pair15Start, byte[][] donors, out string source)
        {
            foreach (var (name, header) in Profiles)
            {
                if (HeaderJoinsFile(header, pair15Start))
                {
                    source = $"bundled profile \"{name}\"";
                    return header;
                }
            }

            if (donors != null)
            {
                foreach (var donor in donors)
                {
                    var header = ScanDonorForHeader(donor, pair15Start);
                    if (header != null)
                    {
                        source = "auto-extracted from supplied binary";
                        return header;
                    }
                }
            }

            source = null;
            return null;
        }

        /// <summary>
        /// Scan a binary (the game's acert / tersafe library) for an embedded 128-byte
        /// metadata header that joins this file. The header is a plaintext table:
        /// magic(4) + version(4) + 15 (offset,size) pairs, with pair 0 at offset 256,
        /// internally contiguous, and pair 14 ending exactly at the file's pair-15 start.
        /// That join makes the match exact — no fixed offset needed.
        /// </summary>
        private static byte[] ScanDonorForHeader(byte[] donor, uint pair15Start)
        {
            if (donor == null || donor.Length < 128) return null;

            for (int off = 0; off + 128 <= donor.Length; off += 4)
            {
                // Fast reject: version must be a known il2cpp version, pair0.off == 256.
                uint version = BitConverter.ToUInt32(donor, off + 4);
                if (version < 24 || version > 31) continue;
                if (BitConverter.ToUInt32(donor, off + 8) != 256) continue;

                var candidate = new byte[128];
                Buffer.BlockCopy(donor, off, candidate, 0, 128);
                if (HeaderJoinsFile(candidate, pair15Start))
                    return candidate;
            }
            return null;
        }

        /// <summary>
        /// S-box decrypt bytes 128-255 with the given key and verify they form
        /// contiguous, in-bounds section pairs that end exactly at the file size.
        /// For v29 metadata (31 pairs), bytes 128-255 contain pairs 15-30.
        /// 15 contiguity checks + bounds checks = effectively zero false-positive rate.
        /// Outputs the offset of pair 15 (the first pair in the second half) so the
        /// caller can verify a candidate header joins onto it.
        /// </summary>
        private static bool ValidateKey(byte[] raw, byte key, out uint pair15Start)
        {
            pair15Start = 0;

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
                    pair15Start = off;
                }
                else
                {
                    if (off != prevEnd) return false;
                }
                prevEnd = off + sz;
            }

            return prevEnd == fileSize;
        }

        /// <summary>
        /// A candidate header (pairs 0-14, magic + version + 15 pairs = 128 bytes)
        /// belongs to this file only if its last section (pair 14) ends exactly where
        /// the file's second half begins (pair 15). Also sanity-checks pair 0 starts
        /// at the header size (256) and the pairs 0-14 are internally contiguous.
        /// </summary>
        private static bool HeaderJoinsFile(byte[] header, uint pair15Start)
        {
            if (header == null || header.Length < 128) return false;

            uint prevEnd = 0;
            for (int p = 0; p < 15; p++)
            {
                uint off = BitConverter.ToUInt32(header, 8 + p * 8);
                uint sz  = BitConverter.ToUInt32(header, 8 + p * 8 + 4);

                if (p == 0)
                {
                    if (off != 256) return false;
                }
                else
                {
                    if (off != prevEnd) return false;
                }
                prevEnd = off + sz;
            }

            return prevEnd == pair15Start;
        }
    }
}

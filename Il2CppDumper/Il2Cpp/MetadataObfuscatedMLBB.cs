using System;

namespace Il2CppDumper
{
    /// <summary>
    /// Mobile Legends: Bang Bang (com.mobile.legends, Moonton / ByteDance GSDK), 2.2.x.
    /// The global-metadata.dat is NOT encrypted (magic 0xFAB11BAF valid, body plaintext).
    /// Two lightweight obfuscations:
    ///   (1) the version field @0x4 is spoofed to 0x400 (1024),
    ///   (2) one extra 4-byte dword is inserted at offset 0x8, shifting the 30
    ///       (offset,size) section pairs to start at 0xC instead of 0x8.
    /// Transcode: reassemble into a standard il2cpp v29 layout (31 sections, header
    /// at 0x8). This build is a hybrid: v29 header/registration but the OLDER
    /// Il2CppTypeDefinition (92 bytes, still carrying byrefTypeIndex) instead of the
    /// stock v29 88-byte record, so each typeDef's 4-byte byrefTypeIndex (offset 12)
    /// is stripped to yield genuine stock-v29 typeDefs. The one tail section this
    /// build omits (exportedTypeDefinitions) is appended empty.
    /// </summary>
    public static class MetadataObfuscatedMLBB
    {
        private const int NumSections = 30;        // real pairs present in the file
        private const int OutSections = 31;        // standard il2cpp v29 header has 31 sections
        private const int TargetVersion = 29;
        private const int PairsStart = 0xC;
        private const int TypeDefSectionIndex = 19; // typeDefinitions
        private const int MlbbTypeDefSize = 92;     // MLBB keeps byrefTypeIndex
        private const int StockTypeDefSize = 88;    // stock v29 (byref removed)
        private const int ByrefOffset = 12;         // byrefTypeIndex, right after byvalTypeIndex

        // Set once the MLBB metadata has been recognized, so the Il2Cpp binary stage
        // knows to drive the known registration + inline Il2CppType table.
        public static bool Detected;

        public static bool IsObfuscated(byte[] raw)
        {
            if (raw.Length < PairsStart + NumSections * 8) return false;
            if (BitConverter.ToUInt32(raw, 0) != 0xFAB11BAF) return false;
            if (BitConverter.ToInt32(raw, 4) != 1024) return false;            // spoofed version
            uint first = BitConverter.ToUInt32(raw, PairsStart);
            if (first != (uint)(PairsStart + NumSections * 8)) return false;    // offset0 == header size
            uint cur = first;
            for (int i = 0; i < NumSections; i++)
            {
                uint off = BitConverter.ToUInt32(raw, PairsStart + i * 8);
                uint sz = BitConverter.ToUInt32(raw, PairsStart + i * 8 + 4);
                if (off != cur) return false;                                   // contiguous
                cur = off + sz;
            }
            return cur == (uint)raw.Length;                                     // chains to EOF
        }

        public static byte[] Transcode(byte[] raw)
        {
            Detected = true;

            // read the 30 real (offset,size) pairs (original coordinates)
            var offs = new int[NumSections];
            var sizes = new int[NumSections];
            for (int i = 0; i < NumSections; i++)
            {
                offs[i] = (int)BitConverter.ToUInt32(raw, PairsStart + i * 8);
                sizes[i] = (int)BitConverter.ToUInt32(raw, PairsStart + i * 8 + 4);
            }

            // materialize each section, transforming typeDefinitions (strip byrefTypeIndex)
            var sectionData = new byte[OutSections][];
            for (int i = 0; i < NumSections; i++)
            {
                if (i == TypeDefSectionIndex && sizes[i] % MlbbTypeDefSize == 0)
                {
                    int count = sizes[i] / MlbbTypeDefSize;
                    var dst = new byte[count * StockTypeDefSize];
                    for (int r = 0; r < count; r++)
                    {
                        int src = offs[i] + r * MlbbTypeDefSize;
                        int d = r * StockTypeDefSize;
                        Array.Copy(raw, src, dst, d, ByrefOffset);                                  // nameIndex, namespaceIndex, byvalTypeIndex
                        Array.Copy(raw, src + ByrefOffset + 4, dst, d + ByrefOffset, StockTypeDefSize - ByrefOffset); // everything after byrefTypeIndex
                    }
                    sectionData[i] = dst;
                }
                else
                {
                    var d = new byte[sizes[i]];
                    Array.Copy(raw, offs[i], d, 0, sizes[i]);
                    sectionData[i] = d;
                }
            }
            sectionData[OutSections - 1] = Array.Empty<byte>(); // exportedTypeDefinitions (absent -> empty)

            // reassemble: standard v29 header (magic + version + 31 pairs) at 0x8, sections contiguous
            int hdrSize = 8 + OutSections * 8;   // 256
            int total = hdrSize;
            foreach (var s in sectionData) total += s.Length;
            var outp = new byte[total];
            BitConverter.GetBytes(0xFAB11BAFu).CopyTo(outp, 0);
            BitConverter.GetBytes(TargetVersion).CopyTo(outp, 4);
            int pos = hdrSize;
            for (int i = 0; i < OutSections; i++)
            {
                BitConverter.GetBytes((uint)pos).CopyTo(outp, 8 + i * 8);
                BitConverter.GetBytes((uint)sectionData[i].Length).CopyTo(outp, 8 + i * 8 + 4);
                Array.Copy(sectionData[i], 0, outp, pos, sectionData[i].Length);
                pos += sectionData[i].Length;
            }
            return outp;
        }
    }
}

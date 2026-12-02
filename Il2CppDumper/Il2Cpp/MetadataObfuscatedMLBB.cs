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
    /// Transcode: drop the extra dword, subtract 4 from every section offset
    /// (the header shrinks by 4 bytes), and write the real version (29).
    /// </summary>
    public static class MetadataObfuscatedMLBB
    {
        private const int NumSections = 30;        // real pairs present in the file
        private const int OutSections = 31;        // standard il2cpp v29 header has 31 sections
        private const int TargetVersion = 29;
        private const int PairsStart = 0xC;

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
            // standard v29 header = magic(4) + version(4) + 31*(offset,size) = 256 bytes.
            // original header is 252 bytes (magic + version + 1 extra dword + 30 pairs),
            // so the body shifts UP by 4 -> every section offset += 4. The 31st section
            // (exportedTypeDefinitions, absent in this build) is appended empty at EOF.
            int hdrSize = 8 + OutSections * 8;                                   // 256
            int firstOff = (int)BitConverter.ToUInt32(raw, PairsStart);         // 252
            int shift = hdrSize - firstOff;                                     // +4
            int bodyLen = raw.Length - firstOff;
            var outp = new byte[hdrSize + bodyLen];
            BitConverter.GetBytes(0xFAB11BAFu).CopyTo(outp, 0);
            BitConverter.GetBytes(TargetVersion).CopyTo(outp, 4);
            for (int i = 0; i < NumSections; i++)
            {
                uint off = BitConverter.ToUInt32(raw, PairsStart + i * 8) + (uint)shift;
                uint sz = BitConverter.ToUInt32(raw, PairsStart + i * 8 + 4);
                BitConverter.GetBytes(off).CopyTo(outp, 8 + i * 8);
                BitConverter.GetBytes(sz).CopyTo(outp, 8 + i * 8 + 4);
            }
            // appended empty 31st section at EOF
            BitConverter.GetBytes((uint)(hdrSize + bodyLen)).CopyTo(outp, 8 + NumSections * 8);
            BitConverter.GetBytes(0u).CopyTo(outp, 8 + NumSections * 8 + 4);
            Array.Copy(raw, firstOff, outp, hdrSize, bodyLen);                   // body verbatim
            return outp;
        }
    }
}

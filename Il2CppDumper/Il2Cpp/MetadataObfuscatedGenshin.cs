using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Il2CppDumper
{
    /// <summary>
    /// Transcodes Genshin Impact (miHoYo) encrypted metadata into standard il2cpp v29 format.
    ///
    /// Genshin splits metadata across two files:
    ///   - global-metadata.dat: MHY\0 header (528 bytes) + section data (strings encrypted, structs at fixed offsets)
    ///   - startup-metadata.dat: image/assembly/type definitions in a custom obfuscated format
    ///
    /// The obfuscation uses:
    ///   - Per-entry progressive XOR keys for image/assembly/type definitions
    ///   - Per-string XOR decryption with keys derived from the string offset
    ///   - Hardcoded section offsets (no header-embedded offset table)
    ///   - Custom struct layouts with XOR'd field values
    ///
    /// Constants extracted from the iOS ARM64 binary (Genshin Impact 7.0).
    /// </summary>
    public static class MetadataObfuscatedGenshin
    {
        private const int MhyHeaderSize = 528;
        private const uint MhyMagic = 0x0059484D; // "MHY\0" little-endian

        // ----- Global-metadata section offsets (from base = file + 528) -----
        private const int GmTypeIndexMap     = 15_825_584;  // 4B entries: type def -> flags index
        private const int GmTypeMetaFlags    = 16_164_340;  // 12B entries: type flags/sizes
        private const int GmMethodDefs       = 28_560_272;  // 26B entries: method definitions (verified)
        private const int GmFieldDefs        = 49_222_284;  // 8B entries: field definitions (verified)
        private const int GmParamDefs        = 52_582_028;  // 8B entries: parameter definitions (verified)
        private const int GmFieldOffsets     = 60_867_928;  // 4B entries: field offset table
        private const int GmExtTypeDefs      = 61_794_524;  // 70B entries: extended type definitions
        private const int GmTypeAttrBytes    = 67_722_896;  // 1B entries: type attribute bytes
        private const int GmStringTable      = 67_848_940;  // encrypted strings

        // ----- Startup-metadata section offsets -----
        private const int SmImageEntries     = 0;            // 40B per entry (10 DWORDs), starts at file offset 0
        private const int SmImageMethodMap   = 268_792;     // 8B entries
        private const int SmAssemblyAux      = 3_419_424;   // 44B stride
        private const int SmCodeGenEntries   = 3_422_660;   // 8B entries
        private const int SmAssemblyEntries  = 3_528_620;   // 16B stride (4 DWORDs)
        private const int SmMethodIndexTable = 3_529_796;   // 4B entries

        // ----- String decryption constants -----
        private const ulong StrKeyMul    = 0xA74265A7530F9FB8;
        private const ulong StrKeyAdd    = 0x78029130476BE3BC;
        private const ulong StrKeyXor    = 0x3DC208212E24A0F2;
        private const ulong StrKeyInc    = 0x04E6E48104F383AB;

        // ----- Image definition XOR constants -----
        private const ulong ImgCounterStart = 0x31F8F8BD8998;
        private const ulong ImgCounterInc   = 0x4A9D150FC;
        private const int   ImgCounterShift = 19;

        // Image field XOR/add constants (applied after XOR with counter >> shift)
        private const uint ImgXorNameIdx    = 0x08259E01;
        private const uint ImgXorField0     = 0x720F89E6;  // -> offset 0 (nameIndex)
        private const uint ImgSubField1Pre  = 209720116;    // sub before XOR -> +4
        private const uint ImgAddField1Post = 1005133212;
        private const uint ImgXorField8a    = 0x7305E325;   // -> +8 (typeStart?)
        private const uint ImgAddField8     = 1006788011;
        private const uint ImgXorField12a   = 0x574DB989;   // -> +12
        private const uint ImgAddField12    = 984859768;
        private const uint ImgSubField24Pre = 914427025;    // -> +24 (methodStart/typeStart)
        private const uint ImgAddField24    = 667590866;
        private const uint ImgSubField48Pre = 1211290579;   // -> +48
        private const uint ImgAddField48    = 1047828411;
        private const uint ImgXorField72    = 0x44D49FD4;   // -> +72
        private const uint ImgXorField76    = 0x526B3AAB;   // -> +76 (typeCount)

        // ----- Assembly definition XOR constants -----
        private const ulong AsmCounterStart    = 0x11B2E4B0ED;
        private const ulong AsmCounterInc      = 0x911A8ED8D;
        private const int   AsmCounterShift    = 10;
        private const int   AsmSecCounterStart = 2400788;
        private const int   AsmSecCounterInc   = 35899;
        private const uint  AsmSecXorMask      = 0xAAF2E3;

        private const int AssemblyCount = 74;

        // Obfuscation constants for assembly fields
        private const long  AsmImagePtrXor     = 0x7E48E6107DAB0B90;
        private const uint  AsmNullImageMarker = 0xAEAE5B8B; // -1362983701 as uint
        private const uint  AsmImageDeobfXor   = 0x513D7B14;
        private const uint  AsmSubField12Pre   = 2059918420;
        private const uint  AsmAddField12      = 714027481;
        private const uint  AsmXorField8       = 0x06852D62;
        private const uint  AsmAddField8       = 843347088;
        private const uint  AsmSubField80Pre   = 1720140298;
        private const uint  AsmAddField80      = 288163196;

        // Assembly string resolution
        private const uint  AsmNameXor         = 0x0988AED9;
        private const uint  AsmCultureXor      = 0x099EA38B;

        // ----- Type definition 70-byte entry field constants -----
        // +36: namespace (XOR to get encoded string index)
        private const uint TdNsXor             = 0x16D75DB9;
        // +40: name (subtract to get encoded string index)
        private const uint TdNameSub           = 0x40FAD8A2;
        // +4: fieldStart (XOR, sentinel 0xFDC6BCFF = no fields)
        private const uint TdFieldStartXor     = 0x02394300;
        private const uint TdFieldStartSentinel = 0xFDC6BCFF;
        // +32: methodStart (XOR, sentinel 0x843F6C00 = no methods)
        private const uint TdMethodStartXor    = 0x7BC093FF;
        private const uint TdMethodStartSentinel = 0x843F6C00;
        // +24: interfacesStart (XOR, sentinel 0xC75B1F8D = no interfaces)
        private const uint TdIfaceStartXor     = 0x38A4E072;
        private const uint TdIfaceStartSentinel = 0xC75B1F8D;
        // +0: byvalTypeIndex (XOR)
        private const uint TdByvalTypeXor      = 0x430DCB99;
        // +8: another type index (XOR)
        private const uint TdTypeIdx8Xor       = 0x393E33D1;
        // +12: parentIndex (XOR, sentinel 0xA5FEB855)
        private const uint TdParentXor         = 0x5A0147AA;
        private const uint TdParentSentinel    = 0xA5FEB855;
        // +16: declaringTypeIndex (ADD 0x9C5F2B31 = SUB 0x63A0D4CF)
        private const uint TdDeclTypeSub       = 0x63A0D4CF;
        // +20: elementTypeIndex (ADD 0xC238337A = SUB 0x3DC7CC86, sentinel raw 0x3DC7CC85)
        private const uint TdElemTypeSub       = 0x3DC7CC86;
        private const uint TdElemTypeSentinel  = 0x3DC7CC85;
        // +28: token (SUB 0x64E02D67)
        private const uint TdTokenSub          = 0x64E02D67;
        // +44: vtableStart (SUB 0x027978F2)
        private const uint TdVtableStartSub    = 0x027978F2;
        // +48: interfaceOffsetsStart (ADD 0x420A, u16)
        private const ushort TdIfaceOffsAdd    = 0x420A;
        // +52: interfacesStart (XOR 0xF090, u16) - different from +24!
        private const ushort TdIfacesStartXor16 = 0xF090;
        // +54: genericContainerIndex (ADD 0x49E1, i16, sentinel raw 0xB61E = -1)
        private const ushort TdGenContAdd      = 0x49E1;
        private const ushort TdGenContSentinel = 0xB61E;
        // +56: nestedTypesStart (XOR 0x2D67, u16)
        private const ushort TdNestedStartXor  = 0x2D67;
        // +58: method_count (ADD 0x4A6D, u16)
        private const ushort TdMethodCountAdd  = 0x4A6D;
        // +60: flags bitfield (SUB 0x608C, u16)
        private const ushort TdFlagsSub        = 0x608C;
        // +62: field_count (unconfirmed constant, will compute from diffs)
        // +64: vtable_count (SUB 0x50, u8)
        private const byte TdVtableCountSub    = 0x50;
        // +65: interfaces_count (ADD 0x58, u8)
        private const byte TdIfaceCountAdd     = 0x58;
        // +66: interface_offsets_count (XOR 0x20, u8)
        private const byte TdIfaceOffsCountXor = 0x20;
        // +69: nested_type_count (XOR 0xDB, u8)
        private const byte TdNestedCountXor    = 0xDB;

        // ----- Method definition constants (26-byte entries at GmMethodDefs) -----
        // Key per method: key = ((0x283C3BA350 * index + 0x93C773) ^ 0xC79BD9) & 0xFFFFFFFF
        private const ulong MdKeyMul    = 0x283C3BA350;
        private const uint  MdKeyAdd    = 0x93C773;
        private const uint  MdKeyXor    = 0xC79BD9;
        // Field deobfuscation:
        private const uint MdRetTypeSub = 0x0A0F5A1A;    // +0: (value - sub) ^ key (verified)
        private const uint MdNameSub    = 0x0993CCBA;    // +4: (value - sub) ^ key (verified)
        private const uint MdParamXor   = 0x4ACA3191;    // +8: value ^ key ^ xor
        private const ushort MdIFlagsXor = 0x59F7;       // +12: value ^ key ^ xor
        private const ushort MdSlotAdd   = 0x1A77;       // +14: (value + add) ^ key
        private const ushort MdFlagsAdd  = 0x0F39;       // +20: (value + add) ^ key
        private const ushort MdGenContXor = 0x69A5;      // +22: value ^ key ^ xor
        private const byte  MdParamCountSub = 0x1F;      // +24: (value - sub) ^ key

        // ----- Field definition constants (8-byte entries at GmFieldDefs) -----
        // Key per field: key = ((0x9617E3 * ((0x57C1 * index) ^ 0x631C48)) >> 12)
        private const uint FdNameXor = 0x6911C5D8;       // +0: (value ^ xor) - key (verified)
        private const uint FdTypeAdd = 0xAAAC9A5D;       // +4: (value - key + add) (verified: = value - key - 0x555365A3)

        // ----- Parameter definition constants (8-byte entries at GmParamDefs) -----
        // Key per param: key = ((0x425F * index) ^ 0x84DA36) + 0x840D97 (verified)
        private const uint PdNameXor  = 0x2A41AEC4;      // +0: value ^ key ^ xor (verified)
        private const uint PdTypeSub  = 0x0BF1A517;      // +4: (value - sub) ^ key (verified)

        /// <summary>
        /// Returns true if the buffer starts with "MHY\0" — miHoYo metadata.
        /// </summary>
        public static bool IsObfuscated(byte[] raw)
        {
            if (raw.Length < MhyHeaderSize) return false;
            return BitConverter.ToUInt32(raw, 0) == MhyMagic;
        }

        /// <summary>
        /// Transcode Genshin metadata into standard il2cpp v29.
        /// Requires both the global-metadata (MHY) and startup-metadata files.
        /// </summary>
        public static byte[] Transcode(byte[] globalMeta, byte[] startupMeta)
        {
            if (BitConverter.ToUInt32(globalMeta, 0) != MhyMagic)
                throw new InvalidDataException("Not Genshin MHY metadata");
            if (startupMeta == null || startupMeta.Length < SmMethodIndexTable)
                throw new InvalidDataException("startup-metadata.dat is missing or too small");

            Console.WriteLine($"  Global metadata: {globalMeta.Length} bytes (MHY header: {MhyHeaderSize})");
            Console.WriteLine($"  Startup metadata: {startupMeta.Length} bytes");

            int gmBase = MhyHeaderSize; // all GM offsets are relative to this

            // ---- Step 1: Determine section counts ----
            // Image count is computed from startup-metadata entry count
            // In the binary: (0xB90 * magic_div) >> 5 = 2960/40 = 74
            // But the actual count depends on the startup-metadata size relative to offset 20
            // For now use the known count from the binary
            int imageCount = ComputeImageCount(startupMeta);
            Console.WriteLine($"  Image count: {imageCount}");
            Console.WriteLine($"  Assembly count: {AssemblyCount}");

            // ---- Step 2: Collect all encoded name indices ----
            int extTypeDefBase = gmBase + GmExtTypeDefs;
            int typeDefCount = 84_691; // verified: entries after this are garbage

            var allNameIndices = new HashSet<uint>();
            for (int i = 0; i < typeDefCount; i++)
            {
                int off = extTypeDefBase + i * 70;
                if (off + 42 > globalMeta.Length) break;
                uint rawName = RU32(globalMeta, off + 40);
                allNameIndices.Add(rawName - TdNameSub);
                uint rawNs = RU32(globalMeta, off + 36);
                allNameIndices.Add(rawNs ^ TdNsXor);
            }
            // Image names
            ulong imgCtr = ImgCounterStart;
            for (int i = 0; i < imageCount; i++)
            {
                uint xk = (uint)(imgCtr >> ImgCounterShift);
                uint d8 = RU32(startupMeta, SmImageEntries + i * 40 + 32);
                allNameIndices.Add(d8 ^ xk ^ ImgXorNameIdx);
                imgCtr += ImgCounterInc;
            }
            // Assembly names
            ulong asmCtr = AsmCounterStart;
            for (int i = 0; i < AssemblyCount; i++)
            {
                uint xk = (uint)(asmCtr >> AsmCounterShift);
                int auxBase = SmAssemblyAux + i * 44;
                if (auxBase + 12 <= startupMeta.Length)
                    allNameIndices.Add(RU32(startupMeta, auxBase + 8) ^ xk ^ AsmNameXor);
                asmCtr += AsmCounterInc;
            }

            // Collect method/field/param name strings (before building string table)
            // Use section boundaries to bound counts (sections are contiguous)
            int estimateMaxMethods = (GmFieldDefs - GmMethodDefs) / 26;
            int estimateMaxFieldEntries = (GmParamDefs - GmFieldDefs) / 8;
            int estimateMaxParamEntries = (GmFieldOffsets - GmParamDefs) / 8;
            // Quick scan for max methodStart/fieldStart to bound counts
            int scanMaxMethods = 0, scanMaxFields = 0;
            for (int i = 0; i < typeDefCount; i++)
            {
                int off = extTypeDefBase + i * 70;
                if (off + 70 > globalMeta.Length) break;
                uint v32 = RU32(globalMeta, off + 32);
                if (v32 != TdMethodStartSentinel)
                {
                    int ms = (int)(v32 ^ TdMethodStartXor);
                    if (ms > scanMaxMethods) scanMaxMethods = ms;
                }
                uint v4 = RU32(globalMeta, off + 4);
                if (v4 != TdFieldStartSentinel)
                {
                    int fs = (int)(v4 ^ TdFieldStartXor);
                    if (fs > scanMaxFields) scanMaxFields = fs;
                }
            }
            scanMaxMethods = Math.Min(scanMaxMethods + 200, estimateMaxMethods);
            scanMaxFields = Math.Min(scanMaxFields + 200, estimateMaxFieldEntries);
            int scanMaxParamsBound = estimateMaxParamEntries;

            for (int i = 0; i < scanMaxMethods; i++)
            {
                int entryOff = gmBase + GmMethodDefs + i * 26;
                if (entryOff + 26 > globalMeta.Length) break;
                uint key = MethodKey(i);
                uint rawName = RU32(globalMeta, entryOff + 4);
                allNameIndices.Add((rawName - MdNameSub) ^ key);
            }
            // Field name collection (verified formula)
            for (int i = 0; i < scanMaxFields; i++)
            {
                int entryOff = gmBase + GmFieldDefs + i * 8;
                if (entryOff + 8 > globalMeta.Length) break;
                uint key = FieldKey(i);
                uint rawName = RU32(globalMeta, entryOff);
                allNameIndices.Add((rawName ^ FdNameXor) - key);
            }
            // Scan param names (separate section)
            int scanMaxParams = Math.Min(scanMaxParamsBound, estimateMaxParamEntries);
            for (int i = 0; i < scanMaxParams; i++)
            {
                int entryOff = gmBase + GmParamDefs + i * 8;
                if (entryOff + 8 > globalMeta.Length) break;
                uint key = ParamKey(i);
                uint rawName = RU32(globalMeta, entryOff);
                allNameIndices.Add(rawName ^ key ^ PdNameXor);
            }
            Console.WriteLine($"  Scanned: {scanMaxMethods} methods, {scanMaxFields} fields, {scanMaxParams} params");

            // ---- Step 3: Build string table ----
            var stringIndexMap = new Dictionary<uint, uint>(); // encoded nameIndex -> offset in string section
            using var strBuf = new MemoryStream();
            strBuf.WriteByte(0); // offset 0 = empty string
            foreach (uint enc in allNameIndices)
            {
                if (stringIndexMap.ContainsKey(enc)) continue;
                string s = DecryptString(globalMeta, gmBase, enc);
                uint off = (uint)strBuf.Position;
                byte[] bytes = Encoding.UTF8.GetBytes(s);
                strBuf.Write(bytes, 0, bytes.Length);
                strBuf.WriteByte(0);
                stringIndexMap[enc] = off;
            }
            byte[] stringTableBytes = strBuf.ToArray();
            Console.WriteLine($"  Decrypted {stringIndexMap.Count} unique strings ({stringTableBytes.Length} bytes)");

            // ---- Step 4: Build output buffer ----
            using var output = new MemoryStream();
            using var writer = new BinaryWriter(output);

            var headerSize = 256;
            writer.Write(new byte[headerSize]);

            var sections = new Dictionary<string, (int offset, int size)>();

            // ---- String section ----
            int stringOffset = (int)output.Position;
            writer.Write(stringTableBytes);
            int stringSize = stringTableBytes.Length;
            sections["string"] = (stringOffset, stringSize);

            // ---- String literal section (stub) ----
            int stringLiteralOffset = (int)output.Position;
            // TODO: extract string literals from global-metadata
            int stringLiteralSize = 0;
            sections["stringLiteral"] = (stringLiteralOffset, stringLiteralSize);

            int stringLiteralDataOffset = (int)output.Position;
            int stringLiteralDataSize = 0;
            sections["stringLiteralData"] = (stringLiteralDataOffset, stringLiteralDataSize);

            // ---- Image definitions ----
            int imagesOffset = (int)output.Position;
            WriteImageDefinitions(writer, startupMeta, globalMeta, gmBase, imageCount, stringIndexMap);
            int imagesSize = (int)output.Position - imagesOffset;
            sections["images"] = (imagesOffset, imagesSize);

            // ---- Assembly definitions ----
            int assembliesOffset = (int)output.Position;
            WriteAssemblyDefinitions(writer, startupMeta, globalMeta, gmBase, stringIndexMap);
            int assembliesSize = (int)output.Position - assembliesOffset;
            sections["assemblies"] = (assembliesOffset, assembliesSize);

            // ---- Type definitions ----
            int typeDefsOffset = (int)output.Position;
            int finalTypeDefCount = WriteTypeDefinitions(writer, globalMeta, gmBase, stringIndexMap);
            int typeDefsSize = (int)output.Position - typeDefsOffset;
            sections["typeDefs"] = (typeDefsOffset, typeDefsSize);
            Console.WriteLine($"  Type definitions: {finalTypeDefCount}");

            // ---- Write method/field/param definitions ----
            int methodsOffset = (int)output.Position;
            int methodsSize = WriteMethodDefinitions(writer, globalMeta, gmBase, startupMeta, scanMaxMethods, stringIndexMap);
            sections["methods"] = (methodsOffset, methodsSize);

            int paramsOffset = (int)output.Position;
            int paramsSize = WriteParameterDefinitions(writer, globalMeta, gmBase, scanMaxParams, stringIndexMap);
            sections["params"] = (paramsOffset, paramsSize);

            int fieldsOffset = (int)output.Position;
            int fieldsSize = WriteFieldDefinitions(writer, globalMeta, gmBase, scanMaxFields, stringIndexMap);
            sections["fields"] = (fieldsOffset, fieldsSize);

            // Field default values (stub)
            int fieldDefaultOffset = (int)output.Position;
            int fieldDefaultSize = 0;
            sections["fieldDefault"] = (fieldDefaultOffset, fieldDefaultSize);

            // Param default values (stub)
            int paramDefaultOffset = (int)output.Position;
            int paramDefaultSize = 0;
            sections["paramDefault"] = (paramDefaultOffset, paramDefaultSize);

            // Field/param default data (stub)
            int defaultDataOffset = (int)output.Position;
            int defaultDataSize = 0;
            sections["defaultData"] = (defaultDataOffset, defaultDataSize);

            // Field marshaled sizes (stub)
            int marshaledOffset = (int)output.Position;
            int marshaledSize = 0;
            sections["marshaled"] = (marshaledOffset, marshaledSize);

            // Properties (stub)
            int propsOffset = (int)output.Position;
            int propsSize = 0;
            sections["props"] = (propsOffset, propsSize);

            // Events (stub)
            int eventsOffset = (int)output.Position;
            int eventsSize = 0;
            sections["events"] = (eventsOffset, eventsSize);

            // Generic containers (stub)
            int genContOffset = (int)output.Position;
            int genContSize = 0;
            sections["genCont"] = (genContOffset, genContSize);

            // Generic parameters (stub)
            int genParamOffset = (int)output.Position;
            int genParamSize = 0;
            sections["genParam"] = (genParamOffset, genParamSize);

            // Generic parameter constraints (stub)
            int genConstraintOffset = (int)output.Position;
            int genConstraintSize = 0;
            sections["genConstraint"] = (genConstraintOffset, genConstraintSize);

            // Nested types (stub)
            int nestedOffset = (int)output.Position;
            int nestedSize = 0;
            sections["nested"] = (nestedOffset, nestedSize);

            // Interfaces (stub)
            int ifaceOffset = (int)output.Position;
            int ifaceSize = 0;
            sections["iface"] = (ifaceOffset, ifaceSize);

            // Vtable methods (stub)
            int vtableOffset = (int)output.Position;
            int vtableSize = 0;
            sections["vtable"] = (vtableOffset, vtableSize);

            // Interface offsets (stub)
            int ifaceOffsOffset = (int)output.Position;
            int ifaceOffsSize = 0;
            sections["ifaceOffs"] = (ifaceOffsOffset, ifaceOffsSize);

            // Field refs
            int fieldRefsOffset = (int)output.Position;
            int fieldRefsSize = 0;
            sections["fieldRefs"] = (fieldRefsOffset, fieldRefsSize);

            // Referenced assemblies (stub)
            int refAsmOffset = (int)output.Position;
            int refAsmSize = 0;
            sections["refAsm"] = (refAsmOffset, refAsmSize);

            // Attribute data (v29)
            int attrDataOffset = (int)output.Position;
            int attrDataSize = 0;
            sections["attrData"] = (attrDataOffset, attrDataSize);

            // Attribute data range (v29)
            int attrDataRangeOffset = (int)output.Position;
            int attrDataRangeSize = 0;
            sections["attrDataRange"] = (attrDataRangeOffset, attrDataRangeSize);

            // Unresolved virtual calls (stub)
            int unresolvedOffset = (int)output.Position;
            int unresolvedSize = 0;
            sections["unresolved"] = (unresolvedOffset, unresolvedSize);

            int unresolvedRangeOffset = (int)output.Position;
            int unresolvedRangeSize = 0;
            sections["unresolvedRange"] = (unresolvedRangeOffset, unresolvedRangeSize);

            // Windows runtime (stub)
            int winrtNamesOffset = (int)output.Position;
            int winrtNamesSize = 0;
            sections["winrtNames"] = (winrtNamesOffset, winrtNamesSize);

            int winrtStringsOffset = (int)output.Position;
            int winrtStringsSize = 0;
            sections["winrtStrings"] = (winrtStringsOffset, winrtStringsSize);

            // Exported type defs (stub)
            int exportedOffset = (int)output.Position;
            int exportedSize = 0;
            sections["exported"] = (exportedOffset, exportedSize);

            // ---- Write header ----
            output.Position = 0;
            writer.Write(0xFAB11BAFu); // magic
            writer.Write(29);           // version

            // Header fields in v29 order (see Il2CppGlobalMetadataHeader):
            writer.Write((uint)sections["stringLiteral"].offset);
            writer.Write(sections["stringLiteral"].size);
            writer.Write((uint)sections["stringLiteralData"].offset);
            writer.Write(sections["stringLiteralData"].size);
            writer.Write((uint)sections["string"].offset);
            writer.Write(sections["string"].size);
            writer.Write((uint)sections["events"].offset);
            writer.Write(sections["events"].size);
            writer.Write((uint)sections["props"].offset);
            writer.Write(sections["props"].size);
            writer.Write((uint)sections["methods"].offset);
            writer.Write(sections["methods"].size);
            writer.Write((uint)sections["paramDefault"].offset);
            writer.Write(sections["paramDefault"].size);
            writer.Write((uint)sections["fieldDefault"].offset);
            writer.Write(sections["fieldDefault"].size);
            writer.Write((uint)sections["defaultData"].offset);
            writer.Write(sections["defaultData"].size);
            writer.Write(sections["marshaled"].offset);
            writer.Write(sections["marshaled"].size);
            writer.Write((uint)sections["params"].offset);
            writer.Write(sections["params"].size);
            writer.Write((uint)sections["fields"].offset);
            writer.Write(sections["fields"].size);
            writer.Write((uint)sections["genParam"].offset);
            writer.Write(sections["genParam"].size);
            writer.Write((uint)sections["genConstraint"].offset);
            writer.Write(sections["genConstraint"].size);
            writer.Write((uint)sections["genCont"].offset);
            writer.Write(sections["genCont"].size);
            writer.Write((uint)sections["nested"].offset);
            writer.Write(sections["nested"].size);
            writer.Write((uint)sections["iface"].offset);
            writer.Write(sections["iface"].size);
            writer.Write((uint)sections["vtable"].offset);
            writer.Write(sections["vtable"].size);
            writer.Write(sections["ifaceOffs"].offset);
            writer.Write(sections["ifaceOffs"].size);
            writer.Write((uint)sections["typeDefs"].offset);
            writer.Write(sections["typeDefs"].size);
            writer.Write((uint)sections["images"].offset);
            writer.Write(sections["images"].size);
            writer.Write((uint)sections["assemblies"].offset);
            writer.Write(sections["assemblies"].size);
            // v19+ fieldRefs
            writer.Write((uint)sections["fieldRefs"].offset);
            writer.Write(sections["fieldRefs"].size);
            // v20+ referenced assemblies
            writer.Write(sections["refAsm"].offset);
            writer.Write(sections["refAsm"].size);
            // v29+ attribute data
            writer.Write((uint)sections["attrData"].offset);
            writer.Write(sections["attrData"].size);
            writer.Write((uint)sections["attrDataRange"].offset);
            writer.Write(sections["attrDataRange"].size);
            // v22+ unresolved virtual calls
            writer.Write(sections["unresolved"].offset);
            writer.Write(sections["unresolved"].size);
            writer.Write(sections["unresolvedRange"].offset);
            writer.Write(sections["unresolvedRange"].size);
            // v23+ windows runtime
            writer.Write(sections["winrtNames"].offset);
            writer.Write(sections["winrtNames"].size);
            // v27+ windows runtime strings
            writer.Write(sections["winrtStrings"].offset);
            writer.Write(sections["winrtStrings"].size);
            // v24+ exported type defs
            writer.Write(sections["exported"].offset);
            writer.Write(sections["exported"].size);

            var result = output.ToArray();
            Console.WriteLine($"  Output metadata: {result.Length} bytes");
            return result;
        }

        private static int ComputeImageCount(byte[] startupMeta)
        {
            // In the binary, dword_114D024E8 = (0xB90 * magic_const) >> 5 = 2960/40 = 74
            // The value 2960 (0xB90) appears to be from startup-metadata section layout.
            // For this version, it's always 74 (matches AssemblyCount).
            return AssemblyCount;
        }

        /// <summary>
        /// Decrypt all strings from the encrypted string table in global-metadata.
        /// Returns a dictionary of encoded name index -> decrypted UTF-8 bytes.
        /// </summary>
        private static Dictionary<uint, byte[]> DecryptStringTable(byte[] gm, int gmBase)
        {
            var result = new Dictionary<uint, byte[]>();
            int strTableOffset = gmBase + GmStringTable;
            int strTableEnd = gm.Length; // strings go to end of file

            // We can't enumerate all strings directly from the table since they're
            // indexed by encoded nameIndex. Instead, scan the type/image/assembly defs
            // and decrypt on demand.
            // For the MVP, we'll collect all name indices during def parsing and
            // decrypt them. Here we provide the decrypt function.
            return result;
        }

        /// <summary>
        /// Decrypt a single string from the encrypted string table.
        /// </summary>
        public static string DecryptString(byte[] gm, int gmBase, uint encodedNameIndex)
        {
            if (encodedNameIndex == 0xFFFFFFFF) return "";

            int nameOffset = (int)(encodedNameIndex & 0xFFFFFF);
            int strLen = (int)((encodedNameIndex >> 24) & 0xFF);
            if (strLen == 0) return "";

            int srcOffset = gmBase + GmStringTable + nameOffset;
            if (srcOffset + strLen > gm.Length) return "";

            int numQwords = (strLen + 7) / 8;
            byte[] decrypted = new byte[numQwords * 8];

            // Copy source data (pad to qword boundary)
            int copyLen = Math.Min(numQwords * 8, gm.Length - srcOffset);
            Buffer.BlockCopy(gm, srcOffset, decrypted, 0, copyLen);

            // XOR decrypt
            ulong key = (StrKeyMul * (uint)nameOffset + StrKeyAdd) ^ StrKeyXor;
            for (int i = 0; i < numQwords; i++)
            {
                ulong val = BitConverter.ToUInt64(decrypted, i * 8);
                val ^= key;
                BitConverter.GetBytes(val).CopyTo(decrypted, i * 8);
                key += StrKeyInc;
            }

            // Truncate to actual length and decode UTF-8
            return Encoding.UTF8.GetString(decrypted, 0, strLen);
        }

        /// <summary>
        /// Decrypt a string and write it to the output, returning the offset in the string section.
        /// </summary>
        private static uint WriteDecryptedString(
            BinaryWriter writer, int stringSectionStart,
            byte[] gm, int gmBase, uint encodedNameIndex,
            Dictionary<uint, uint> indexMap)
        {
            if (indexMap.TryGetValue(encodedNameIndex, out uint existing))
                return existing;

            string s = DecryptString(gm, gmBase, encodedNameIndex);
            uint offset = (uint)(writer.BaseStream.Position - stringSectionStart);
            byte[] bytes = Encoding.UTF8.GetBytes(s);
            writer.Write(bytes);
            writer.Write((byte)0);
            indexMap[encodedNameIndex] = offset;
            return offset;
        }

        private static void WriteImageDefinitions(
            BinaryWriter writer, byte[] sm, byte[] gm, int gmBase,
            int imageCount, Dictionary<uint, uint> stringMap)
        {
            ulong counter = ImgCounterStart;

            for (int i = 0; i < imageCount; i++)
            {
                uint xorKey = (uint)(counter >> ImgCounterShift);
                int entryBase = SmImageEntries + i * 40; // 10 DWORDs = 40 bytes
                // v52 points to entryBase + 20 (DWORD index 5)
                int v52 = entryBase + 20;

                // Read all 10 DWORDs of the entry
                uint d0 = RU32(sm, entryBase);       // v52[-5]
                uint d1 = RU32(sm, entryBase + 4);   // v52[-4]
                uint d2 = RU32(sm, entryBase + 8);   // v52[-3]
                uint d3 = RU32(sm, entryBase + 12);  // v52[-2]
                uint d4 = RU32(sm, entryBase + 16);  // v52[-1]
                uint d5 = RU32(sm, entryBase + 20);  // v52[0]
                uint d6 = RU32(sm, entryBase + 24);  // v52[1]
                uint d7 = RU32(sm, entryBase + 28);  // v52[2]
                uint d8 = RU32(sm, entryBase + 32);  // v52[3] - name index
                uint d9 = RU32(sm, entryBase + 36);  // v52[4]

                // Deobfuscate name index
                uint nameIdx = d8 ^ xorKey ^ ImgXorNameIdx;
                uint imgNameIndex = stringMap.TryGetValue(nameIdx, out uint sni) ? sni : 0;

                // Verified formulas from agent analysis
                int imgTypeStart = (int)((d6 - ImgSubField24Pre) ^ xorKey);
                uint imgTypeCount = (d2 ^ xorKey ^ ImgXorField76) ^ 0x3518CB75;
                uint imgAssemblyIdx = d5 ^ xorKey ^ ImgXorField72;

                // Write standard Il2CppImageDefinition (v29: 40 bytes)
                // uint nameIndex, int assemblyIndex, int typeStart, uint typeCount,
                // int exportedTypeStart, uint exportedTypeCount,
                // int entryPointIndex, uint token,
                // int customAttributeStart, uint customAttributeCount
                writer.Write(imgNameIndex);        // nameIndex
                writer.Write((int)imgAssemblyIdx); // assemblyIndex
                writer.Write(imgTypeStart);        // typeStart
                writer.Write(imgTypeCount);        // typeCount
                writer.Write(0);                   // exportedTypeStart
                writer.Write(0u);                  // exportedTypeCount
                writer.Write(-1);                  // entryPointIndex
                writer.Write(0u);                  // token
                writer.Write(0);                   // customAttributeStart
                writer.Write(0u);                  // customAttributeCount

                counter += ImgCounterInc;
            }
        }

        private static void WriteAssemblyDefinitions(
            BinaryWriter writer, byte[] sm, byte[] gm, int gmBase,
            Dictionary<uint, uint> stringMap)
        {
            ulong counter = AsmCounterStart;
            int secCounter = AsmSecCounterStart;

            for (int i = 0; i < AssemblyCount; i++)
            {
                uint xorKey = (uint)(counter >> AsmCounterShift);
                uint secXor = (uint)secCounter ^ AsmSecXorMask;

                // Assembly entry: 4 DWORDs at SmAssemblyEntries + i*16
                int asmBase = SmAssemblyEntries + i * 16;
                // Aux data: 44-byte stride at SmAssemblyAux
                int auxBase = SmAssemblyAux + i * 44;

                // Read assembly entry DWORDs
                // v72 layout: v72[-2], v72[-1], v72[0], v72[1] at 4-DWORD stride
                int v72off = asmBase;
                uint a_m2 = RU32(sm, v72off - 8);  // v72[-2] if valid
                uint a_m1 = RU32(sm, v72off - 4);  // v72[-1]
                uint a_0 = RU32(sm, v72off);        // v72[0]
                uint a_1 = RU32(sm, v72off + 4);    // v72[1]

                // Deobfuscate image index
                uint imageField = a_0 ^ secXor;
                int imageIndex;
                if (imageField == AsmNullImageMarker)
                    imageIndex = -1;
                else
                    imageIndex = (int)(imageField ^ AsmImageDeobfXor);

                // Deobfuscate name from aux data
                // v73 is at auxBase with 44-byte stride, 8-byte sub-entries (int8x8_t)
                // For name: v73[1].i32[0] ^ xorKey ^ AsmNameXor
                uint nameField = RU32(sm, auxBase + 8) ^ xorKey ^ AsmNameXor;
                string asmName = DecryptString(gm, gmBase, nameField);

                // Write standard Il2CppAssemblyDefinition (v29: 64 bytes)
                // int imageIndex, uint token, int refAsmStart, int refAsmCount
                // + Il2CppAssemblyNameDefinition (48 bytes)
                writer.Write(imageIndex);       // imageIndex
                writer.Write(0u);               // token
                writer.Write(0);                // referencedAssemblyStart
                writer.Write(0);                // referencedAssemblyCount

                // Il2CppAssemblyNameDefinition:
                writer.Write(0u);     // nameIndex (TODO: proper string mapping)
                writer.Write(0u);     // cultureIndex
                writer.Write(0u);     // publicKeyIndex
                writer.Write(0u);     // hash_alg
                writer.Write(0);      // hash_len
                writer.Write(0u);     // flags
                writer.Write(0);      // major
                writer.Write(0);      // minor
                writer.Write(0);      // build
                writer.Write(0);      // revision
                writer.Write(new byte[8]); // public_key_token

                counter += AsmCounterInc;
                secCounter += AsmSecCounterInc;
            }
        }

        private static int WriteTypeDefinitions(
            BinaryWriter writer, byte[] gm, int gmBase,
            Dictionary<uint, uint> stringMap)
        {
            int extTypeDefBase = gmBase + GmExtTypeDefs;
            int typeDefCount = 84_691; // verified: entries after this are garbage

            Console.WriteLine($"  Writing {typeDefCount} type definitions...");

            // First pass: extract fieldStart, methodStart, interfacesStart for count computation
            var fieldStarts = new int[typeDefCount];
            var methodStarts = new int[typeDefCount];
            var ifaceStarts = new int[typeDefCount];

            for (int i = 0; i < typeDefCount; i++)
            {
                int entryOff = extTypeDefBase + i * 70;
                if (entryOff + 70 > gm.Length) { typeDefCount = i; break; }

                uint v4 = RU32(gm, entryOff + 4);
                uint v24 = RU32(gm, entryOff + 24);
                uint v32 = RU32(gm, entryOff + 32);

                fieldStarts[i] = v4 == TdFieldStartSentinel ? -1 : (int)(v4 ^ TdFieldStartXor);
                methodStarts[i] = v32 == TdMethodStartSentinel ? -1 : (int)(v32 ^ TdMethodStartXor);
                ifaceStarts[i] = v24 == TdIfaceStartSentinel ? -1 : (int)(v24 ^ TdIfaceStartXor);
            }

            // Compute counts by finding the next valid start index
            var fieldCounts = new ushort[typeDefCount];
            var methodCounts = new ushort[typeDefCount];
            var ifaceCounts = new ushort[typeDefCount];

            ComputeCounts(fieldStarts, fieldCounts, typeDefCount);
            ComputeCounts(methodStarts, methodCounts, typeDefCount);
            ComputeCounts(ifaceStarts, ifaceCounts, typeDefCount);

            // Second pass: write type definitions with all fields
            for (int i = 0; i < typeDefCount; i++)
            {
                int e = extTypeDefBase + i * 70;

                uint nameIndex = stringMap.TryGetValue(RU32(gm, e + 40) - TdNameSub, out uint ni) ? ni : 0;
                uint nsIndex = stringMap.TryGetValue(RU32(gm, e + 36) ^ TdNsXor, out uint nsi) ? nsi : 0;

                int fStart = fieldStarts[i] >= 0 ? fieldStarts[i] : 0;
                int mStart = methodStarts[i] >= 0 ? methodStarts[i] : 0;
                ushort method_count = (ushort)(RU16(gm, e + 58) + TdMethodCountAdd);
                ushort field_count = (ushort)(RU16(gm, e + 62) + 0x8B20); // verified formula

                uint token = RU32(gm, e + 28) - TdTokenSub;

                writer.Write(nameIndex);          // nameIndex
                writer.Write(nsIndex);            // namespaceIndex
                writer.Write(0);                  // byvalTypeIndex (safe: use 0)
                writer.Write(-1);                 // declaringTypeIndex
                writer.Write(-1);                 // parentIndex
                writer.Write(-1);                 // elementTypeIndex
                writer.Write(-1);                 // genericContainerIndex
                writer.Write(0u);                 // flags
                writer.Write(fStart);             // fieldStart
                writer.Write(mStart);             // methodStart
                writer.Write(0);                  // eventStart
                writer.Write(0);                  // propertyStart
                writer.Write(0);                  // nestedTypesStart
                writer.Write(0);                  // interfacesStart
                writer.Write(0);                  // vtableStart
                writer.Write(0);                  // interfaceOffsetsStart
                writer.Write(method_count);       // method_count
                writer.Write((ushort)0);          // property_count
                writer.Write(field_count);        // field_count
                writer.Write((ushort)0);          // event_count
                writer.Write((ushort)0);          // nested_type_count
                writer.Write((ushort)0);          // vtable_count
                writer.Write((ushort)0);          // interfaces_count
                writer.Write((ushort)0);          // interface_offsets_count
                writer.Write(0u);                 // bitfield
                writer.Write(token);              // token
            }

            return typeDefCount;
        }

        private static void ComputeCounts(int[] starts, ushort[] counts, int total)
        {
            for (int i = 0; i < total; i++)
            {
                if (starts[i] < 0) { counts[i] = 0; continue; }
                int nextStart = int.MaxValue;
                for (int j = i + 1; j < total && j < i + 500; j++)
                {
                    if (starts[j] >= 0 && starts[j] > starts[i])
                    {
                        nextStart = starts[j];
                        break;
                    }
                }
                counts[i] = nextStart == int.MaxValue ? (ushort)0 : (ushort)Math.Min(nextStart - starts[i], 65535);
            }
        }

        private static int WriteMethodDefinitions(
            BinaryWriter writer, byte[] gm, int gmBase, byte[] sm,
            int totalMethods, Dictionary<uint, uint> stringMap)
        {
            int methodBase = gmBase + GmMethodDefs;
            int startPos = (int)writer.BaseStream.Position;

            for (int i = 0; i < totalMethods; i++)
            {
                int entryOff = methodBase + i * 26;
                if (entryOff + 26 > gm.Length) break;

                uint key = MethodKey(i);

                uint rawName = RU32(gm, entryOff + 4);
                uint encodedName = (rawName - MdNameSub) ^ key;
                uint nameIndex = stringMap.TryGetValue(encodedName, out uint ni) ? ni : 0;

                uint rawRetType = RU32(gm, entryOff);
                int returnType = (int)((rawRetType - MdRetTypeSub) ^ key);

                uint rawParamStart = RU32(gm, entryOff + 8);
                int parameterStart = (int)(rawParamStart ^ key ^ MdParamXor);

                ushort rawIFlags = RU16(gm, entryOff + 12);
                ushort iflags = (ushort)(rawIFlags ^ (key & 0xFFFF) ^ MdIFlagsXor);

                ushort rawSlot = RU16(gm, entryOff + 14);
                ushort slot = (ushort)((rawSlot + MdSlotAdd) ^ (key & 0xFFFF));

                ushort rawFlags = RU16(gm, entryOff + 20);
                ushort flags = (ushort)((rawFlags + MdFlagsAdd) ^ (key & 0xFFFF));

                short rawGenCont = (short)RU16(gm, entryOff + 22);
                int genericContainerIndex = (short)(rawGenCont ^ (key & 0xFFFF) ^ MdGenContXor);

                byte rawParamCount = gm[entryOff + 24];
                int parameterCount = (byte)((rawParamCount - MdParamCountSub) ^ (key & 0xFF));

                // v29 Il2CppMethodDefinition: 24 bytes
                // nameIndex, declaringType(inferred), returnType, parameterStart,
                // genericContainerIndex, token, flags, iflags, slot, parameterCount
                writer.Write(nameIndex);
                writer.Write(-1);                     // declaringType (filled by executor)
                writer.Write(returnType);
                writer.Write(parameterStart);
                writer.Write(genericContainerIndex);
                writer.Write((uint)((i + 1) << 24) | 6u); // token (MethodDef = 0x06)
                writer.Write(flags);
                writer.Write(iflags);
                writer.Write(slot);
                writer.Write((ushort)parameterCount);
            }

            return (int)writer.BaseStream.Position - startPos;
        }

        private static int WriteFieldDefinitions(
            BinaryWriter writer, byte[] gm, int gmBase,
            int totalFields, Dictionary<uint, uint> stringMap)
        {
            int fieldBase = gmBase + GmFieldDefs;
            int startPos = (int)writer.BaseStream.Position;

            for (int i = 0; i < totalFields; i++)
            {
                int entryOff = fieldBase + i * 8;
                if (entryOff + 8 > gm.Length) break;

                uint key = FieldKey(i);

                uint rawName = RU32(gm, entryOff);
                uint encodedName = (rawName ^ FdNameXor) - key;
                uint nameIndex = stringMap.TryGetValue(encodedName, out uint ni) ? ni : 0;

                uint rawType = RU32(gm, entryOff + 4);
                int typeIndex = (int)(rawType - key + FdTypeAdd);

                // v29 Il2CppFieldDefinition: 12 bytes
                // nameIndex, typeIndex, token
                writer.Write(nameIndex);
                writer.Write(typeIndex);
                writer.Write((uint)((i + 1) << 24) | 4u); // token (Field = 0x04)
            }

            return (int)writer.BaseStream.Position - startPos;
        }

        private static int WriteParameterDefinitions(
            BinaryWriter writer, byte[] gm, int gmBase,
            int totalParams, Dictionary<uint, uint> stringMap)
        {
            int paramBase = gmBase + GmParamDefs;
            int startPos = (int)writer.BaseStream.Position;

            for (int i = 0; i < totalParams; i++)
            {
                int entryOff = paramBase + i * 8;
                if (entryOff + 8 > gm.Length) break;

                uint key = ParamKey(i);

                uint rawName = RU32(gm, entryOff);
                uint encodedName = rawName ^ key ^ PdNameXor;
                uint nameIndex = stringMap.TryGetValue(encodedName, out uint ni) ? ni : 0;

                uint rawType = RU32(gm, entryOff + 4);
                int typeIndex = (int)((rawType - PdTypeSub) ^ key);

                // v29 Il2CppParameterDefinition: 8 bytes (no token in v29+)
                // nameIndex, token(unused), typeIndex
                // Actually: nameIndex(4) + token(4) + typeIndex(4) = 12 bytes? No...
                // Il2CppParameterDefinition v19+: nameIndex(4), token(4), typeIndex(4) = 12 bytes
                writer.Write(nameIndex);
                writer.Write(0u); // token
                writer.Write(typeIndex);
            }

            return (int)writer.BaseStream.Position - startPos;
        }

        // Key derivation functions
        private static uint MethodKey(int index)
        {
            return (uint)((MdKeyMul * (uint)index + MdKeyAdd) ^ MdKeyXor);
        }

        private static uint FieldKey(int index)
        {
            return (uint)((0x9617E3UL * ((0x57C1U * (uint)index) ^ 0x631C48U)) >> 12);
        }

        private static uint ParamKey(int index)
        {
            return (uint)(((0x425FU * (uint)index) ^ 0x84DA36U) + 0x840D97U);
        }

        // ---- Helpers ----
        private static uint RU32(byte[] data, int offset)
        {
            if (offset < 0 || offset + 4 > data.Length) return 0;
            return BitConverter.ToUInt32(data, offset);
        }

        private static ushort RU16(byte[] data, int offset)
        {
            if (offset < 0 || offset + 2 > data.Length) return 0;
            return BitConverter.ToUInt16(data, offset);
        }

        private static long RI64(byte[] data, int offset)
        {
            if (offset < 0 || offset + 8 > data.Length) return 0;
            return BitConverter.ToInt64(data, offset);
        }
    }
}

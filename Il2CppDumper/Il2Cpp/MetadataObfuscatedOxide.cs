using System;
using System.Collections.Generic;
using System.IO;

namespace Il2CppDumper
{
    /// <summary>
    /// Transcodes Oxide: Survival Island (com.catsbit.oxidesurvivalisland) encrypted
    /// global-metadata.dat into standard Unity v31 metadata.
    ///
    /// Two-layer XOR encryption:
    ///   Layer 1: Wrapper XOR on first 732 bytes, key = (0xAC - i%256) &amp; 0xFF
    ///   Layer 2: Per-section position-dependent XOR on 7 encrypted sections
    ///
    /// The wrapper contains 59 (size, count, offset) triples at 12B intervals
    /// starting at offset 0x18. Encrypted sections have a per-section adjustment
    /// applied to the triple offset before decryption.
    ///
    /// Struct compaction vs standard v31:
    ///   TypeDef   82 → 88  (compressed indices, reordered fields)
    ///   Method    32 → 36  (declaringType/returnType as u16, no returnParameterToken)
    ///   Field      8 → 12  (no token)
    ///   Property  24 → 20  (has customAttributeIndex, removed for v31)
    ///   Image     36 → 40  (missing customAttributeCount)
    ///   Assembly  68 → 64  (extra int at index [4])
    /// </summary>
    public static class MetadataObfuscatedOxide
    {
        private const int WrapperSize = 732;
        private const uint WrapperMagic = 0x274159DA;
        private const int NumTriples = 59;
        private const int StdHeaderSize = 256;

        private static readonly (int Tri, int Adj, bool TypeB)[] EncSections =
        {
            (40, -0x28, false), // SEC1: methods       (Type A)
            (51, +0x2C, false), // SEC2: strLit offsets (Type A)
            (21, -0x1C, true),  // SEC3                (Type B)
            (31, +0x18, true),  // SEC4: strings       (Type B)
            (23, -0x34, true),  // SEC5                (Type B)
            (19, -0x24, false), // SEC6: strLitData    (Type A)
            (10, +0x20, false), // SEC7: assemblies    (Type A)
        };

        public static bool IsObfuscated(byte[] raw)
        {
            if (raw.Length < WrapperSize) return false;
            byte b0 = (byte)(raw[0] ^ ((0xAC - 0) & 0xFF));
            byte b1 = (byte)(raw[1] ^ ((0xAC - 1) & 0xFF));
            byte b2 = (byte)(raw[2] ^ ((0xAC - 2) & 0xFF));
            byte b3 = (byte)(raw[3] ^ ((0xAC - 3) & 0xFF));
            uint magic = (uint)(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24));
            return magic == WrapperMagic;
        }

        public static byte[] Transcode(byte[] raw)
        {
            var data = (byte[])raw.Clone();

            // Layer 1: XOR decrypt wrapper (first 732 bytes)
            for (int i = 0; i < WrapperSize; i++)
                data[i] ^= (byte)((0xAC - (i % 256)) & 0xFF);

            if (BitConverter.ToUInt32(data, 0) != WrapperMagic)
                throw new InvalidDataException("Oxide: wrapper magic mismatch");

            // Read 59 triples: (size, count, offset) at offset 0x18
            var triples = new (int Size, int Count, int Off)[NumTriples];
            for (int i = 0; i < NumTriples; i++)
            {
                int p = 0x18 + i * 12;
                triples[i] = (
                    BitConverter.ToInt32(data, p),
                    BitConverter.ToInt32(data, p + 4),
                    BitConverter.ToInt32(data, p + 8)
                );
            }

            // Build adjustment map for encrypted triples
            var adjMap = new Dictionary<int, int>();
            foreach (var (tri, adj, _) in EncSections)
                adjMap[tri] = adj;

            // Layer 2: decrypt each encrypted section
            foreach (var (tri, adj, typeB) in EncSections)
            {
                int sz = triples[tri].Size;
                int off = triples[tri].Off + adj;
                if (sz <= 0 || off < 0 || off + sz > data.Length) continue;
                for (int i = 0; i < sz; i++)
                {
                    byte key = typeB
                        ? (byte)((i + sz + 0x1D) & 0xFF)
                        : (byte)((i - sz - 0x1D) & 0xFF);
                    data[off + i] ^= key;
                }
            }

            // Actual data offset: triple.Off + adjustment for encrypted, triple.Off for plaintext
            int DataOff(int triIdx) =>
                triples[triIdx].Off + (adjMap.TryGetValue(triIdx, out var a) ? a : 0);

            // ────── String data (SEC4, adjusted +0x18) ──────
            // Append synthetic single-letter names (T,U,V,W,X,Y,Z) for generic parameters.
            // Generic-parameter names are not recoverable from the obfuscated metadata, so
            // each generic parameter resolves to one of these by position (→ <T, U>).
            byte[] genLetterNames = { (byte)'T', (byte)'U', (byte)'V', (byte)'W', (byte)'X', (byte)'Y', (byte)'Z' };
            int[] genParamNameIdx = new int[genLetterNames.Length];
            byte[] stringData;
            {
                byte[] raw31 = Slice(data, DataOff(31), triples[31].Size);
                stringData = new byte[raw31.Length + genLetterNames.Length * 2];
                Buffer.BlockCopy(raw31, 0, stringData, 0, raw31.Length);
                for (int i = 0; i < genLetterNames.Length; i++)
                {
                    genParamNameIdx[i] = raw31.Length + i * 2;
                    stringData[raw31.Length + i * 2] = genLetterNames[i];
                    stringData[raw31.Length + i * 2 + 1] = 0;
                }
            }

            // ────── StringLiteral data (SEC6, adjusted -0x24) ──────
            byte[] stringLiteralData = Slice(data, DataOff(19), triples[19].Size);

            // ────── StringLiterals: fence-post uint32 offsets → standard 8B pairs ──────
            byte[] outStringLiterals;
            {
                int offBase = DataOff(51);
                int cnt = triples[51].Count;
                int numLiterals = cnt - 1;
                outStringLiterals = new byte[numLiterals * 8];
                for (int i = 0; i < numLiterals; i++)
                {
                    int di = BitConverter.ToInt32(data, offBase + i * 4);
                    int next = BitConverter.ToInt32(data, offBase + (i + 1) * 4);
                    int len = next - di;
                    if (len < 0) len = 0;
                    BitConverter.GetBytes((uint)len).CopyTo(outStringLiterals, i * 8);
                    BitConverter.GetBytes(di).CopyTo(outStringLiterals, i * 8 + 4);
                }
            }

            // ────── TypeDefs: 82B → 88B ──────
            // genericContainerIndex is at @38 (u16, 0xFFFF→none) and forms a 0..N space
            // shared with methods. The genericContainers array itself is not recoverable,
            // so for each generic type we synthesize a container using the arity parsed
            // from the type name's backtick suffix (`2 → 2 params). Collected here, built
            // below. This restores <T,U> in signatures and fixes DummyDll generation.
            var typeContainers = new List<(int Gc, int Owner, int Argc)>();
            int maxTypeGc = -1;
            int strBase31 = DataOff(31);

            // The declared triple offset points 82 bytes (one entry) past the real array
            // start: index 0 is the leading <Module> typedef. The count is already the true
            // total, so we only shift the base back by one entry. Without this every typedef
            // sits one slot below the binary's klassIndex space and all class field/return
            // types resolve to the neighbouring (wrong) type.
            int typeDefCount = triples[49].Count;
            byte[] outTypeDefs;
            {
                int cnt = typeDefCount;
                int srcBase = DataOff(49) - 82;
                outTypeDefs = new byte[cnt * 88];
                for (int i = 0; i < cnt; i++)
                {
                    int s = srcBase + i * 82;
                    int d = i * 88;

                    int nameIdx     = BitConverter.ToInt32(data, s + 18);
                    int nsIdx       = BitConverter.ToInt32(data, s + 22);
                    int byvalType   = BitConverter.ToInt32(data, s + 26);
                    uint flags      = BitConverter.ToUInt16(data, s + 40);
                    int fieldStart  = BitConverter.ToInt32(data, s + 44);
                    int methodStart = BitConverter.ToInt32(data, s + 48);
                    int eventStart  = BitConverter.ToInt32(data, s + 52);
                    int propStart   = BitConverter.ToInt32(data, s + 56);
                    ushort methodCnt  = BitConverter.ToUInt16(data, s + 76);
                    ushort propCnt    = BitConverter.ToUInt16(data, s + 78);
                    ushort fieldCnt   = BitConverter.ToUInt16(data, s + 80);
                    uint token      = BitConverter.ToUInt32(data, s + 14);
                    ushort gcRaw    = BitConverter.ToUInt16(data, s + 38);

                    int genContIdx = -1;
                    if (gcRaw != 0xFFFF)
                    {
                        int argc = ParseBacktickArity(data, strBase31 + nameIdx);
                        if (argc > 0)
                        {
                            genContIdx = gcRaw;
                            typeContainers.Add((gcRaw, i, argc));
                            if (gcRaw > maxTypeGc) maxTypeGc = gcRaw;
                        }
                    }

                    // Standard v31 TypeDef (88B)
                    BitConverter.GetBytes(nameIdx).CopyTo(outTypeDefs, d + 0);
                    BitConverter.GetBytes(nsIdx).CopyTo(outTypeDefs, d + 4);
                    BitConverter.GetBytes(byvalType).CopyTo(outTypeDefs, d + 8);
                    BitConverter.GetBytes(-1).CopyTo(outTypeDefs, d + 12);        // declaringTypeIndex
                    BitConverter.GetBytes(-1).CopyTo(outTypeDefs, d + 16);        // parentIndex
                    BitConverter.GetBytes(-1).CopyTo(outTypeDefs, d + 20);        // elementTypeIndex
                    BitConverter.GetBytes(genContIdx).CopyTo(outTypeDefs, d + 24); // genericContainerIndex
                    BitConverter.GetBytes(flags).CopyTo(outTypeDefs, d + 28);
                    BitConverter.GetBytes(fieldStart).CopyTo(outTypeDefs, d + 32);
                    BitConverter.GetBytes(methodStart).CopyTo(outTypeDefs, d + 36);
                    BitConverter.GetBytes(eventStart).CopyTo(outTypeDefs, d + 40);
                    BitConverter.GetBytes(propStart).CopyTo(outTypeDefs, d + 44);
                    BitConverter.GetBytes(-1).CopyTo(outTypeDefs, d + 48);        // nestedTypesStart
                    BitConverter.GetBytes(-1).CopyTo(outTypeDefs, d + 52);        // interfacesStart
                    BitConverter.GetBytes(-1).CopyTo(outTypeDefs, d + 56);        // vtableStart
                    BitConverter.GetBytes(-1).CopyTo(outTypeDefs, d + 60);        // interfaceOffsetsStart
                    BitConverter.GetBytes(methodCnt).CopyTo(outTypeDefs, d + 64);
                    BitConverter.GetBytes(propCnt).CopyTo(outTypeDefs, d + 66);
                    BitConverter.GetBytes(fieldCnt).CopyTo(outTypeDefs, d + 68);
                    BitConverter.GetBytes((ushort)0).CopyTo(outTypeDefs, d + 70); // event_count
                    BitConverter.GetBytes((ushort)0).CopyTo(outTypeDefs, d + 72); // nested_type_count
                    BitConverter.GetBytes((ushort)0).CopyTo(outTypeDefs, d + 74); // vtable_count
                    BitConverter.GetBytes((ushort)0).CopyTo(outTypeDefs, d + 76); // interfaces_count
                    BitConverter.GetBytes((ushort)0).CopyTo(outTypeDefs, d + 78); // interface_offsets_count
                    BitConverter.GetBytes(0u).CopyTo(outTypeDefs, d + 80);        // bitfield
                    BitConverter.GetBytes(token).CopyTo(outTypeDefs, d + 84);
                }
            }

            // ────── Methods: 32B → 36B (insert returnParameterToken) ──────
            byte[] outMethods;
            {
                int cnt = triples[40].Count;
                int srcBase = DataOff(40);
                outMethods = new byte[cnt * 36];
                for (int i = 0; i < cnt; i++)
                {
                    int s = srcBase + i * 32;
                    int d = i * 36;

                    int nameIdx     = BitConverter.ToInt32(data, s + 0);
                    ushort declRaw  = BitConverter.ToUInt16(data, s + 4);
                    int declType    = declRaw == 0 ? -1 : declRaw - 1; // 1-based → 0-based
                    int retType     = BitConverter.ToInt32(data, s + 6);  // u32 index into il2Cpp.types
                    int paramStart  = BitConverter.ToInt32(data, s + 14);
                    // @18 holds a real genericContainerIndex for ~3.5k generic methods,
                    // but the obfuscated metadata has no recoverable genericContainers
                    // array — force -1 so the decompiler doesn't index an empty array.
                    // (Generic methods lose their <T> signature; everything else is intact.)
                    int genCont     = -1;
                    uint token      = BitConverter.ToUInt32(data, s + 20);
                    ushort flags    = BitConverter.ToUInt16(data, s + 24);
                    ushort iflags   = BitConverter.ToUInt16(data, s + 26);
                    ushort slot     = BitConverter.ToUInt16(data, s + 28);
                    ushort paramCnt = BitConverter.ToUInt16(data, s + 30);

                    BitConverter.GetBytes(nameIdx).CopyTo(outMethods, d + 0);
                    BitConverter.GetBytes(declType).CopyTo(outMethods, d + 4);
                    BitConverter.GetBytes(retType).CopyTo(outMethods, d + 8);
                    BitConverter.GetBytes(0).CopyTo(outMethods, d + 12);          // returnParameterToken
                    BitConverter.GetBytes(paramStart).CopyTo(outMethods, d + 16);
                    BitConverter.GetBytes(genCont).CopyTo(outMethods, d + 20);
                    BitConverter.GetBytes(token).CopyTo(outMethods, d + 24);
                    BitConverter.GetBytes(flags).CopyTo(outMethods, d + 28);
                    BitConverter.GetBytes(iflags).CopyTo(outMethods, d + 30);
                    BitConverter.GetBytes(slot).CopyTo(outMethods, d + 32);
                    BitConverter.GetBytes(paramCnt).CopyTo(outMethods, d + 34);
                }
            }

            // ────── Fields: triple[21] (SEC3), 12B standard — pass-through ──────
            byte[] outFields = Slice(data, DataOff(21), triples[21].Size);

            // ────── Parameters: triple[32], 12B standard ──────
            // The declared triple offset points 3 entries (36 bytes) before the real
            // array start (leading junk), so method.parameterStart indexes directly from
            // Off+36. Emit the full count from there (extends 36B past the nominal triple
            // end, still well within the file).
            byte[] outParams = Slice(data, DataOff(32) + 36, triples[32].Count * 12);

            // ────── Properties: triple[23] (SEC5), 20B standard — pass-through ──────
            byte[] outProperties = Slice(data, DataOff(23), triples[23].Size);

            // ────── Images: 36B → 40B (expand typeStart/typeCount from u16) ──────
            // The runtime has 182 image slots (the binary's CodeRegistration search
            // depends on that count). Raw index 0 is a garbage sentinel
            // (nameIdx=0xFFFFFFFF, typeStart/typeCount=0xFFFF); real images are
            // raw[1..N-1]. Keep all 182 slots but sanitize any bad entry to an empty
            // image so the type-dump loop doesn't walk out of bounds.
            byte[] outImages;
            {
                int cnt = triples[1].Count;
                int srcBase = DataOff(1);
                int typeTotal = typeDefCount;
                int asmCount = triples[10].Count;
                outImages = new byte[cnt * 40];
                for (int i = 0; i < cnt; i++)
                {
                    int s = srcBase + i * 36;
                    int d = i * 40;
                    int nameIdx       = BitConverter.ToInt32(data, s + 0);
                    int asmIdx        = BitConverter.ToInt32(data, s + 4);
                    ushort typeStart  = BitConverter.ToUInt16(data, s + 8);
                    ushort typeCount  = BitConverter.ToUInt16(data, s + 10);
                    short expStart    = BitConverter.ToInt16(data, s + 12);
                    ushort expCountR  = BitConverter.ToUInt16(data, s + 14);
                    uint expCount     = expCountR == 0xFFFF ? 0u : expCountR;
                    // @16: unknown (4B, always 0) — skipped
                    int entryPoint    = BitConverter.ToInt32(data, s + 20);
                    uint token        = BitConverter.ToUInt32(data, s + 24);
                    // @28/@32 hold a large cumulative range (not customAttribute data,
                    // which we don't have) — zero them so attribute parsing is a no-op.

                    bool bad = (uint)nameIdx == 0xFFFFFFFF
                               || asmIdx < 0 || asmIdx >= asmCount
                               || typeStart + typeCount > typeTotal;
                    if (bad)
                    {
                        // Empty placeholder image — safe name(0), no types.
                        BitConverter.GetBytes(0).CopyTo(outImages, d + 0);
                        BitConverter.GetBytes(0).CopyTo(outImages, d + 4);
                        BitConverter.GetBytes(0).CopyTo(outImages, d + 8);
                        BitConverter.GetBytes(0u).CopyTo(outImages, d + 12);
                        BitConverter.GetBytes(0).CopyTo(outImages, d + 16);
                        BitConverter.GetBytes(0u).CopyTo(outImages, d + 20);
                        BitConverter.GetBytes(0).CopyTo(outImages, d + 24);
                        BitConverter.GetBytes(1u).CopyTo(outImages, d + 28); // token=1
                        BitConverter.GetBytes(0).CopyTo(outImages, d + 32);
                        BitConverter.GetBytes(0u).CopyTo(outImages, d + 36);
                        continue;
                    }

                    BitConverter.GetBytes(nameIdx).CopyTo(outImages, d + 0);
                    BitConverter.GetBytes(asmIdx).CopyTo(outImages, d + 4);
                    BitConverter.GetBytes((int)typeStart).CopyTo(outImages, d + 8);
                    BitConverter.GetBytes((uint)typeCount).CopyTo(outImages, d + 12);
                    BitConverter.GetBytes((int)expStart).CopyTo(outImages, d + 16);
                    BitConverter.GetBytes(expCount).CopyTo(outImages, d + 20);
                    BitConverter.GetBytes(entryPoint).CopyTo(outImages, d + 24);
                    BitConverter.GetBytes(token).CopyTo(outImages, d + 28);
                    BitConverter.GetBytes(0).CopyTo(outImages, d + 32);  // customAttributeStart
                    BitConverter.GetBytes(0u).CopyTo(outImages, d + 36); // customAttributeCount
                }
            }

            // ────── Assemblies: 68B → 64B (drop int at index [4]) ──────
            byte[] outAssemblies;
            {
                int cnt = triples[10].Count;
                int srcBase = DataOff(10);
                outAssemblies = new byte[cnt * 64];
                for (int i = 0; i < cnt; i++)
                {
                    int s = srcBase + i * 68;
                    int d = i * 64;
                    Buffer.BlockCopy(data, s, outAssemblies, d, 16);
                    Buffer.BlockCopy(data, s + 20, outAssemblies, d + 16, 48);
                }
            }

            // ────── Generic containers + parameters ──────
            // Two consumers of genericParameters:
            //  1. GetGenericContainerParams / DummyDll — read container.type_argc entries
            //     from container.genericParameterStart to render <T,U> and create Cecil
            //     GenericParameters. These MUST be distinct per container (Cecil caches by
            //     param object), so each type container gets its own param range.
            //  2. GetTypeName for il2cpp Il2CppType VAR/MVAR — indexes this array by the
            //     binary's genericParameterIndex (arbitrary), so the array must be large
            //     and every entry valid.
            int genLetters = genParamNameIdx.Length;
            int totalTypeParams = 0;
            foreach (var tc in typeContainers) totalTypeParams += tc.Argc;

            byte[] outGenParams;
            byte[] outGenContainers;
            {
                int genParamCount = Math.Max(16384, totalTypeParams + 16);
                outGenParams = new byte[genParamCount * 16];
                // Default fill: every entry valid (letter by position) for VAR/MVAR resolution.
                for (int i = 0; i < genParamCount; i++)
                {
                    int d = i * 16;
                    BitConverter.GetBytes(0).CopyTo(outGenParams, d + 0);                       // ownerIndex
                    BitConverter.GetBytes(genParamNameIdx[i % genLetters]).CopyTo(outGenParams, d + 4);
                    BitConverter.GetBytes((short)0).CopyTo(outGenParams, d + 8);                // constraintsStart
                    BitConverter.GetBytes((short)0).CopyTo(outGenParams, d + 10);               // constraintsCount
                    BitConverter.GetBytes((ushort)(i % genLetters)).CopyTo(outGenParams, d + 12); // num
                    BitConverter.GetBytes((ushort)0).CopyTo(outGenParams, d + 14);              // flags
                }

                int contCount = Math.Max(1, maxTypeGc + 1);
                outGenContainers = new byte[contCount * 16];
                int pStart = 0;
                foreach (var tc in typeContainers)
                {
                    int cd = tc.Gc * 16;
                    BitConverter.GetBytes(tc.Owner).CopyTo(outGenContainers, cd + 0);   // ownerIndex (typeDef)
                    BitConverter.GetBytes(tc.Argc).CopyTo(outGenContainers, cd + 4);    // type_argc
                    BitConverter.GetBytes(0).CopyTo(outGenContainers, cd + 8);          // is_method = 0
                    BitConverter.GetBytes(pStart).CopyTo(outGenContainers, cd + 12);    // genericParameterStart
                    for (int j = 0; j < tc.Argc; j++)
                    {
                        int d = (pStart + j) * 16;
                        BitConverter.GetBytes(tc.Gc).CopyTo(outGenParams, d + 0);                       // ownerIndex (container)
                        BitConverter.GetBytes(genParamNameIdx[j % genLetters]).CopyTo(outGenParams, d + 4);
                        BitConverter.GetBytes((short)0).CopyTo(outGenParams, d + 8);
                        BitConverter.GetBytes((short)0).CopyTo(outGenParams, d + 10);
                        BitConverter.GetBytes((ushort)j).CopyTo(outGenParams, d + 12);                  // num
                        BitConverter.GetBytes((ushort)0).CopyTo(outGenParams, d + 14);
                    }
                    pStart += tc.Argc;
                }
            }

            // ────── Pass-through sections ──────
            byte[] vtableMethods = Slice(data, DataOff(0), triples[0].Size);
            byte[] fieldRefs     = Slice(data, DataOff(18), triples[18].Size);
            byte[] fapDefData    = Slice(data, DataOff(11), triples[11].Size);

            // ────── Build standard v31 output ──────
            var sections = new (string Name, byte[] Data)[]
            {
                ("stringLiteral",                          outStringLiterals),
                ("stringLiteralData",                      stringLiteralData),
                ("string",                                 stringData),
                ("events",                                 Array.Empty<byte>()),
                ("properties",                             outProperties),
                ("methods",                                outMethods),
                ("parameterDefaultValues",                 Array.Empty<byte>()),
                ("fieldDefaultValues",                     Array.Empty<byte>()),
                ("fieldAndParameterDefaultValueData",      fapDefData),
                ("fieldMarshaledSizes",                    Array.Empty<byte>()),
                ("parameters",                             outParams),
                ("fields",                                 outFields),
                ("genericParameters",                      outGenParams),
                ("genericParameterConstraints",            Array.Empty<byte>()),
                ("genericContainers",                      outGenContainers),
                ("nestedTypes",                            Array.Empty<byte>()),
                ("interfaces",                             Array.Empty<byte>()),
                ("vtableMethods",                          vtableMethods),
                ("interfaceOffsets",                       Array.Empty<byte>()),
                ("typeDefinitions",                        outTypeDefs),
                ("images",                                 outImages),
                ("assemblies",                             outAssemblies),
                ("fieldRefs",                              fieldRefs),
                ("referencedAssemblies",                   Array.Empty<byte>()),
                ("attributeData",                          Array.Empty<byte>()),
                ("attributeDataRange",                     Array.Empty<byte>()),
                ("unresolvedIndirectCallParameterTypes",   Array.Empty<byte>()),
                ("unresolvedIndirectCallParameterRanges",  Array.Empty<byte>()),
                ("windowsRuntimeTypeNames",                Array.Empty<byte>()),
                ("windowsRuntimeStrings",                  Array.Empty<byte>()),
                ("exportedTypeDefinitions",                Array.Empty<byte>()),
            };

            int pos = StdHeaderSize;
            var layout = new (uint Off, int Size)[31];
            for (int i = 0; i < 31; i++)
            {
                layout[i] = ((uint)pos, sections[i].Data.Length);
                pos += sections[i].Data.Length;
                if ((pos & 3) != 0) pos += 4 - (pos & 3);
            }

            byte[] output = new byte[pos];
            BitConverter.GetBytes(0xFAB11BAFu).CopyTo(output, 0);
            BitConverter.GetBytes(31).CopyTo(output, 4);
            for (int i = 0; i < 31; i++)
            {
                int p = 8 + i * 8;
                BitConverter.GetBytes(layout[i].Off).CopyTo(output, p);
                BitConverter.GetBytes(layout[i].Size).CopyTo(output, p + 4);
            }
            for (int i = 0; i < 31; i++)
            {
                if (sections[i].Data.Length > 0)
                    Buffer.BlockCopy(sections[i].Data, 0, output, (int)layout[i].Off, sections[i].Data.Length);
            }

            return output;
        }

        private static byte[] Slice(byte[] src, int off, int size)
        {
            var b = new byte[size];
            Buffer.BlockCopy(src, off, b, 0, size);
            return b;
        }

        private static int ExpandU16(ushort v) => v == 0xFFFF ? -1 : v;

        /// <summary>
        /// Reads the null-terminated type name at <paramref name="strOff"/> and returns the
        /// generic arity encoded in its backtick suffix (e.g. "Dictionary`2" → 2). Returns 0
        /// if there is no valid backtick suffix. Nested names use the last backtick group.
        /// </summary>
        private static int ParseBacktickArity(byte[] data, int strOff)
        {
            // find string end (cap the scan)
            int end = strOff;
            int limit = strOff + 512;
            while (end < data.Length && end < limit && data[end] != 0) end++;
            // find last '`'
            int tick = -1;
            for (int p = end - 1; p >= strOff; p--)
            {
                if (data[p] == (byte)'`') { tick = p; break; }
                if (data[p] < (byte)'0' || data[p] > (byte)'9') break; // only trailing digits allowed
            }
            if (tick < 0 || tick + 1 >= end) return 0;
            int arity = 0;
            for (int p = tick + 1; p < end; p++)
            {
                if (data[p] < (byte)'0' || data[p] > (byte)'9') return 0;
                arity = arity * 10 + (data[p] - (byte)'0');
            }
            return arity;
        }
    }
}

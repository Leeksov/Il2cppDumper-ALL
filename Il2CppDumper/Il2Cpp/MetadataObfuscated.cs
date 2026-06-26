using System;
using System.IO;

namespace Il2CppDumper
{
    /// <summary>
    /// Transcodes UnityFramework-style obfuscated global-metadata.dat into a STANDARD
    /// Unity v31 metadata buffer that the unmodified Il2CppDumper Metadata reader
    /// can consume.
    ///
    /// Format details (discovered via reverse engineering of UnityFramework loader fns):
    /// - Header version is negative (e.g. -30 → actual v31).
    /// - Header is 31 (offset, size, count) triples instead of (offset, size) pairs.
    /// - Many struct sizes are compacted because TypeIndex, TypeDefIndex,
    ///   GenericContainerIndex are uint16 (since their counts are < 65536). The
    ///   helper sub_D40D70 picks width 1/2/4 based on count.
    /// - Decoder helpers in UnityFramework: sub_D41184 (typeDef), sub_D40E04 (method),
    ///   sub_D40D8C (event), sub_D41064 (field), sub_D410CC (parameter).
    /// - Section identification (best-guess): #2 string, #4 attributeData, #7 fields,
    ///   #9 images, #11 vtableMethods, #12 genericContainers, #14 attributeDataRange,
    ///   #15 properties, #16 events, #17 assemblies, #18 typeDefinitions,
    ///   #22 genericParameters, #24 fieldAndParameterDefaultValueData,
    ///   #26 parameters, #30 methods.
    /// </summary>
    public static class MetadataObfuscated
    {
        public static bool IsObfuscated(byte[] raw)
        {
            if (raw.Length < 384) return false;
            if (BitConverter.ToUInt32(raw, 0) != 0xFAB11BAF) return false;
            if (BitConverter.ToInt32(raw, 4) >= 0) return false;
            // Distinguish from the newer COPS layout (typeDef at triple[6]).
            // Original COPS keeps typeDef at triple[18] (per-element size 76).
            uint sz = BitConverter.ToUInt32(raw, 8 + 18 * 12 + 4);
            uint cnt = BitConverter.ToUInt32(raw, 8 + 18 * 12 + 8);
            return cnt > 0 && sz / cnt == 76;
        }

        // Standard Unity v31 metadata sections, in order. Section index in the output
        // matches the position in this list. 31 sections total.
        // Standard header layout: sanity(4) + version(4) + 31 * (offset(4) + size(4)) = 256.
        private const int StdHeaderSize = 256;

        public static byte[] Transcode(byte[] raw)
        {
            if (!IsObfuscated(raw))
                throw new InvalidDataException("Not obfuscated metadata");

            // Parse 31 triples (offset, size, count)
            var triples = new (uint Off, uint Size, uint Count)[31];
            for (int i = 0; i < 31; i++)
            {
                int p = 8 + i * 12;
                triples[i] = (
                    BitConverter.ToUInt32(raw, p + 0),
                    BitConverter.ToUInt32(raw, p + 4),
                    BitConverter.ToUInt32(raw, p + 8)
                );
            }

            // Aliases
            var T_STRLIT_IDX     = triples[0];
            var T_STRLIT_DATA    = triples[1];
            var T_STRING         = triples[2];
            var T_ATTR_DATA      = triples[4];
            var T_FIELDS         = triples[7];
            var T_INTERFACES_U16 = triples[8];
            var T_IMAGES         = triples[9];
            var T_VTABLE_METHODS = triples[11];
            var T_GENERIC_CONT   = triples[12];
            var T_NESTED_TYPES   = triples[13];
            var T_ATTR_DATA_RANGE= triples[14];
            var T_PROPERTIES     = triples[15];
            var T_EVENTS         = triples[16];
            var T_ASSEMBLIES     = triples[17];
            var T_TYPEDEFS       = triples[18];
            var T_REF_ASSEMBLIES = triples[20];
            var T_GEN_PARAMS     = triples[22];
            var T_FAPDEFAULT_DATA= triples[24];
            var T_PARAMETERS     = triples[26];
            var T_METHODS        = triples[30];

            // ---- Pass-through sections (no compaction) ----
            byte[] stringData            = Slice(raw, T_STRING);
            byte[] stringLiteralData     = Slice(raw, T_STRLIT_DATA);
            byte[] attributeData         = Slice(raw, T_ATTR_DATA);
            byte[] fapDefaultData        = Slice(raw, T_FAPDEFAULT_DATA);
            byte[] propertiesData        = Slice(raw, T_PROPERTIES);
            byte[] genericContainers     = Slice(raw, T_GENERIC_CONT);
            byte[] attributeDataRange    = Slice(raw, T_ATTR_DATA_RANGE);
            byte[] vtableMethods         = Slice(raw, T_VTABLE_METHODS);
            byte[] nestedTypes           = Slice(raw, T_NESTED_TYPES);
            byte[] referencedAssemblies  = Slice(raw, T_REF_ASSEMBLIES);

            // ---- StringLiteral: compact 4-byte (just dataIndex) → standard 8-byte ----
            byte[] outStringLiterals;
            {
                int cnt = (int)T_STRLIT_IDX.Count;
                outStringLiterals = new byte[cnt * 8];
                uint dataSize = T_STRLIT_DATA.Size;
                for (int i = 0; i < cnt; i++)
                {
                    int di = BitConverter.ToInt32(raw, (int)T_STRLIT_IDX.Off + i * 4);
                    int next = i + 1 < cnt
                        ? BitConverter.ToInt32(raw, (int)T_STRLIT_IDX.Off + (i + 1) * 4)
                        : (int)dataSize;
                    int len = next - di;
                    if (len < 0) len = 0;
                    BitConverter.GetBytes((uint)len).CopyTo(outStringLiterals, i * 8 + 0);
                    BitConverter.GetBytes(di).CopyTo(outStringLiterals, i * 8 + 4);
                }
            }

            // ---- TypeDef: compact 76 → standard 88 (insert elementTypeIndex=-1) ----
            byte[] outTypeDefs;
            {
                int cnt = (int)T_TYPEDEFS.Count;
                outTypeDefs = new byte[cnt * 88];
                int srcBase = (int)T_TYPEDEFS.Off;
                for (int i = 0; i < cnt; i++)
                {
                    int s = srcBase + i * 76;
                    int d = i * 88;
                    int nameIdx = BitConverter.ToInt32(raw, s + 0);
                    int nsIdx   = BitConverter.ToInt32(raw, s + 4);
                    int byval   = ExpandU16(BitConverter.ToUInt16(raw, s + 8));
                    int decl    = ExpandU16(BitConverter.ToUInt16(raw, s + 10));
                    int parent  = ExpandU16(BitConverter.ToUInt16(raw, s + 12));
                    int gencont = ExpandU16(BitConverter.ToUInt16(raw, s + 14));
                    // 9 ints from offset 16 (flags, fieldStart, methodStart, eventStart,
                    // propertyStart, nestedTypesStart, interfacesStart, vtableStart, ifaceOffStart)
                    // 8 ushorts from offset 52
                    // 2 ints from offset 68 (bitfield, token)

                    BitConverter.GetBytes(nameIdx).CopyTo(outTypeDefs, d + 0);
                    BitConverter.GetBytes(nsIdx).CopyTo(outTypeDefs, d + 4);
                    BitConverter.GetBytes(byval).CopyTo(outTypeDefs, d + 8);
                    BitConverter.GetBytes(decl).CopyTo(outTypeDefs, d + 12);
                    BitConverter.GetBytes(parent).CopyTo(outTypeDefs, d + 16);
                    BitConverter.GetBytes(-1).CopyTo(outTypeDefs, d + 20); // elementTypeIndex
                    BitConverter.GetBytes(gencont).CopyTo(outTypeDefs, d + 24);
                    Buffer.BlockCopy(raw, s + 16, outTypeDefs, d + 28, 36); // 9 ints
                    Buffer.BlockCopy(raw, s + 52, outTypeDefs, d + 64, 16); // 8 ushorts
                    Buffer.BlockCopy(raw, s + 68, outTypeDefs, d + 80, 8);  // bitfield+token
                }
            }

            // ---- Method: compact 30 → standard 36 ----
            byte[] outMethods;
            {
                int cnt = (int)T_METHODS.Count;
                outMethods = new byte[cnt * 36];
                int srcBase = (int)T_METHODS.Off;
                for (int i = 0; i < cnt; i++)
                {
                    int s = srcBase + i * 30;
                    int d = i * 36;
                    int nameIdx = BitConverter.ToInt32(raw, s + 0);
                    int decl    = ExpandU16(BitConverter.ToUInt16(raw, s + 4));
                    int retType = ExpandU16(BitConverter.ToUInt16(raw, s + 6));
                    int retParTok = BitConverter.ToInt32(raw, s + 8);
                    int paramStart = BitConverter.ToInt32(raw, s + 12);  // i32 (a2[3]=4)
                    int gencont   = ExpandU16(BitConverter.ToUInt16(raw, s + 16));
                    uint token    = BitConverter.ToUInt32(raw, s + 18);  // unaligned
                    ushort flags  = BitConverter.ToUInt16(raw, s + 22);
                    ushort iflags = BitConverter.ToUInt16(raw, s + 24);
                    ushort slot   = BitConverter.ToUInt16(raw, s + 26);
                    ushort pcount = BitConverter.ToUInt16(raw, s + 28);

                    BitConverter.GetBytes(nameIdx).CopyTo(outMethods, d + 0);
                    BitConverter.GetBytes(decl).CopyTo(outMethods, d + 4);
                    BitConverter.GetBytes(retType).CopyTo(outMethods, d + 8);
                    BitConverter.GetBytes(retParTok).CopyTo(outMethods, d + 12);
                    BitConverter.GetBytes(paramStart).CopyTo(outMethods, d + 16);
                    BitConverter.GetBytes(gencont).CopyTo(outMethods, d + 20);
                    BitConverter.GetBytes(token).CopyTo(outMethods, d + 24);
                    BitConverter.GetBytes(flags).CopyTo(outMethods, d + 28);
                    BitConverter.GetBytes(iflags).CopyTo(outMethods, d + 30);
                    BitConverter.GetBytes(slot).CopyTo(outMethods, d + 32);
                    BitConverter.GetBytes(pcount).CopyTo(outMethods, d + 34);
                }
            }

            // ---- Field: compact 10 → standard 12 ----
            byte[] outFields;
            {
                int cnt = (int)T_FIELDS.Count;
                outFields = new byte[cnt * 12];
                int srcBase = (int)T_FIELDS.Off;
                for (int i = 0; i < cnt; i++)
                {
                    int s = srcBase + i * 10;
                    int d = i * 12;
                    int nameIdx = BitConverter.ToInt32(raw, s + 0);
                    int typeIdx = ExpandU16(BitConverter.ToUInt16(raw, s + 4));
                    uint token  = BitConverter.ToUInt32(raw, s + 6); // unaligned
                    BitConverter.GetBytes(nameIdx).CopyTo(outFields, d + 0);
                    BitConverter.GetBytes(typeIdx).CopyTo(outFields, d + 4);
                    BitConverter.GetBytes(token).CopyTo(outFields, d + 8);
                }
            }

            // ---- Parameter: compact 10 → standard 12 ----
            byte[] outParams;
            {
                int cnt = (int)T_PARAMETERS.Count;
                outParams = new byte[cnt * 12];
                int srcBase = (int)T_PARAMETERS.Off;
                for (int i = 0; i < cnt; i++)
                {
                    int s = srcBase + i * 10;
                    int d = i * 12;
                    int nameIdx = BitConverter.ToInt32(raw, s + 0);
                    uint token  = BitConverter.ToUInt32(raw, s + 4);
                    int typeIdx = ExpandU16(BitConverter.ToUInt16(raw, s + 8));
                    BitConverter.GetBytes(nameIdx).CopyTo(outParams, d + 0);
                    BitConverter.GetBytes(token).CopyTo(outParams, d + 4);
                    BitConverter.GetBytes(typeIdx).CopyTo(outParams, d + 8);
                }
            }

            // ---- Event: compact 22 → standard 24 ----
            byte[] outEvents;
            {
                int cnt = (int)T_EVENTS.Count;
                outEvents = new byte[cnt * 24];
                int srcBase = (int)T_EVENTS.Off;
                for (int i = 0; i < cnt; i++)
                {
                    int s = srcBase + i * 22;
                    int d = i * 24;
                    int nameIdx = BitConverter.ToInt32(raw, s + 0);
                    int typeIdx = ExpandU16(BitConverter.ToUInt16(raw, s + 4));
                    BitConverter.GetBytes(nameIdx).CopyTo(outEvents, d + 0);
                    BitConverter.GetBytes(typeIdx).CopyTo(outEvents, d + 4);
                    Buffer.BlockCopy(raw, s + 6, outEvents, d + 8, 16);
                }
            }

            // ---- Image: compact 36 → standard 40 (packed typeStart/typeCount as u16) ----
            byte[] outImages;
            {
                int cnt = (int)T_IMAGES.Count;
                outImages = new byte[cnt * 40];
                int srcBase = (int)T_IMAGES.Off;
                for (int i = 0; i < cnt; i++)
                {
                    int s = srcBase + i * 36;
                    int d = i * 40;
                    int nameIdx     = BitConverter.ToInt32(raw, s + 0);
                    int asmIdx      = BitConverter.ToInt32(raw, s + 4);
                    ushort typeStart = BitConverter.ToUInt16(raw, s + 8);
                    ushort typeCount = BitConverter.ToUInt16(raw, s + 10);
                    short  expStart  = BitConverter.ToInt16(raw, s + 12);
                    ushort expCount  = BitConverter.ToUInt16(raw, s + 14);
                    int entryPoint  = BitConverter.ToInt32(raw, s + 16);
                    uint token      = BitConverter.ToUInt32(raw, s + 28);
                    int custAttrStart = BitConverter.ToInt32(raw, s + 32);

                    BitConverter.GetBytes(nameIdx).CopyTo(outImages, d + 0);
                    BitConverter.GetBytes(asmIdx).CopyTo(outImages, d + 4);
                    BitConverter.GetBytes((int)typeStart).CopyTo(outImages, d + 8);
                    BitConverter.GetBytes((uint)typeCount).CopyTo(outImages, d + 12);
                    BitConverter.GetBytes((int)expStart).CopyTo(outImages, d + 16);
                    BitConverter.GetBytes((uint)expCount).CopyTo(outImages, d + 20);
                    BitConverter.GetBytes(entryPoint).CopyTo(outImages, d + 24);
                    BitConverter.GetBytes(token).CopyTo(outImages, d + 28);
                    BitConverter.GetBytes(custAttrStart).CopyTo(outImages, d + 32);
                    BitConverter.GetBytes(0u).CopyTo(outImages, d + 36); // customAttributeCount
                }
            }

            // ---- Assembly: compact 68 → standard 64 (drop the extra int at index [4]) ----
            byte[] outAssems;
            {
                int cnt = (int)T_ASSEMBLIES.Count;
                outAssems = new byte[cnt * 64];
                int srcBase = (int)T_ASSEMBLIES.Off;
                for (int i = 0; i < cnt; i++)
                {
                    int s = srcBase + i * 68;
                    int d = i * 64;
                    // Read 17 source ints
                    var ints = new int[17];
                    for (int k = 0; k < 17; k++)
                        ints[k] = BitConverter.ToInt32(raw, s + k * 4);
                    // Drop ints[4] (the extra field) — keep 0..3 + 5..16
                    var keep = new int[16];
                    Array.Copy(ints, 0, keep, 0, 4);
                    Array.Copy(ints, 5, keep, 4, 12);
                    for (int k = 0; k < 16; k++)
                        BitConverter.GetBytes(keep[k]).CopyTo(outAssems, d + k * 4);
                }
            }

            // ---- Interfaces (uint16) → int32 array ----
            byte[] outInterfaces;
            {
                int cnt = (int)T_INTERFACES_U16.Count;
                outInterfaces = new byte[cnt * 4];
                for (int i = 0; i < cnt; i++)
                {
                    int v = ExpandU16(BitConverter.ToUInt16(raw, (int)T_INTERFACES_U16.Off + i * 2));
                    BitConverter.GetBytes(v).CopyTo(outInterfaces, i * 4);
                }
            }

            // ---- Generic Parameters: compact 14 (#22) → standard 16 ----
            // Best-guess layout (not fully reverse-engineered): owner in high16 of first int,
            // nameIndex set to 0 (always-valid empty string) to avoid struct-gen crashes.
            byte[] outGenParams;
            {
                int cnt = (int)T_GEN_PARAMS.Count;
                outGenParams = new byte[cnt * 16];
                int srcBase = (int)T_GEN_PARAMS.Off;
                for (int i = 0; i < cnt; i++)
                {
                    int s = srcBase + i * 14;
                    int d = i * 16;
                    int firstInt = BitConverter.ToInt32(raw, s + 0);
                    int ownerIdx = (firstInt >> 16) & 0xFFFF;
                    BitConverter.GetBytes(ownerIdx).CopyTo(outGenParams, d + 0);
                    BitConverter.GetBytes(0).CopyTo(outGenParams, d + 4); // nameIndex=0 (safe)
                    BitConverter.GetBytes((short)0).CopyTo(outGenParams, d + 8);  // constraintsStart
                    BitConverter.GetBytes((short)0).CopyTo(outGenParams, d + 10); // constraintsCount
                    BitConverter.GetBytes((ushort)i).CopyTo(outGenParams, d + 12); // num
                    BitConverter.GetBytes((ushort)0).CopyTo(outGenParams, d + 14); // flags
                }
            }

            // Generic parameter constraints — empty placeholder
            byte[] outGpConstraints = new byte[16384];

            // ---- Build the standard header ----
            // Section order is fixed and matches Il2CppGlobalMetadataHeader v31.
            var sections = new (string Name, byte[] Data)[]
            {
                ("stringLiteral",                          outStringLiterals),
                ("stringLiteralData",                      stringLiteralData),
                ("string",                                 stringData),
                ("events",                                 outEvents),
                ("properties",                             propertiesData),
                ("methods",                                outMethods),
                ("parameterDefaultValues",                 Array.Empty<byte>()),
                ("fieldDefaultValues",                     Array.Empty<byte>()),
                ("fieldAndParameterDefaultValueData",      fapDefaultData),
                ("fieldMarshaledSizes",                    Array.Empty<byte>()),
                ("parameters",                             outParams),
                ("fields",                                 outFields),
                ("genericParameters",                      outGenParams),
                ("genericParameterConstraints",            outGpConstraints),
                ("genericContainers",                      genericContainers),
                ("nestedTypes",                            nestedTypes),
                ("interfaces",                             outInterfaces),
                ("vtableMethods",                          vtableMethods),
                ("interfaceOffsets",                       Array.Empty<byte>()),
                ("typeDefinitions",                        outTypeDefs),
                ("images",                                 outImages),
                ("assemblies",                             outAssems),
                ("fieldRefs",                              Array.Empty<byte>()),
                ("referencedAssemblies",                   referencedAssemblies),
                ("attributeData",                          attributeData),
                ("attributeDataRange",                     attributeDataRange),
                ("unresolvedIndirectCallParameterTypes",   Array.Empty<byte>()),
                ("unresolvedIndirectCallParameterRanges",  Array.Empty<byte>()),
                ("windowsRuntimeTypeNames",                Array.Empty<byte>()),
                ("windowsRuntimeStrings",                  Array.Empty<byte>()),
                ("exportedTypeDefinitions",                Array.Empty<byte>()),
            };
            if (sections.Length != 31)
                throw new InvalidOperationException("Expected 31 sections");

            // Compute layout
            int pos = StdHeaderSize;
            var layout = new (uint Off, int Size)[31];
            for (int i = 0; i < 31; i++)
            {
                layout[i] = ((uint)pos, sections[i].Data.Length);
                pos += sections[i].Data.Length;
                if ((pos & 3) != 0) pos += 4 - (pos & 3); // 4-byte align
            }

            byte[] output = new byte[pos];
            BitConverter.GetBytes(0xFAB11BAFu).CopyTo(output, 0);
            BitConverter.GetBytes(31).CopyTo(output, 4);
            for (int i = 0; i < 31; i++)
            {
                int p = 8 + i * 8;
                BitConverter.GetBytes(layout[i].Off).CopyTo(output, p + 0);
                BitConverter.GetBytes(layout[i].Size).CopyTo(output, p + 4);
            }
            for (int i = 0; i < 31; i++)
            {
                if (sections[i].Data.Length > 0)
                    Buffer.BlockCopy(sections[i].Data, 0, output, (int)layout[i].Off, sections[i].Data.Length);
            }

            return output;
        }

        private static byte[] Slice(byte[] raw, (uint Off, uint Size, uint Count) tri)
        {
            var b = new byte[tri.Size];
            Buffer.BlockCopy(raw, (int)tri.Off, b, 0, (int)tri.Size);
            return b;
        }

        private static int ExpandU16(ushort v) => v == 0xFFFF ? -1 : v;
    }
}

using System;
using System.IO;

namespace Il2CppDumper
{
    /// <summary>
    /// Transcoder for the NEWER Critical Ops obfuscated metadata layout
    /// (shipped from CoPS 2024+ on both iOS UnityFramework and Android libil2cpp.so).
    ///
    /// Same compact-packed struct sizes as the original COPS transcoder
    /// (typeDef 76, method 30, image 36, assembly 68, event 22, stringLiteral 4,
    /// interfaces u16, genericParameter 14), but the 31 triples appear in a
    /// DIFFERENT order. Section index mapping vs MetadataObfuscated.cs:
    ///   typeDef:   [18] → [6]
    ///   image:     [9]  → [12]
    ///   event:     [16] → [30]
    ///   method:    [30] → [28]
    ///   property:  [15] → [14]
    ///   parameter: [26] → [20]
    ///   field:     [7]  → [22]
    ///   genCont:   [12] → [10]
    ///   genParam:  [22] → [19]
    ///   vtableMethods: [11] → [16]
    ///   nestedTypes:   [13] → [26]
    ///   refAssems:     [20] → [23]
    ///   attrData:      [4]  → [15]
    ///   attrDataRange: [14] → [24]
    ///   fapDefault:    [24] → [4]
    /// stringLiteral [0], stringLiteralData [1], string [2], interfaces [8],
    /// assemblies [17] are unchanged.
    /// </summary>
    public static class MetadataObfuscatedCOPS2
    {
        public static bool IsObfuscated(byte[] raw)
        {
            if (raw.Length < 384) return false;
            if (BitConverter.ToUInt32(raw, 0) != 0xFAB11BAF) return false;
            if (BitConverter.ToInt32(raw, 4) >= 0) return false; // also negative version

            // Detect new layout by typeDef position: triple[6] should be the typeDef section
            // with per-element size of 76 (the compact COPS typeDef).
            uint sz = BitConverter.ToUInt32(raw, 8 + 6 * 12 + 4);
            uint cnt = BitConverter.ToUInt32(raw, 8 + 6 * 12 + 8);
            if (cnt == 0) return false;
            return sz / cnt == 76;
        }

        private const int StdHeaderSize = 256;

        public static byte[] Transcode(byte[] raw)
        {
            if (!IsObfuscated(raw))
                throw new InvalidDataException("Not obfuscated metadata (COPS2)");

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

            // New COPS layout — see class doc.
            var T_STRLIT_IDX     = triples[0];
            var T_STRLIT_DATA    = triples[1];
            var T_STRING         = triples[2];
            var T_FAPDEFAULT_DATA= triples[4];
            var T_TYPEDEFS       = triples[6];
            var T_INTERFACES_U16 = triples[8];
            var T_GENERIC_CONT   = triples[10];
            var T_IMAGES         = triples[12];
            var T_PROPERTIES     = triples[14];
            var T_ATTR_DATA      = triples[15];
            var T_VTABLE_METHODS = triples[16];
            var T_ASSEMBLIES     = triples[17];
            var T_GEN_PARAMS     = triples[19];
            var T_PARAMETERS     = triples[20];
            var T_FIELDS         = triples[22];
            var T_REF_ASSEMBLIES = triples[23];
            var T_ATTR_DATA_RANGE= triples[24];
            var T_NESTED_TYPES   = triples[26];
            var T_METHODS        = triples[28];
            var T_EVENTS         = triples[30];

            // ---- Pass-through sections ----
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
                    int paramStart = BitConverter.ToInt32(raw, s + 12);
                    int gencont   = ExpandU16(BitConverter.ToUInt16(raw, s + 16));
                    uint token    = BitConverter.ToUInt32(raw, s + 18);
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
                    uint token  = BitConverter.ToUInt32(raw, s + 6);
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

            // ---- Image: compact 36 → standard 40 ----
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

            // ---- Assembly: compact 68 → standard 64 ----
            byte[] outAssems;
            {
                int cnt = (int)T_ASSEMBLIES.Count;
                outAssems = new byte[cnt * 64];
                int srcBase = (int)T_ASSEMBLIES.Off;
                for (int i = 0; i < cnt; i++)
                {
                    int s = srcBase + i * 68;
                    int d = i * 64;
                    var ints = new int[17];
                    for (int k = 0; k < 17; k++)
                        ints[k] = BitConverter.ToInt32(raw, s + k * 4);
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

            // ---- Generic Parameters: compact 14 → standard 16 ----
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
                    BitConverter.GetBytes(0).CopyTo(outGenParams, d + 4);
                    BitConverter.GetBytes((short)0).CopyTo(outGenParams, d + 8);
                    BitConverter.GetBytes((short)0).CopyTo(outGenParams, d + 10);
                    BitConverter.GetBytes((ushort)i).CopyTo(outGenParams, d + 12);
                    BitConverter.GetBytes((ushort)0).CopyTo(outGenParams, d + 14);
                }
            }

            byte[] outGpConstraints = new byte[16384];

            // ---- Build the standard v31 header ----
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
            if (tri.Size > 0)
                Buffer.BlockCopy(raw, (int)tri.Off, b, 0, (int)tri.Size);
            return b;
        }

        private static int ExpandU16(ushort v) => v == 0xFFFF ? -1 : v;
    }
}

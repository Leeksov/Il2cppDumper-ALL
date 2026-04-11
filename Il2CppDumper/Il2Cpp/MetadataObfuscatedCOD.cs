using System;
using System.IO;

namespace Il2CppDumper
{
    /// <summary>
    /// Transcoder for Call of Duty Mobile-style obfuscated metadata.
    ///
    /// Format: still metadata version 23 (Unity 2018.x era) with the standard
    /// (offset, size) pair header — but every per-element struct in the metadata
    /// has been hand-packed: many `int` fields shrunk to `short`/`ushort`, and a
    /// few fields removed entirely. The runtime then reads these compact entries
    /// directly because the game ships its own modified il2cpp source.
    ///
    /// Detection: sanity OK + version == 23 + the section sizes are exact
    /// multiples of the *compact* per-entry sizes (and the implied entry counts
    /// match between assemblies and images, which the standard v23 layout would
    /// fail).
    ///
    /// We transcode every compacted section into the standard v23 layout that
    /// the unmodified Il2CppDumper Metadata reader can consume — same approach
    /// we use for COPS, but with COD-specific element sizes and field maps.
    /// </summary>
    public static class MetadataObfuscatedCOD
    {
        // Compact COD struct sizes
        private const int COD_IMAGE = 20;       // vs std v23 image size 24 (no token)
        private const int COD_ASSEMBLY = 66;    // = 4(imageIdx) + 2(cAI short) + 4(refStart) + 4(refCount) + 52(aname)
        private const int COD_TYPEDEF = 80;     // vs std v23 104
        private const int COD_METHOD = 42;      // vs std v23 56
        private const int COD_PARAMETER = 10;   // vs std v23 16
        private const int COD_FIELD = 10;       // vs std v23 16
        private const int COD_PROPERTY = 12;    // vs std v23 24
        private const int COD_EVENT = 16;       // vs std v23 28
        private const int COD_GENERICCONTAINER = 12; // vs std 16
        private const int COD_FIELDREF = 6;     // vs std 8
        private const int COD_GENERICPARAM = 14;// vs std 16
        private const int COD_ATTRTYPERANGE = 4;// vs std v23 8
        private const int COD_USAGELIST = 6;    // vs std 8

        // Standard v23 sizes (after expansion)
        private const int STD_IMAGE = 24;
        private const int STD_ASSEMBLY = 68;
        private const int STD_TYPEDEF = 104;
        private const int STD_METHOD = 56;
        private const int STD_PARAMETER = 16;   // v23: nameIdx + token + cAI + typeIdx
        private const int STD_FIELD = 16;       // v23: nameIdx + typeIdx + cAI + token
        private const int STD_PROPERTY = 24;
        private const int STD_EVENT = 28;       // v23: nameIdx + typeIdx + add + remove + raise + cAI + token
        private const int STD_GENERICCONTAINER = 16;
        private const int STD_FIELDREF = 8;
        private const int STD_GENERICPARAM = 16;
        private const int STD_ATTRTYPERANGE = 8;
        private const int STD_USAGELIST = 8;

        public static bool IsObfuscated(byte[] raw)
        {
            if (raw.Length < 192) return false;
            if (BitConverter.ToUInt32(raw, 0) != 0xFAB11BAF) return false;
            var version = BitConverter.ToInt32(raw, 4);
            if (version != 23) return false;

            // Read section sizes from the standard v23 header layout. v23 header is the same
            // as ours: sanity, version, then 21 section pairs (offset, size). The order is fixed.
            // Field offsets we care about (byte offsets in the file):
            //   imagesOffset       — at byte 8 + 19*8 = 160
            //   imagesSize         — at 164
            //   assembliesOffset   — at 168
            //   assembliesSize     — at 172
            // The 19th pair is "images" in v23 header order:
            //   stringLiteral, stringLiteralData, string, events, properties, methods,
            //   parameterDefaultValues, fieldDefaultValues, fapDefaultData, fieldMarshaledSizes,
            //   parameters, fields, genericParameters, genericParameterConstraints,
            //   genericContainers, nestedTypes, interfaces, vtableMethods, interfaceOffsets,
            //   typeDefinitions, rgctxEntries, images, assemblies, ...
            // typeDefinitions is 19th (0-indexed), images is 21st.
            // Let me index carefully: each section is 8 bytes after the 8-byte header.
            int imagesIdx = 21;
            int assembliesIdx = 22;
            uint imagesSize = BitConverter.ToUInt32(raw, 8 + imagesIdx * 8 + 4);
            uint assembliesSize = BitConverter.ToUInt32(raw, 8 + assembliesIdx * 8 + 4);

            // COD detection: images stride = 20, assemblies stride = 66, image count == assembly count.
            // The trailing assemblies-section bytes may have a few bytes of padding (observed up to ~16
            // on real samples), so accept if the section is at least imageCnt*66 and the leftover is small.
            if (imagesSize == 0 || assembliesSize == 0) return false;
            if (imagesSize % COD_IMAGE != 0) return false;
            uint imageCnt = imagesSize / COD_IMAGE;
            long needed = (long)imageCnt * COD_ASSEMBLY;
            if (assembliesSize < needed) return false;
            long leftover = (long)assembliesSize - needed;
            if (leftover > 16) return false;

            // Don't misfire on a standard v23 metadata where images happen to be 20 bytes.
            // Standard v23 image is 24 bytes (with token), so imagesSize/24 should give a smaller
            // (or different) count. If both 24 and 20 strides yield consistent layouts, COD wins
            // only when the standard layout is impossible.
            if (imagesSize % STD_IMAGE == 0 && assembliesSize % STD_ASSEMBLY == 0
                && imagesSize / STD_IMAGE == assembliesSize / STD_ASSEMBLY)
                return false;

            return true;
        }

        // Header layout: positions of (offset, size) for each section in v23 header.
        // We parse the original header at standard offsets and rewrite a new header for output.
        private struct Section { public uint Off; public int Size; }

        private static Section ReadSection(byte[] raw, int idx)
        {
            return new Section
            {
                Off = BitConverter.ToUInt32(raw, 8 + idx * 8 + 0),
                Size = BitConverter.ToInt32(raw, 8 + idx * 8 + 4),
            };
        }

        public static byte[] Transcode(byte[] raw)
        {
            if (!IsObfuscated(raw))
                throw new InvalidDataException("Not COD obfuscated metadata");

            // v23 section indices (0-based, in header order):
            const int I_STRINGLITERAL = 0;
            const int I_STRINGLITERALDATA = 1;
            const int I_STRING = 2;
            const int I_EVENTS = 3;
            const int I_PROPERTIES = 4;
            const int I_METHODS = 5;
            const int I_PARAMDEFAULT = 6;
            const int I_FIELDDEFAULT = 7;
            const int I_FAPDATA = 8;
            const int I_FIELDMARSHAL = 9;
            const int I_PARAMETERS = 10;
            const int I_FIELDS = 11;
            const int I_GENPARAMS = 12;
            const int I_GENPARAMCONSTR = 13;
            const int I_GENCONTAINERS = 14;
            const int I_NESTEDTYPES = 15;
            const int I_INTERFACES = 16;
            const int I_VTABLEMETHODS = 17;
            const int I_INTERFACEOFFSETS = 18;
            const int I_TYPEDEFS = 19;
            const int I_RGCTX = 20;
            const int I_IMAGES = 21;
            const int I_ASSEMBLIES = 22;
            const int I_USAGELISTS = 23;
            const int I_USAGEPAIRS = 24;
            const int I_FIELDREFS = 25;
            const int I_REFASSEMS = 26;
            const int I_ATTRINFO = 27;
            const int I_ATTRTYPES = 28;
            const int I_UNRESOLVEDTYPES = 29;
            const int I_UNRESOLVEDRANGES = 30;
            const int I_WINRTNAMES = 31;

            const int SECTION_COUNT = 32;

            var src = new Section[SECTION_COUNT];
            for (int i = 0; i < SECTION_COUNT; i++) src[i] = ReadSection(raw, i);

            // ---- Pass-through sections ----
            byte[] stringLiteral      = Slice(raw, src[I_STRINGLITERAL]);
            byte[] stringLiteralData  = Slice(raw, src[I_STRINGLITERALDATA]);
            byte[] strings            = Slice(raw, src[I_STRING]);
            byte[] paramDefault       = Slice(raw, src[I_PARAMDEFAULT]);
            byte[] fieldDefault       = Slice(raw, src[I_FIELDDEFAULT]);
            byte[] fapData            = Slice(raw, src[I_FAPDATA]);
            byte[] fieldMarshal       = Slice(raw, src[I_FIELDMARSHAL]);
            byte[] genParamConstr     = Slice(raw, src[I_GENPARAMCONSTR]);
            byte[] nestedTypes        = Slice(raw, src[I_NESTEDTYPES]);
            byte[] interfaces         = Slice(raw, src[I_INTERFACES]);
            byte[] vtableMethods      = Slice(raw, src[I_VTABLEMETHODS]);
            byte[] interfaceOffsets   = Slice(raw, src[I_INTERFACEOFFSETS]);
            byte[] rgctxEntries       = Slice(raw, src[I_RGCTX]);
            byte[] usagePairs         = Slice(raw, src[I_USAGEPAIRS]);
            byte[] refAssemblies      = Slice(raw, src[I_REFASSEMS]);
            byte[] attrTypes          = Slice(raw, src[I_ATTRTYPES]);
            byte[] unresolvedTypes    = Slice(raw, src[I_UNRESOLVEDTYPES]);
            byte[] unresolvedRanges   = Slice(raw, src[I_UNRESOLVEDRANGES]);
            byte[] winRtNames         = Slice(raw, src[I_WINRTNAMES]);

            // ---- Image: 20 → 24 (insert token=0 at the end) ----
            byte[] outImages = ExpandFixed(raw, src[I_IMAGES], COD_IMAGE, STD_IMAGE, (s, d) =>
            {
                Buffer.BlockCopy(raw, s, d, 0, COD_IMAGE);             // nameIdx, asmIdx, typeStart, typeCount, entryPointIndex
                BitConverter.GetBytes(0u).CopyTo(d, COD_IMAGE);        // token (added)
            });

            // ---- Assembly: 66 → 68 (expand customAttributeIndex short → int) ----
            // COD compact layout (66): imageIdx(4) cAI(2) refStart(4) refCount(4) aname(52)
            // Std v23 layout    (68):  imageIdx(4) cAI(4) refStart(4) refCount(4) aname(52)
            // The trailing assemblies-section padding (up to 16 bytes) is intentionally
            // ignored: ExpandFixed truncates to assembliesSize/COD_ASSEMBLY entries.
            byte[] outAssemblies = ExpandFixed(raw, src[I_ASSEMBLIES], COD_ASSEMBLY, STD_ASSEMBLY, (s, d) =>
            {
                Buffer.BlockCopy(raw, s + 0, d, 0, 4);                 // imageIndex
                short cai = BitConverter.ToInt16(raw, s + 4);
                BitConverter.GetBytes((int)cai).CopyTo(d, 4);          // customAttributeIndex (short→int)
                Buffer.BlockCopy(raw, s + 6, d, 8, 4);                 // referencedAssemblyStart
                Buffer.BlockCopy(raw, s + 10, d, 12, 4);               // referencedAssemblyCount
                Buffer.BlockCopy(raw, s + 14, d, 16, 52);              // aname (52 bytes, identical layout)
            });

            // ---- TypeDef: 80 → 104 ----
            // Compact COD layout (80 bytes):
            //   nameIdx(4) namespaceIdx(4) byvalTypeIdx(4) byrefTypeIdx(4)
            //   declaringTypeIdx(4) parentIdx(4) elementTypeIdx(4) flags(4)
            //   fieldStart(4) methodStart(4) vtableStart(4)             // 11 ints = 44
            //   customAttributeIndex(2) rgctxStartIndex(2) rgctxCount(2) genericContainerIndex(2) // 8
            //   eventStart(2) propertyStart(2) nestedTypesStart(2) interfacesStart(2) interfaceOffsetsStart(2) // 10
            //   method_count(2) property_count(2) field_count(2) event_count(2)
            //   nested_type_count(2) vtable_count(2) interfaces_count(2) interface_offsets_count(2) // 16
            //   bitfield(2)                                                  // 2
            // Total: 44 + 8 + 10 + 16 + 2 = 80 bytes
            //
            // Standard v23 layout (104 bytes):
            //   nameIdx(4) namespaceIdx(4) customAttributeIndex(4) byvalTypeIdx(4) byrefTypeIdx(4)
            //   declaringTypeIdx(4) parentIdx(4) elementTypeIdx(4)
            //   rgctxStartIndex(4) rgctxCount(4) genericContainerIndex(4)
            //   flags(4)
            //   fieldStart(4) methodStart(4) eventStart(4) propertyStart(4)
            //   nestedTypesStart(4) interfacesStart(4) vtableStart(4) interfaceOffsetsStart(4)
            //   method_count..interface_offsets_count (8 ushorts = 16)
            //   bitfield(4) token(4)
            byte[] outTypeDefs = ExpandFixed(raw, src[I_TYPEDEFS], COD_TYPEDEF, STD_TYPEDEF, (s, d) =>
            {
                int nameIdx     = BitConverter.ToInt32(raw, s + 0);
                int nsIdx       = BitConverter.ToInt32(raw, s + 4);
                int byval       = BitConverter.ToInt32(raw, s + 8);
                int byref       = BitConverter.ToInt32(raw, s + 12);
                int declaring   = BitConverter.ToInt32(raw, s + 16);
                int parent      = BitConverter.ToInt32(raw, s + 20);
                int element     = BitConverter.ToInt32(raw, s + 24);
                uint flags      = BitConverter.ToUInt32(raw, s + 28);
                int fieldStart  = BitConverter.ToInt32(raw, s + 32);
                int methodStart = BitConverter.ToInt32(raw, s + 36);
                int vtableStart = BitConverter.ToInt32(raw, s + 40);
                short cai       = BitConverter.ToInt16(raw, s + 44);
                short rgctxS    = BitConverter.ToInt16(raw, s + 46);
                short rgctxC    = BitConverter.ToInt16(raw, s + 48);
                short genCont   = BitConverter.ToInt16(raw, s + 50);
                ushort eventS   = BitConverter.ToUInt16(raw, s + 52);
                ushort propS    = BitConverter.ToUInt16(raw, s + 54);
                ushort nestS    = BitConverter.ToUInt16(raw, s + 56);
                ushort ifaceS   = BitConverter.ToUInt16(raw, s + 58);
                ushort ifaceOS  = BitConverter.ToUInt16(raw, s + 60);
                ushort mCnt     = BitConverter.ToUInt16(raw, s + 62);
                ushort pCnt     = BitConverter.ToUInt16(raw, s + 64);
                ushort fCnt     = BitConverter.ToUInt16(raw, s + 66);
                ushort eCnt     = BitConverter.ToUInt16(raw, s + 68);
                ushort nCnt     = BitConverter.ToUInt16(raw, s + 70);
                ushort vCnt     = BitConverter.ToUInt16(raw, s + 72);
                ushort iCnt     = BitConverter.ToUInt16(raw, s + 74);
                ushort ioCnt    = BitConverter.ToUInt16(raw, s + 76);
                ushort bitfield = BitConverter.ToUInt16(raw, s + 78);

                BitConverter.GetBytes(nameIdx).CopyTo(d, 0);
                BitConverter.GetBytes(nsIdx).CopyTo(d, 4);
                BitConverter.GetBytes((int)cai).CopyTo(d, 8);          // customAttributeIndex (Max=24)
                BitConverter.GetBytes(byval).CopyTo(d, 12);
                BitConverter.GetBytes(byref).CopyTo(d, 16);
                BitConverter.GetBytes(declaring).CopyTo(d, 20);
                BitConverter.GetBytes(parent).CopyTo(d, 24);
                BitConverter.GetBytes(element).CopyTo(d, 28);
                BitConverter.GetBytes((int)rgctxS).CopyTo(d, 32);      // rgctxStartIndex (Max=24.1)
                BitConverter.GetBytes((int)rgctxC).CopyTo(d, 36);      // rgctxCount (Max=24.1)
                BitConverter.GetBytes((int)genCont).CopyTo(d, 40);     // genericContainerIndex
                BitConverter.GetBytes(flags).CopyTo(d, 44);            // flags
                BitConverter.GetBytes(fieldStart).CopyTo(d, 48);
                BitConverter.GetBytes(methodStart).CopyTo(d, 52);
                BitConverter.GetBytes((int)eventS).CopyTo(d, 56);      // eventStart
                BitConverter.GetBytes((int)propS).CopyTo(d, 60);
                BitConverter.GetBytes((int)nestS).CopyTo(d, 64);
                BitConverter.GetBytes((int)ifaceS).CopyTo(d, 68);
                BitConverter.GetBytes(vtableStart).CopyTo(d, 72);
                BitConverter.GetBytes((int)ifaceOS).CopyTo(d, 76);
                BitConverter.GetBytes(mCnt).CopyTo(d, 80);
                BitConverter.GetBytes(pCnt).CopyTo(d, 82);
                BitConverter.GetBytes(fCnt).CopyTo(d, 84);
                BitConverter.GetBytes(eCnt).CopyTo(d, 86);
                BitConverter.GetBytes(nCnt).CopyTo(d, 88);
                BitConverter.GetBytes(vCnt).CopyTo(d, 90);
                BitConverter.GetBytes(iCnt).CopyTo(d, 92);
                BitConverter.GetBytes(ioCnt).CopyTo(d, 94);
                BitConverter.GetBytes((uint)bitfield).CopyTo(d, 96);   // bitfield int
                BitConverter.GetBytes(0u).CopyTo(d, 100);              // token (added)
            });

            // ---- Method: 42 → 56 ----
            // Compact (42):
            //   nameIdx(4) methodIndex(4) returnType(4) parameterStart(4) token(4)             // 20
            //   declaringType(2) cAI(2) genCont(2) invokerIndex(2) delegateWrap(2)            // 10
            //   rgctxStart(2) rgctxCount(2) flags(2) iflags(2) slot(2) parameterCount(2)      // 12
            // = 42
            //
            // Standard v23 (56):
            //   nameIndex(4) declaringType(4) returnType(4) parameterStart(4) cAI(4)
            //   genericContainerIndex(4) methodIndex(4) invokerIndex(4) delegateWrapperIndex(4)
            //   rgctxStartIndex(4) rgctxCount(4) token(4) flags(2) iflags(2) slot(2) pcount(2)
            byte[] outMethods = ExpandFixed(raw, src[I_METHODS], COD_METHOD, STD_METHOD, (s, d) =>
            {
                int nameIdx     = BitConverter.ToInt32(raw, s + 0);
                int methIdx     = BitConverter.ToInt32(raw, s + 4);
                int retType     = BitConverter.ToInt32(raw, s + 8);
                int paramStart  = BitConverter.ToInt32(raw, s + 12);
                uint token      = BitConverter.ToUInt32(raw, s + 16);
                ushort decl     = BitConverter.ToUInt16(raw, s + 20);
                short cai       = BitConverter.ToInt16(raw, s + 22);
                short genCont   = BitConverter.ToInt16(raw, s + 24);
                ushort invoker  = BitConverter.ToUInt16(raw, s + 26);
                short delegWrp  = BitConverter.ToInt16(raw, s + 28);
                short rgctxS    = BitConverter.ToInt16(raw, s + 30);
                ushort rgctxC   = BitConverter.ToUInt16(raw, s + 32);
                ushort flags    = BitConverter.ToUInt16(raw, s + 34);
                ushort iflags   = BitConverter.ToUInt16(raw, s + 36);
                ushort slot     = BitConverter.ToUInt16(raw, s + 38);
                ushort pCount   = BitConverter.ToUInt16(raw, s + 40);

                BitConverter.GetBytes(nameIdx).CopyTo(d, 0);
                BitConverter.GetBytes((int)decl).CopyTo(d, 4);
                BitConverter.GetBytes(retType).CopyTo(d, 8);
                BitConverter.GetBytes(paramStart).CopyTo(d, 12);
                BitConverter.GetBytes((int)cai).CopyTo(d, 16);          // customAttributeIndex (Max=24)
                BitConverter.GetBytes((int)genCont).CopyTo(d, 20);
                BitConverter.GetBytes(methIdx).CopyTo(d, 24);
                BitConverter.GetBytes((int)invoker).CopyTo(d, 28);
                BitConverter.GetBytes((int)delegWrp).CopyTo(d, 32);
                BitConverter.GetBytes((int)rgctxS).CopyTo(d, 36);
                BitConverter.GetBytes((int)rgctxC).CopyTo(d, 40);
                BitConverter.GetBytes(token).CopyTo(d, 44);
                BitConverter.GetBytes(flags).CopyTo(d, 48);
                BitConverter.GetBytes(iflags).CopyTo(d, 50);
                BitConverter.GetBytes(slot).CopyTo(d, 52);
                BitConverter.GetBytes(pCount).CopyTo(d, 54);
            });

            // ---- Parameter: 10 → 16 ----
            // COD compact (10):    nameIdx(4) cAI(2) typeIdx(4)
            // Std v23     (16):    nameIdx(4) token(4) cAI(4) typeIdx(4)
            // (`token` is always present in upstream Il2CppDumper's Il2CppParameterDefinition; v23 has it.)
            byte[] outParameters = ExpandFixed(raw, src[I_PARAMETERS], COD_PARAMETER, STD_PARAMETER, (s, d) =>
            {
                int nameIdx = BitConverter.ToInt32(raw, s + 0);
                short cai = BitConverter.ToInt16(raw, s + 4);
                int typeIdx = BitConverter.ToInt32(raw, s + 6);
                BitConverter.GetBytes(nameIdx).CopyTo(d, 0);
                BitConverter.GetBytes(0u).CopyTo(d, 4);                // token (added)
                BitConverter.GetBytes((int)cai).CopyTo(d, 8);
                BitConverter.GetBytes(typeIdx).CopyTo(d, 12);
            });

            // ---- Field: 10 → 12 ----
            // Compact: nameIdx(4) typeIdx(4) cAI(2) = 10
            // Standard v23: nameIdx(4) typeIdx(4) cAI(4) = 12 (token only Min=19, present in v23 but
            // Il2CppDumper struct still has it; v23 has token and Max=24 cAI both)
            // Looking at upstream class: nameIdx, typeIdx, [Max=24] cAI, [Min=19] token
            // → for v23: nameIdx(4) typeIdx(4) cAI(4) token(4) = 16 bytes
            // BUT COD only stores 10 bytes — no token. We add token=0.
            byte[] outFields = ExpandFixed(raw, src[I_FIELDS], COD_FIELD, STD_FIELD, (s, d) =>
            {
                int nameIdx = BitConverter.ToInt32(raw, s + 0);
                int typeIdx = BitConverter.ToInt32(raw, s + 4);
                short cai = BitConverter.ToInt16(raw, s + 8);
                BitConverter.GetBytes(nameIdx).CopyTo(d, 0);
                BitConverter.GetBytes(typeIdx).CopyTo(d, 4);
                BitConverter.GetBytes((int)cai).CopyTo(d, 8);
                BitConverter.GetBytes(0u).CopyTo(d, 12); // token
            });

            // ---- Property: 12 → 24 ----
            // Compact: nameIdx(4) get(2) set(2) attrs(2) cAI(2) = 12
            // Standard v23: nameIdx(4) get(4) set(4) attrs(4) cAI(4) token(4) = 24
            byte[] outProperties = ExpandFixed(raw, src[I_PROPERTIES], COD_PROPERTY, STD_PROPERTY, (s, d) =>
            {
                int nameIdx = BitConverter.ToInt32(raw, s + 0);
                short get = BitConverter.ToInt16(raw, s + 4);
                short set = BitConverter.ToInt16(raw, s + 6);
                ushort attrs = BitConverter.ToUInt16(raw, s + 8);
                ushort cai = BitConverter.ToUInt16(raw, s + 10);
                BitConverter.GetBytes(nameIdx).CopyTo(d, 0);
                BitConverter.GetBytes((int)get).CopyTo(d, 4);
                BitConverter.GetBytes((int)set).CopyTo(d, 8);
                BitConverter.GetBytes((uint)attrs).CopyTo(d, 12);
                BitConverter.GetBytes((int)cai).CopyTo(d, 16);
                BitConverter.GetBytes(0u).CopyTo(d, 20); // token
            });

            // ---- Event: 16 → 24 ----
            // Compact: nameIdx(4) typeIdx(4) add(2) remove(2) raise(2) cAI(2) = 16
            // Standard v23: nameIdx(4) typeIdx(4) add(4) remove(4) raise(4) cAI(4) token(4) = 28
            // Wait let me recompute std: nameIdx(4) typeIdx(4) add(4) remove(4) raise(4) cAI[Max=24](4) token[Min=19](4) = 28 bytes
            // I had STD_EVENT=24 above. Let me use 28.
            byte[] outEvents = ExpandFixed(raw, src[I_EVENTS], COD_EVENT, STD_EVENT, (s, d) =>
            {
                int nameIdx = BitConverter.ToInt32(raw, s + 0);
                int typeIdx = BitConverter.ToInt32(raw, s + 4);
                short add = BitConverter.ToInt16(raw, s + 8);
                short remove = BitConverter.ToInt16(raw, s + 10);
                short raiseEv = BitConverter.ToInt16(raw, s + 12);
                short cai = BitConverter.ToInt16(raw, s + 14);
                BitConverter.GetBytes(nameIdx).CopyTo(d, 0);
                BitConverter.GetBytes(typeIdx).CopyTo(d, 4);
                BitConverter.GetBytes((int)add).CopyTo(d, 8);
                BitConverter.GetBytes((int)remove).CopyTo(d, 12);
                BitConverter.GetBytes((int)raiseEv).CopyTo(d, 16);
                BitConverter.GetBytes((int)cai).CopyTo(d, 20);
                BitConverter.GetBytes(0u).CopyTo(d, 24); // token
            });

            // ---- GenericContainer: 12 → 16 ----
            // Compact: ownerIdx(4) genericParameterStart(4) type_argc(2) is_method(2) = 12
            // Standard: ownerIdx(4) type_argc(4) is_method(4) genericParameterStart(4) = 16
            byte[] outGenericContainers = ExpandFixed(raw, src[I_GENCONTAINERS], COD_GENERICCONTAINER, STD_GENERICCONTAINER, (s, d) =>
            {
                int owner = BitConverter.ToInt32(raw, s + 0);
                int gpStart = BitConverter.ToInt32(raw, s + 4);
                short typeArgc = BitConverter.ToInt16(raw, s + 8);
                short isMeth = BitConverter.ToInt16(raw, s + 10);
                BitConverter.GetBytes(owner).CopyTo(d, 0);
                BitConverter.GetBytes((int)typeArgc).CopyTo(d, 4);
                BitConverter.GetBytes((int)isMeth).CopyTo(d, 8);
                BitConverter.GetBytes(gpStart).CopyTo(d, 12);
            });

            // ---- FieldRef: 6 → 8 ----
            // Compact: typeIdx(4) fieldIdx(2) = 6
            // Standard: typeIdx(4) fieldIdx(4) = 8
            byte[] outFieldRefs = ExpandFixed(raw, src[I_FIELDREFS], COD_FIELDREF, STD_FIELDREF, (s, d) =>
            {
                int typeIdx = BitConverter.ToInt32(raw, s + 0);
                short fieldIdx = BitConverter.ToInt16(raw, s + 4);
                BitConverter.GetBytes(typeIdx).CopyTo(d, 0);
                BitConverter.GetBytes((int)fieldIdx).CopyTo(d, 4);
            });

            // ---- GenericParameter: 14 → 16 ----
            // Compact: nameIdx(4) ownerIdx(2) constraintsStart(2) constraintsCount(2) num(2) flags(2) = 14
            // Standard: ownerIdx(4) nameIdx(4) constraintsStart(2) constraintsCount(2) num(2) flags(2) = 16
            // NOTE: standard layout has ownerIndex BEFORE nameIndex, COD swapped them.
            byte[] outGenericParameters = ExpandFixed(raw, src[I_GENPARAMS], COD_GENERICPARAM, STD_GENERICPARAM, (s, d) =>
            {
                int nameIdx = BitConverter.ToInt32(raw, s + 0);
                ushort ownerIdx = BitConverter.ToUInt16(raw, s + 4);
                short cs = BitConverter.ToInt16(raw, s + 6);
                short cc = BitConverter.ToInt16(raw, s + 8);
                ushort num = BitConverter.ToUInt16(raw, s + 10);
                ushort flags = BitConverter.ToUInt16(raw, s + 12);
                BitConverter.GetBytes((int)ownerIdx).CopyTo(d, 0);
                BitConverter.GetBytes(nameIdx).CopyTo(d, 4);
                BitConverter.GetBytes(cs).CopyTo(d, 8);
                BitConverter.GetBytes(cc).CopyTo(d, 10);
                BitConverter.GetBytes(num).CopyTo(d, 12);
                BitConverter.GetBytes(flags).CopyTo(d, 14);
            });

            // ---- AttributeTypeRange (attributesInfo): 4 → 8 ----
            // Compact: start(2) count(2) = 4
            // Standard v23: start(4) count(4) = 8 (no token in v23)
            byte[] outAttrInfo = ExpandFixed(raw, src[I_ATTRINFO], COD_ATTRTYPERANGE, STD_ATTRTYPERANGE, (s, d) =>
            {
                ushort start = BitConverter.ToUInt16(raw, s + 0);
                ushort count = BitConverter.ToUInt16(raw, s + 2);
                BitConverter.GetBytes((int)start).CopyTo(d, 0);
                BitConverter.GetBytes((int)count).CopyTo(d, 4);
            });

            // ---- MetadataUsageList: 6 → 8 (count short → uint) ----
            byte[] outUsageLists = ExpandFixed(raw, src[I_USAGELISTS], COD_USAGELIST, STD_USAGELIST, (s, d) =>
            {
                uint start = BitConverter.ToUInt32(raw, s + 0);
                ushort count = BitConverter.ToUInt16(raw, s + 4);
                BitConverter.GetBytes(start).CopyTo(d, 0);
                BitConverter.GetBytes((uint)count).CopyTo(d, 4);
            });

            // ---- Build standard v23 header layout ----
            // v23 has 32 sections (the list above).
            const int HEADER_SIZE = 8 + 32 * 8;
            var sections = new (byte[] Data, int OutSize)[]
            {
                (stringLiteral,         stringLiteral.Length),
                (stringLiteralData,     stringLiteralData.Length),
                (strings,               strings.Length),
                (outEvents,             outEvents.Length),
                (outProperties,         outProperties.Length),
                (outMethods,            outMethods.Length),
                (paramDefault,          paramDefault.Length),
                (fieldDefault,          fieldDefault.Length),
                (fapData,               fapData.Length),
                (fieldMarshal,          fieldMarshal.Length),
                (outParameters,         outParameters.Length),
                (outFields,             outFields.Length),
                (outGenericParameters,  outGenericParameters.Length),
                (genParamConstr,        genParamConstr.Length),
                (outGenericContainers,  outGenericContainers.Length),
                (nestedTypes,           nestedTypes.Length),
                (interfaces,            interfaces.Length),
                (vtableMethods,         vtableMethods.Length),
                (interfaceOffsets,      interfaceOffsets.Length),
                (outTypeDefs,           outTypeDefs.Length),
                (rgctxEntries,          rgctxEntries.Length),
                (outImages,             outImages.Length),
                (outAssemblies,         outAssemblies.Length),
                (outUsageLists,         outUsageLists.Length),
                (usagePairs,            usagePairs.Length),
                (outFieldRefs,          outFieldRefs.Length),
                (refAssemblies,         refAssemblies.Length),
                (outAttrInfo,           outAttrInfo.Length),
                (attrTypes,             attrTypes.Length),
                (unresolvedTypes,       unresolvedTypes.Length),
                (unresolvedRanges,      unresolvedRanges.Length),
                (winRtNames,            winRtNames.Length),
            };

            int pos = HEADER_SIZE;
            var layout = new (uint Off, int Size)[SECTION_COUNT];
            for (int i = 0; i < SECTION_COUNT; i++)
            {
                layout[i] = ((uint)pos, sections[i].OutSize);
                pos += sections[i].OutSize;
                if ((pos & 3) != 0) pos += 4 - (pos & 3);
            }

            byte[] output = new byte[pos];
            BitConverter.GetBytes(0xFAB11BAFu).CopyTo(output, 0);
            BitConverter.GetBytes(23).CopyTo(output, 4);
            for (int i = 0; i < SECTION_COUNT; i++)
            {
                int p = 8 + i * 8;
                BitConverter.GetBytes(layout[i].Off).CopyTo(output, p + 0);
                BitConverter.GetBytes(layout[i].Size).CopyTo(output, p + 4);
            }
            for (int i = 0; i < SECTION_COUNT; i++)
            {
                if (sections[i].Data.Length > 0)
                    Buffer.BlockCopy(sections[i].Data, 0, output, (int)layout[i].Off, sections[i].Data.Length);
            }
            return output;
        }

        private static byte[] Slice(byte[] raw, Section s)
        {
            var b = new byte[s.Size];
            if (s.Size > 0) Buffer.BlockCopy(raw, (int)s.Off, b, 0, s.Size);
            return b;
        }

        private static byte[] ExpandFixed(byte[] raw, Section s, int srcStride, int dstStride, Action<int, byte[]> writeOne)
        {
            if (s.Size == 0) return Array.Empty<byte>();
            int cnt = s.Size / srcStride;
            byte[] outBuf = new byte[cnt * dstStride];
            byte[] entry = new byte[dstStride];
            for (int i = 0; i < cnt; i++)
            {
                Array.Clear(entry, 0, dstStride);
                writeOne((int)s.Off + i * srcStride, entry);
                Buffer.BlockCopy(entry, 0, outBuf, i * dstStride, dstStride);
            }
            return outBuf;
        }
    }
}

using System;
using System.IO;

namespace Il2CppDumper
{
    /// <summary>
    /// Transcoder for Free Fire-style obfuscated metadata.
    ///
    /// Free Fire uses a completely standard Unity v29 metadata header — no triple
    /// header, no compacted struct sizes — except for one thing: the obfuscator
    /// inserts a 4-byte junk field (`int tien0246` in the reference fork) into
    /// `Il2CppMethodDefinition` between `genericContainerIndex` and `token`,
    /// making each method 36 bytes instead of the standard v29 32 bytes.
    ///
    /// Detection: parse the typeDefinitions section, sum every `method_count`,
    /// then check if `methodsSize / sumMethodCount == 36`. If yes → Free Fire.
    /// (Standard v29 stride is 32, so the size simply doesn't divide cleanly
    /// into the expected count when read as standard, which immediately gives
    /// the upstream reader garbage method records — that's how the obfuscator
    /// breaks naive dumps.)
    ///
    /// Transcoding: copy each 36-byte FF method into a 32-byte standard v29
    /// method, dropping the 4 padding bytes. Every other section passes through
    /// untouched.
    /// </summary>
    public static class MetadataObfuscatedFF
    {
        private const int FF_METHOD_SIZE = 36;
        private const int STD_V29_METHOD_SIZE = 32;
        private const int STD_V29_TYPEDEF_SIZE = 92; // v29: 16 ints + 8 ushorts + bitfield + token (no byrefTypeIndex etc)

        public static bool IsObfuscated(byte[] raw)
        {
            if (raw.Length < 256) return false;
            if (BitConverter.ToUInt32(raw, 0) != 0xFAB11BAFu) return false;
            if (BitConverter.ToInt32(raw, 4) != 29) return false;

            // v29 header layout: 31 sections of (offset, size) starting at byte 8.
            // We need indices for `methods`, `typeDefinitions`. Per the standard
            // Il2CppGlobalMetadataHeader v29 order (matches MetadataObfuscated section
            // table for v31, since the section list is identical from v29 → v31):
            //   0 stringLiteral 1 stringLiteralData 2 string 3 events 4 properties
            //   5 methods 6 paramDefault 7 fieldDefault 8 fapData 9 fieldMarshaled
            //   10 parameters 11 fields 12 genParams 13 genParamConstr 14 genCont
            //   15 nestedTypes 16 interfaces 17 vtableMethods 18 interfaceOffsets
            //   19 typeDefinitions 20 images 21 assemblies 22 fieldRefs
            //   23 referencedAssemblies 24 attributeData 25 attributeDataRange
            //   26 unresolvedIndirectCallParameterTypes 27 unresolvedIndirectCallParameterRanges
            //   28 windowsRuntimeTypeNames 29 windowsRuntimeStrings 30 exportedTypeDefinitions
            const int I_METHODS = 5;
            const int I_TYPEDEFS = 19;
            uint methodsOffset = BitConverter.ToUInt32(raw, 8 + I_METHODS * 8 + 0);
            int methodsSize    = BitConverter.ToInt32(raw, 8 + I_METHODS * 8 + 4);
            uint tdOffset      = BitConverter.ToUInt32(raw, 8 + I_TYPEDEFS * 8 + 0);
            int tdSize         = BitConverter.ToInt32(raw, 8 + I_TYPEDEFS * 8 + 4);
            if (methodsSize <= 0 || tdSize <= 0) return false;
            if (tdSize % STD_V29_TYPEDEF_SIZE != 0) return false;

            int typeCount = tdSize / STD_V29_TYPEDEF_SIZE;
            if (typeCount <= 0 || (long)tdOffset + tdSize > raw.Length) return false;

            // Sum method_count across all type defs. In v29 Il2CppTypeDefinition layout,
            // method_count is the FIRST of the 8 ushorts, located at offset 60 in each
            // standard 92-byte type def (16 ints = 64 bytes, then 8 ushorts; method_count
            // at offset 64 — wait, we said typedef is 92 bytes. Let me recount).
            //
            // v29 standard Il2CppTypeDefinition has these int fields:
            //   nameIdx, namespaceIdx, byvalTypeIndex, declaringTypeIndex, parentIndex,
            //   elementTypeIndex, genericContainerIndex, flags, fieldStart, methodStart,
            //   eventStart, propertyStart, nestedTypesStart, interfacesStart, vtableStart,
            //   interfaceOffsetsStart  (16 ints = 64 bytes)
            // Then 8 ushorts (16 bytes), bitfield (4), token (4) = 88 bytes total.
            // BUT v23-24.5 also include byrefTypeIndex (4 more) → 92 in some version ranges.
            // For v29 specifically, byrefTypeIndex is gone (Max=24.5), so v29 typedef = 88.
            int v29Td = 88;
            if (tdSize % v29Td != 0) return false;
            typeCount = tdSize / v29Td;

            // method_count is at offset 64 in a 88-byte v29 typedef (after 16 ints)
            int methCountSum = 0;
            for (int i = 0; i < typeCount; i++)
            {
                int p = (int)tdOffset + i * v29Td + 64;
                if (p + 2 > raw.Length) return false;
                methCountSum += BitConverter.ToUInt16(raw, p);
            }
            if (methCountSum == 0) return false;

            // Standard stride would be 32. FF stride is 36.
            if ((long)methCountSum * STD_V29_METHOD_SIZE == methodsSize) return false;
            if ((long)methCountSum * FF_METHOD_SIZE == methodsSize) return true;
            return false;
        }

        public static byte[] Transcode(byte[] raw)
        {
            if (!IsObfuscated(raw))
                throw new InvalidDataException("Not Free Fire obfuscated metadata");

            // Free Fire only modifies the methods section. We rewrite it in-place
            // (smaller, since 36 → 32 per entry) and shift every section after methods
            // earlier in the file accordingly.
            const int I_METHODS = 5;
            const int SECTION_COUNT = 31;

            uint origMethodsOff = BitConverter.ToUInt32(raw, 8 + I_METHODS * 8 + 0);
            int origMethodsSize = BitConverter.ToInt32(raw, 8 + I_METHODS * 8 + 4);
            int methodCount = origMethodsSize / FF_METHOD_SIZE;
            int newMethodsSize = methodCount * STD_V29_METHOD_SIZE;
            int delta = origMethodsSize - newMethodsSize; // positive — output is smaller

            byte[] output = new byte[raw.Length - delta];

            // Copy header verbatim, then patch every section's offset that lies past
            // the methods section.
            Buffer.BlockCopy(raw, 0, output, 0, 8 + SECTION_COUNT * 8);
            for (int i = 0; i < SECTION_COUNT; i++)
            {
                int p = 8 + i * 8;
                uint sOff = BitConverter.ToUInt32(raw, p + 0);
                int sSize  = BitConverter.ToInt32(raw, p + 4);
                if (i == I_METHODS)
                {
                    BitConverter.GetBytes(sOff).CopyTo(output, p + 0);
                    BitConverter.GetBytes(newMethodsSize).CopyTo(output, p + 4);
                }
                else if (sOff > origMethodsOff)
                {
                    BitConverter.GetBytes((uint)(sOff - delta)).CopyTo(output, p + 0);
                    BitConverter.GetBytes(sSize).CopyTo(output, p + 4);
                }
                // else: pre-methods sections keep their offsets
            }

            // 1. Copy everything up to (and including) the byte just before the methods section.
            int beforeLen = (int)origMethodsOff - (8 + SECTION_COUNT * 8);
            if (beforeLen > 0)
                Buffer.BlockCopy(raw, 8 + SECTION_COUNT * 8, output, 8 + SECTION_COUNT * 8, beforeLen);

            // 2. Transcode methods: 36 → 32 bytes each, dropping the 4-byte tien0246 padding.
            //    Standard v29 method layout:
            //      nameIdx(4) declaringType(4) returnType(4) parameterStart(4)
            //      genericContainerIndex(4) token(4) flags(2) iflags(2) slot(2) parameterCount(2)
            //    FF compact:
            //      nameIdx(4) declaringType(4) returnType(4) parameterStart(4)
            //      genericContainerIndex(4) tien0246(4) token(4) flags(2) iflags(2) slot(2) parameterCount(2)
            //    so we copy bytes [0..20), skip [20..24), then bytes [24..36) → [20..32).
            int dstMethodsBase = (int)origMethodsOff;
            for (int i = 0; i < methodCount; i++)
            {
                int s = (int)origMethodsOff + i * FF_METHOD_SIZE;
                int d = dstMethodsBase + i * STD_V29_METHOD_SIZE;
                Buffer.BlockCopy(raw, s + 0,  output, d + 0,  20); // nameIdx..genericContainerIndex
                Buffer.BlockCopy(raw, s + 24, output, d + 20, 12); // token + 4 ushorts
            }

            // 3. Copy everything after the FF methods section, shifted left by `delta`.
            long afterStart = origMethodsOff + (long)origMethodsSize;
            int afterLen = (int)(raw.Length - afterStart);
            if (afterLen > 0)
            {
                int dstAfterStart = (int)origMethodsOff + newMethodsSize;
                Buffer.BlockCopy(raw, (int)afterStart, output, dstAfterStart, afterLen);
            }

            return output;
        }
    }
}

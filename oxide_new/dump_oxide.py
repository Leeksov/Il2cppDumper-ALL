#!/usr/bin/env python3
"""Oxide: Survival Island metadata dump — generates dump.cs from decrypted metadata.

Reads global-metadata-decrypted.dat and produces a dump.cs with all types,
methods (with parameter counts), and string literals.
"""
import struct, sys, os

# ─── Section offsets (from decrypted file) ───────────────────────────────
SEC4_OFF   = 0x001157E8   # string table (name strings, null-terminated)
SEC4_SIZE  = 3480964

TYPEDEF_OFF  = 0x01212F80  # 82B per entry, 28888 types
TYPEDEF_ELEM = 82
N_TYPES      = 28888

METHOD_OFF  = 0x00509DE8   # SEC1, 32B per entry, 187464 methods
METHOD_ELEM = 32
N_METHODS   = 187464

IMAGE_OFF   = 0x0145544C   # 36B per entry, 182 images
IMAGE_ELEM  = 36
N_IMAGES    = 182

ASM_OFF     = 0x01456E08   # SEC7 adjusted, 68B per entry, 182 assemblies
ASM_ELEM    = 68

PARAM_OFF   = 0x00CC19C8   # 12B per entry, 9146 params
PARAM_ELEM  = 12
N_PARAMS    = 9146

SEC2_OFF    = 0x2DC         # stringLiteral offsets (uint32 × 30874)
SEC2_COUNT  = 30874
SEC6_OFF    = 0x1E544       # stringLiteralData (1,012,388 bytes)
SEC6_SIZE   = 1012388

# ─── TypeDef field offsets ─────────────────────────────────────────────
TD_NAME_IDX   = 18   # uint32
TD_NS_IDX     = 22   # uint32
TD_FIELD_START = 44  # int32
TD_METHOD_START = 48 # int32
TD_METHOD_COUNT = 76 # uint16
TD_PROP_COUNT   = 78 # uint16
TD_FIELD_COUNT  = 80 # uint16

# ─── Method field offsets ──────────────────────────────────────────────
M_NAME_IDX      = 0   # uint32
M_PARAM_START   = 14  # int16
M_TOKEN         = 20  # uint32
M_PARAM_COUNT   = 30  # uint16


def main():
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "global-metadata-decrypted.dat")
    if len(sys.argv) > 1:
        src = sys.argv[1]

    dec = open(src, "rb").read()
    print(f"Loaded {len(dec)} bytes from {src}", file=sys.stderr)

    def get_str(idx):
        if idx < 0 or idx >= SEC4_SIZE:
            return ""
        pos = SEC4_OFF + idx
        end = dec.find(b"\x00", pos)
        if end == -1 or end - pos > 2000:
            return ""
        return dec[pos:end].decode("utf-8", errors="replace")

    # ── Read images ──────────────────────────────────────────────────
    images = []
    for i in range(N_IMAGES):
        base = IMAGE_OFF + i * IMAGE_ELEM
        name_idx = struct.unpack_from("<I", dec, base)[0]
        asm_idx  = struct.unpack_from("<I", dec, base + 4)[0]
        images.append({
            "name": get_str(name_idx),
            "asmIdx": asm_idx,
        })

    # ── Read assemblies ──────────────────────────────────────────────
    assemblies = []
    for i in range(N_IMAGES):
        base = ASM_OFF + i * ASM_ELEM
        asm_name_idx = struct.unpack_from("<I", dec, base + 20)[0]
        assemblies.append(get_str(asm_name_idx))

    # ── Read typedefs ────────────────────────────────────────────────
    types = []
    for i in range(N_TYPES):
        base = TYPEDEF_OFF + i * TYPEDEF_ELEM
        td = dec[base:base + TYPEDEF_ELEM]
        types.append({
            "name":       get_str(struct.unpack_from("<I", td, TD_NAME_IDX)[0]),
            "ns":         get_str(struct.unpack_from("<I", td, TD_NS_IDX)[0]),
            "fieldStart": struct.unpack_from("<i", td, TD_FIELD_START)[0],
            "methodStart": struct.unpack_from("<i", td, TD_METHOD_START)[0],
            "methodCount": struct.unpack_from("<H", td, TD_METHOD_COUNT)[0],
            "propCount":   struct.unpack_from("<H", td, TD_PROP_COUNT)[0],
            "fieldCount":  struct.unpack_from("<H", td, TD_FIELD_COUNT)[0],
        })

    # ── Read methods ─────────────────────────────────────────────────
    methods = []
    for i in range(N_METHODS):
        base = METHOD_OFF + i * METHOD_ELEM
        md = dec[base:base + METHOD_ELEM]
        methods.append({
            "name":       get_str(struct.unpack_from("<I", md, M_NAME_IDX)[0]),
            "paramStart": struct.unpack_from("<h", md, M_PARAM_START)[0],
            "paramCount": struct.unpack_from("<H", md, M_PARAM_COUNT)[0],
            "token":      struct.unpack_from("<I", md, M_TOKEN)[0],
        })

    # ── Read string literals ─────────────────────────────────────────
    offsets = [struct.unpack_from("<I", dec, SEC2_OFF + i * 4)[0] for i in range(SEC2_COUNT)]

    # ── Generate dump.cs ─────────────────────────────────────────────
    dst = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dump.cs")
    with open(dst, "w", encoding="utf-8") as f:
        f.write("// Oxide: Survival Island v1.13.998 — metadata dump\n")
        f.write(f"// {N_TYPES} types, {N_METHODS} methods, {SEC2_COUNT - 1} string literals\n")
        f.write(f"// {N_IMAGES} images, {N_PARAMS} parameters\n\n")

        # Group types by image (we need image→typeStart/typeCount)
        # Since we don't have that directly, group by sequential order
        # and output all types flat
        current_ns = None
        for ti, td in enumerate(types):
            ns = td["ns"] or ""
            name = td["name"] or f"__Type_{ti}"

            if ns != current_ns:
                if current_ns is not None:
                    f.write("}\n\n")
                current_ns = ns
                if ns:
                    f.write(f"namespace {ns}\n{{\n")
                else:
                    f.write("// (global namespace)\n")

            indent = "\t" if ns else ""

            f.write(f"{indent}// TypeDefIndex: {ti}\n")
            f.write(f"{indent}public class {name}")
            f.write(f" // {td['fieldCount']} fields, {td['methodCount']} methods, {td['propCount']} properties\n")
            f.write(f"{indent}{{\n")

            # Methods
            if td["methodStart"] >= 0 and td["methodCount"] > 0:
                for mi in range(td["methodCount"]):
                    midx = td["methodStart"] + mi
                    if midx >= N_METHODS:
                        break
                    m = methods[midx]
                    mname = m["name"] or f"__method_{midx}"
                    pc = m["paramCount"]
                    tok = m["token"]
                    params_str = ", ".join([f"param{j}" for j in range(pc)])
                    f.write(f"{indent}\t// Token: 0x{tok:08X}\n")
                    f.write(f"{indent}\tvoid {mname}({params_str}); // {pc} params\n")

            f.write(f"{indent}}}\n\n")

        if current_ns:
            f.write("}\n")

    print(f"Written {dst}", file=sys.stderr)

    # ── Generate stringliteral.json ──────────────────────────────────
    strdst = os.path.join(os.path.dirname(os.path.abspath(__file__)), "stringliteral.json")
    with open(strdst, "w", encoding="utf-8") as f:
        f.write("{\n")
        for i in range(SEC2_COUNT - 1):
            start = offsets[i]
            length = offsets[i + 1] - offsets[i]
            if length <= 0 or start + length > SEC6_SIZE:
                s = ""
            else:
                raw = dec[SEC6_OFF + start:SEC6_OFF + start + length]
                s = raw.decode("utf-8", errors="replace")
            s_escaped = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
            comma = "," if i < SEC2_COUNT - 2 else ""
            f.write(f'  "{i}": "{s_escaped}"{comma}\n')
        f.write("}\n")

    print(f"Written {strdst}", file=sys.stderr)
    print(f"\nSummary:", file=sys.stderr)
    print(f"  Types:     {N_TYPES}", file=sys.stderr)
    print(f"  Methods:   {N_METHODS}", file=sys.stderr)
    print(f"  Strings:   {SEC2_COUNT - 1}", file=sys.stderr)
    print(f"  Images:    {N_IMAGES}", file=sys.stderr)


if __name__ == "__main__":
    main()

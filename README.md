# Il2CppDumper — multi-game obfuscation fork

> ⚠️ **End-to-end verified on ten obfuscated mobile games.**
>
> | Game | Tested version | Unity / metadata | What this fork does |
> |---|---|---|---|
> | **Critical Ops** | **1.60.8** | Unity 6, v31 | Decodes negative version + 31 `(offset, size, count)` triples + compacted structs |
> | **Call of Duty: Mobile** | **1.0.54** | Unity 2018, v23 | Expands hand-packed compacted structs (`int → short`/`ushort`) back to standard v23 |
> | **Free Fire** | **1.123.1** | Unity 2022/v31 (current) or older Unity 2020/v29 | Newer builds use standard v31 (just works); older builds with the `tien0246` 4-byte junk in `Il2CppMethodDefinition` are auto-detected and rewritten |
> | **Rainbow Six Mobile** | **2.0.100** | Unity 2022.3 LTS, v31 | Standard metadata layout but extreme name-stripping + malformed custom attributes; the dumper substitutes deterministic placeholders for empty names and falls back to a no-attribute write when Cecil's signature serializer aborts on bad enum values |
> | **Chinese Rust Mobile** | **1.89.1 & 1.92.1** | Unity / HybridCLR v29 | Tencent ACE (acert): S-box cipher over the whole file; key brute-forced, header from bundled profile or auto-extracted from `acert` |
> | **Last Island of Survival** | **2.42.0** (`com.herogame.ios.lastdayrules`) | Unity / v29 | Tencent ACE (anort): S-box cipher over the header only, plaintext section bodies; auto-detected, header auto-extracted from `anort` |
> | **CrossFire CN (穿越火线)** | `com.tencent.tmgp.cf` | Unity 2018, v23 | Standard metadata (not encrypted), standard pipeline |
> | **CrossFire Legends** | **1.0.11** | Unity 2018, v23 | Tencent ACE (anort): S-box header-only, plaintext body; key `0x3B`, header auto-extracted from `anort` |
> | **CrossFire Legends VN** | `com.vnggames.cfl.crossfirelegends` | Unity 2018, v23 (32 pairs) | Tencent ACE (anort): S-box header-only, plaintext body; key `0x0E`, header auto-extracted from `anort` |
> | **Oxide: Survival Island** | **1.13.998** (`com.catsbit.oxidesurvivalisland`) | Unity 6000.3.18f1, v31 | Custom two-layer XOR (wrapper + per-section position cipher) over a 59-triple header with compacted, reordered structs; auto-detected via wrapper magic `0x274159DA` and transcoded to standard v31 |
>
> The dumper auto-detects which format is in use, transcodes the metadata into a standard layout in memory, and then runs the unmodified Il2CppDumper pipeline on it — so you get a regular `dump.cs` + `DummyDll/` output without any extra tooling. Standard (non-obfuscated) Unity games keep working too.
>
> The Mach-O loader also handles `LC_DYLD_CHAINED_FIXUPS`, which is required for newer iOS binaries that ship with chained pointer rebases instead of classic relocations (Call of Duty: Mobile is one of them).
>
> Pre-built single-file binaries: see the [Releases](../../releases) page (`Il2CppDumper-osx-arm64.zip`, `Il2CppDumper-osx-x64.zip`, `Il2CppDumper-win-x64.zip`, `Il2CppDumper-linux-x64.zip`). All are .NET 8 self-contained — no runtime install needed.
>
> ### Critical Ops 1.60.8
> - Detection: negative metadata version (`-30` → recovered as v31)
> - Header parse: 31 `(offset, size, count)` triples
> - Sections decoded: typeDefinitions (76 → 88), methods (30 → 36), images (36 → 40), assemblies (68 → 64), fields (10 → 12), parameters (10 → 12), events (22 → 24), stringLiteral (4 → 8)
> - Output: ~665 K-line `dump.cs`, **121 841 method RVAs**, **137 dummy DLLs**
>
> ### Call of Duty: Mobile 1.0.54
> - Detection: `version == 23` AND assemblies/images sections sized for COD compact strides (66 / 20), AND the standard v23 layout doesn't fit
> - Sections expanded: typeDefinitions (80 → 104), methods (42 → 56), assemblies (66 → 68), images (20 → 24), parameters (10 → 16), fields (10 → 16), properties (12 → 24), events (16 → 28), genericContainers (12 → 16, field reorder), genericParameters (14 → 16, owner/name swap), fieldRefs (6 → 8), customAttributeTypeRange (4 → 8), metadataUsageList (6 → 8)
> - The Mach-O loader walks `LC_DYLD_CHAINED_FIXUPS` to patch chained pointer rebases on the iOS binary
> - Output: ~2.27 M-line `dump.cs`, **488 976 method RVAs**, 22 dummy DLLs
>
> ### Free Fire 1.123.1
> - The current Free Fire build ships standard Unity 2022/v31 metadata, so the dumper just runs the standard pipeline on it. Output: ~2.09 M-line `dump.cs`, **389 497 method RVAs**, 75 dummy DLLs.
> - Older Free Fire builds (Unity 2020 / v29) had a 4-byte `int tien0246` junk field inserted into `Il2CppMethodDefinition` between `genericContainerIndex` and `token` — that path is still detected (`version == 29` + `methodsSize == sumMethodCount × 36`) and rewritten in place.
>
> ### Rainbow Six Mobile
> - Standard v31 metadata header, no transcoding needed.
> - However, R6M ships extreme name-stripping (most type/method/field/parameter/assembly names point at empty strings) and malformed custom attributes (enum values that overflow their type). Both crash the upstream Il2CppDumper output stage.
> - This fork:
>   - Substitutes deterministic placeholders (`_class_<idx>`, `_method_<idx>`, `_field_<idx>`, …) at every `new XxxDefinition(name, …)` site so Mono.Cecil never sees a null/empty name.
>   - Sanitizes dummy-DLL filenames (control bytes / path separators replaced with `_`, collisions disambiguated with the assembly index) so an obfuscated assembly with garbage bytes in its name still ends up on disk.
>   - On `Mono.Cecil.ArgumentException` during the assembly write, strips every custom attribute from the assembly tree and retries — the type / method skeleton still ships, just without attribute info.
>   - Hardens `Il2CppExecutor.GetRGCTXDefinition` and `Il2Cpp.GetMethodPointer` against missing dictionary entries, so a typeDef from an "unknown" image no longer aborts the run.
> - Output on Rainbow Six Mobile 2.0.100: ~1.36 M-line `dump.cs`, **12 758 method RVAs**, **278 dummy DLLs** (116 with full custom-attribute data, 162 written without attribute info as a fallback, 4 skipped due to circular type-resolution failures), 36 MB `il2cpp.h`, 30 MB `script.json`.
>
> ### CrossFire (穿越火线 / Legends)
> - **CrossFire CN** (`com.tencent.tmgp.cf`): standard v23 metadata, no encryption. Output: ~2.16 M-line `dump.cs`, 27 dummy DLLs.
> - **CrossFire Legends 1.0.11**: Tencent ACE (anort), header-only S-box (key `0x3B`), plaintext body. Output: ~1.93 M-line `dump.cs`, 25 dummy DLLs.
> - **CrossFire Legends VN** (`com.vnggames.cfl.crossfirelegends`): Tencent ACE (anort), header-only S-box (key `0x0E`), plaintext body, v23 with 32 header pairs (264-byte header). Output: ~1.99 M-line `dump.cs`, 25 dummy DLLs.
> - CF Legends uses a 264-byte header (32 pairs, v23) instead of the standard 256-byte (31 pairs, v29). The header is auto-extracted from the `anort` donor binary.
>
> ### Chinese Rust Mobile & Last Island of Survival (Tencent ACE)
> - Tencent's anti-cheat (`acert` / `anort` frameworks on iOS, `libtersafe.so` on Android) strips the `0xFAB11BAF` magic and runs the metadata through a 256-byte S-box substitution cipher (`plain[i] = sbox[cipher[i] ^ key]`). The first 128 header bytes carry an extra position-dependent layer that the runtime overlays from a cleartext header baked into the protector binary.
> - **Detection** brute-forces the S-box key (0–255): the correct key makes the file's second half (section pairs 15–30) contiguous and end exactly at the file size — a zero-false-positive signal. No per-version key needs to be entered.
> - **Header** (section pairs 0–14) is taken from a bundled profile whose section layout joins the file, or auto-extracted from the game's `acert`/`anort`/`libtersafe` binary when passed as an extra argument — so a brand-new build needs no code edits.
> - **Two body layouts are auto-detected** by scoring the string section (readable ASCII vs S-box garbage):
>   - *Full-file S-box* (Rust Mobile / acert, key `0x07`) — the whole file is S-box encrypted.
>   - *Header-only S-box* (Last Island of Survival / anort, key `0x7D`) — only the 256-byte header is encrypted; section bodies are plaintext.
> - Usage for a new build: `Il2CppDumper UnityFramework global-metadata.dat acert output/` (the extra `acert`/`anort`/`libtersafe` arg is optional for the two bundled Rust profiles).
> - Output: Rust Mobile 1.89.1 → ~1.38 M-line `dump.cs`, 141 dummy DLLs; Rust Mobile 1.92.1 → ~1.38 M-line, 141 dlls; Last Island of Survival 2.42.0 → ~1.25 M-line, 75 dlls.
> - CrossFire Legends 1.0.11 → ~1.93 M-line, 25 dlls; CrossFire Legends VN → ~1.99 M-line, 25 dlls.
>
> ### Known limitations
> - `GenerateStruct` (the `il2cpp.h` / IDA-script generator) auto-skips on COPS — the genericParameter compact layout (14 bytes) isn't fully reverse-engineered, so the placeholder name index trips it. `dump.cs` and `DummyDll/` are unaffected.
> - A brand-new Tencent build not in the bundled profiles requires its `acert`/`anort`/`libtersafe` binary passed as an extra argument — the per-build header lives only in that binary, not in the encrypted metadata (proven: the encrypted first 128 bytes are byte-identical across different builds).
> - Image `customAttributeCount` on COPS is set to `0` (best-guess), so `DumpAttribute: true` may produce wrong attribute info.
> - Class names like `O709F50F0B` (and similar in other titles) are an *additional* symbol-scrambling layer applied by the game itself and **cannot** be reversed from metadata alone — that obfuscation lives in the strings section.
>
> ---

[![Build status](https://ci.appveyor.com/api/projects/status/anhqw33vcpmp8ofa?svg=true)](https://ci.appveyor.com/project/Perfare/il2cppdumper/branch/master/artifacts)

中文说明请戳[这里](README.zh-CN.md)

Unity il2cpp reverse engineer

## Features

* Complete DLL restore (except code), can be used to extract `MonoBehaviour` and `MonoScript`
* Supports ELF, ELF64, Mach-O, PE, NSO and WASM format
* Supports Unity 5.3 - 2022.2
* Supports generate IDA, Ghidra and Binary Ninja scripts to help them better analyze il2cpp files
* Supports generate structures header file
* Supports Android memory dumped `libil2cpp.so` file to bypass protection
* Support bypassing simple PE protection

## Usage

Run `Il2CppDumper.exe` and choose the il2cpp executable file and `global-metadata.dat` file, then enter the information as prompted

The program will then generate all the output files in current working directory

### Command-line

```
Il2CppDumper.exe <executable-file> <global-metadata> <output-directory>
```

### Outputs

#### DummyDll

Folder, containing all restored dll files

Use [dnSpy](https://github.com/0xd4d/dnSpy), [ILSpy](https://github.com/icsharpcode/ILSpy) or other .Net decompiler tools to view

Can be used to extract Unity `MonoBehaviour` and `MonoScript`, for [UtinyRipper](https://github.com/mafaca/UtinyRipper), [UABE](https://7daystodie.com/forums/showthread.php?22675-Unity-Assets-Bundle-Extractor)

#### ida.py

For IDA

#### ida_with_struct.py

For IDA, read il2cpp.h file and apply structure information in IDA

#### il2cpp.h

structure information header file

#### ghidra.py

For Ghidra

#### Il2CppBinaryNinja

For BinaryNinja

#### ghidra_wasm.py

For Ghidra, work with [ghidra-wasm-plugin](https://github.com/nneonneo/ghidra-wasm-plugin)

#### script.json

For ida.py, ghidra.py and Il2CppBinaryNinja

#### stringliteral.json

Contains all stringLiteral information

### Configuration

All the configuration options are located in `config.json`

Available options:

* `DumpMethod`, `DumpField`, `DumpProperty`, `DumpAttribute`, `DumpFieldOffset`, `DumpMethodOffset`, `DumpTypeDefIndex`
  * Whether to output these information to dump.cs

* `GenerateDummyDll`, `GenerateScript`
  * Whether to generate these things

* `DummyDllAddToken`
  * Whether to add token in DummyDll

* `RequireAnyKey`
  * Whether to press any key to exit at the end

* `ForceIl2CppVersion`, `ForceVersion`
  * If `ForceIl2CppVersion` is `true`, the program will use the version number specified in `ForceVersion` to choose parser for il2cpp binaries (does not affect the choice of metadata parser). This may be useful on some older il2cpp version (e.g. the program may need to use v16 parser on il2cpp v20 (Android) binaries in order to work properly)

* `ForceDump`
  * Force files to be treated as dumped

* `NoRedirectedPointer`
  * Treat pointers in dumped files as unredirected, This option needs to be `true` for files dumped from some devices

## Common errors

#### `ERROR: Metadata file supplied is not valid metadata file.`  

Make sure you choose the correct file. Sometimes games may obfuscate this file for content protection purposes and so on. Deobfuscating of such files is beyond the scope of this program, so please **DO NOT** file an issue regarding to deobfuscating.

If your file is `libil2cpp.so` and you have a rooted Android phone, you can try my other project [Zygisk-Il2CppDumper](https://github.com/Perfare/Zygisk-Il2CppDumper), it can bypass this protection.

#### `ERROR: Can't use auto mode to process file, try manual mode.`

Please note that the executable file for the PC platform is `GameAssembly.dll` or `*Assembly.dll`

You can open a new issue and upload the file, I will try to solve.

#### `ERROR: This file may be protected.`

Il2CppDumper detected that the executable file has been protected, use `GameGuardian` to dump `libil2cpp.so` from the game memory, then use Il2CppDumper to load and follow the prompts, can bypass most protections.

If you have a rooted Android phone, you can try my other project [Zygisk-Il2CppDumper](https://github.com/Perfare/Zygisk-Il2CppDumper), it can bypass almost all protections.

## Credits

- Jumboperson - [Il2CppDumper](https://github.com/Jumboperson/Il2CppDumper)

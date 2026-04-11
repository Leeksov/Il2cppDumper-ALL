# Il2CppDumper — COPS 1.60.7 fork

> ⚠️ **This fork is built specifically for Critical Ops (COPS) version 1.60.7.**
>
> The game ships an obfuscated `global-metadata.dat` (Unity 6, metadata v31) with a custom triple-format header and compacted struct sizes that the upstream Il2CppDumper cannot read. This fork detects the obfuscation, transcodes the metadata into a standard Unity v31 layout in memory, and then runs the normal dumper pipeline on it — so you get a regular `dump.cs` + `DummyDll/` output without any extra tooling.
>
> Tested only on COPS 1.60.7 (`UnityFramework` Mach-O, `global-metadata.dat`, 14 MB). Other Unity 6 games using a different obfuscator will not be picked up automatically.
>
> Pre-built single-file binaries: see `dist/` (`Il2CppDumper-osx-arm64.zip`, `Il2CppDumper-osx-x64.zip`, `Il2CppDumper-win-x64.zip`).
>
> ### What works on COPS 1.60.7
> - Detection: negative metadata version (`-30` → recovered as v31)
> - Header parse: 31 `(offset, size, count)` triples
> - All major sections decoded: typeDefinitions (76 → 88 bytes), methods (30 → 36), images (36 → 40), assemblies (68 → 64), fields (10 → 12), parameters (10 → 12), events (22 → 24), stringLiteral (4 → 8)
> - Output: ~665 K-line `dump.cs` with 121 K method RVAs, 137 dummy DLLs (Firebase, GoogleMobileAds, UnityEngine.*, …)
>
> ### Known limitations
> - `GenerateStruct` (the `il2cpp.h` / IDA-script generator) is auto-skipped — the genericParameter compact layout (14 bytes) isn't fully reverse-engineered, so the placeholder name index trips it. `dump.cs` and `DummyDll/` are unaffected.
> - Image `customAttributeCount` is set to 0 (best-guess), so `DumpAttribute: true` may produce wrong attribute info.
> - Class names like `O709F50F0B` are an *additional* symbol-scrambling layer applied by the game and **cannot** be reversed from metadata alone — that obfuscation lives in the strings section itself.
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

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Il2CppDumper
{
    class Program
    {
        private static Config config;
        private static bool isGenshin;

        [STAThread]
        static void Main(string[] args)
        {
            config = JsonSerializer.Deserialize<Config>(File.ReadAllText(AppDomain.CurrentDomain.BaseDirectory + @"config.json"));
            string il2cppPath = null;
            string metadataPath = null;
            string outputDir = null;
            // Extra binaries (the game's acert / libtersafe.so) supplied so a NEW
            // Tencent build's metadata header can be auto-extracted — no code edits.
            var headerDonors = new List<byte[]>();

            if (args.Length == 1)
            {
                if (args[0] == "-h" || args[0] == "--help" || args[0] == "/?" || args[0] == "/h")
                {
                    ShowHelp();
                    return;
                }
            }
            if (args.Length > 4)
            {
                ShowHelp();
                return;
            }
            if (args.Length > 1)
            {
                foreach (var arg in args)
                {
                    if (File.Exists(arg))
                    {
                        var file = File.ReadAllBytes(arg);
                        if (BitConverter.ToUInt32(file, 0) == 0xFAB11BAF)
                        {
                            metadataPath = arg;
                        }
                        else if (MetadataObfuscatedTencent.IsObfuscated(file))
                        {
                            metadataPath = arg;
                        }
                        else if (MetadataObfuscatedOxide.IsObfuscated(file))
                        {
                            metadataPath = arg;
                        }
                        else if (MetadataObfuscatedGenshin.IsObfuscated(file))
                        {
                            metadataPath = arg;
                        }
                        else if (il2cppPath == null)
                        {
                            il2cppPath = arg;
                        }
                        else
                        {
                            // A second non-metadata binary — treat as a header donor.
                            headerDonors.Add(file);
                        }
                    }
                    else if (Directory.Exists(arg))
                    {
                        outputDir = Path.GetFullPath(arg) + Path.DirectorySeparatorChar;
                    }
                }
            }
            outputDir ??= AppDomain.CurrentDomain.BaseDirectory;
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                if (il2cppPath == null)
                {
                    var ofd = new OpenFileDialog
                    {
                        Filter = "Il2Cpp binary file|*.*"
                    };
                    if (ofd.ShowDialog())
                    {
                        il2cppPath = ofd.FileName;
                        ofd.Filter = "global-metadata|global-metadata.dat";
                        if (ofd.ShowDialog())
                        {
                            metadataPath = ofd.FileName;
                        }
                        else
                        {
                            return;
                        }
                    }
                    else
                    {
                        return;
                    }
                }
            }
            if (il2cppPath == null)
            {
                ShowHelp();
                return;
            }
            if (metadataPath == null)
            {
                Console.WriteLine($"ERROR: Metadata file not found or encrypted.");
            }
            else
            {
                try
                {
                    // Detect obfuscated metadata. Three known formats:
                    //  - COPS / Unity 6 v31: negative version + 31 (offset, size, count) triples
                    //  - CoD Mobile / Unity 2018 v23: standard header but every struct hand-packed
                    //  - Free Fire / Unity 2020 v29: standard header + 4-byte junk in MethodDefinition
                    // All three transcode to a standard layout the unmodified Metadata reader can consume.
                    var metaBytes = File.ReadAllBytes(metadataPath);
                    if (MetadataObfuscatedMLBB.IsObfuscated(metaBytes))
                    {
                        Console.WriteLine("Detected Mobile Legends (Moonton/ByteDance GSDK) metadata (version-spoof 0x400 + 4-byte header shift). Transcoding to standard v29...");
                        metaBytes = MetadataObfuscatedMLBB.Transcode(metaBytes);
                        Console.WriteLine($"Transcoded metadata: {metaBytes.Length / 1024 / 1024} MB");
                    }
                    if (MetadataObfuscatedGenshin.IsObfuscated(metaBytes))
                    {
                        Console.WriteLine("Detected Genshin Impact (miHoYo MHY) encrypted metadata. Transcoding to standard v29...");
                        // Locate startup-metadata.dat: same directory or CLI arg
                        byte[] startupBytes = null;
                        var metaDir = Path.GetDirectoryName(Path.GetFullPath(metadataPath));
                        var startupPath = Path.Combine(metaDir ?? ".", "startup-metadata.dat");
                        if (File.Exists(startupPath))
                        {
                            startupBytes = File.ReadAllBytes(startupPath);
                            Console.WriteLine($"  Auto-detected startup-metadata.dat ({startupBytes.Length / 1024} KB)");
                        }
                        else
                        {
                            // Check header donors for startup-metadata
                            foreach (var donor in headerDonors)
                            {
                                if (donor.Length > 100_000 && donor.Length < 50_000_000
                                    && BitConverter.ToUInt32(donor, 0) != 0xFAB11BAF
                                    && !MetadataObfuscatedGenshin.IsObfuscated(donor))
                                {
                                    startupBytes = donor;
                                    Console.WriteLine($"  Using CLI-supplied startup-metadata ({donor.Length / 1024} KB)");
                                    break;
                                }
                            }
                        }
                        if (startupBytes == null)
                        {
                            Console.WriteLine("ERROR: startup-metadata.dat not found. Place it next to global-metadata.dat or pass as extra argument.");
                            return;
                        }
                        metaBytes = MetadataObfuscatedGenshin.Transcode(metaBytes, startupBytes);
                        Console.WriteLine($"Transcoded metadata: {metaBytes.Length / 1024 / 1024} MB");
                        isGenshin = true;
                    }
                    else if (MetadataObfuscatedRustAnort.IsObfuscated(metaBytes))
                    {
                        Console.WriteLine("Detected Rust Mobile Global (Tencent anort) encrypted metadata. Decrypting to standard v29...");
                        metaBytes = MetadataObfuscatedRustAnort.Transcode(metaBytes);
                        Console.WriteLine($"Decrypted metadata: {metaBytes.Length / 1024 / 1024} MB");
                    }
                    else if (MetadataObfuscatedTencent.IsObfuscated(metaBytes))
                    {
                        Console.WriteLine("Detected Tencent ACE encrypted metadata. Decrypting...");
                        metaBytes = MetadataObfuscatedTencent.Decrypt(metaBytes, headerDonors.ToArray());
                        Console.WriteLine($"Decrypted metadata: {metaBytes.Length / 1024 / 1024} MB");
                    }
                    if (MetadataObfuscatedOxide.IsObfuscated(metaBytes))
                    {
                        Console.WriteLine("Detected Oxide: Survival Island encrypted metadata. Transcoding to standard v31...");
                        metaBytes = MetadataObfuscatedOxide.Transcode(metaBytes);
                        Console.WriteLine($"Transcoded metadata: {metaBytes.Length / 1024 / 1024} MB");
                    }
                    if (MetadataObfuscated.IsObfuscated(metaBytes))
                    {
                        Console.WriteLine("Detected obfuscated metadata (COPS / Unity 6 triple-header). Transcoding to standard v31...");
                        metaBytes = MetadataObfuscated.Transcode(metaBytes);
                        Console.WriteLine($"Transcoded metadata: {metaBytes.Length / 1024 / 1024} MB");
                    }
                    else if (MetadataObfuscatedCOPS3.IsObfuscated(metaBytes))
                    {
                        Console.WriteLine("Detected obfuscated metadata (COPS 1.80.2 / 2025 triple-header layout). Transcoding to standard v31...");
                        metaBytes = MetadataObfuscatedCOPS3.Transcode(metaBytes);
                        Console.WriteLine($"Transcoded metadata: {metaBytes.Length / 1024 / 1024} MB");
                    }
                    else if (MetadataObfuscatedCOPS2.IsObfuscated(metaBytes))
                    {
                        Console.WriteLine("Detected obfuscated metadata (COPS 2024+ / new triple-header layout). Transcoding to standard v31...");
                        metaBytes = MetadataObfuscatedCOPS2.Transcode(metaBytes);
                        Console.WriteLine($"Transcoded metadata: {metaBytes.Length / 1024 / 1024} MB");
                    }
                    else if (MetadataObfuscatedCOD.IsObfuscated(metaBytes))
                    {
                        Console.WriteLine("Detected obfuscated metadata (CoD Mobile / compact v23). Transcoding to standard v23...");
                        metaBytes = MetadataObfuscatedCOD.Transcode(metaBytes);
                        Console.WriteLine($"Transcoded metadata: {metaBytes.Length / 1024 / 1024} MB");
                    }
                    else if (MetadataObfuscatedFF.IsObfuscated(metaBytes))
                    {
                        Console.WriteLine("Detected obfuscated metadata (Free Fire / v29 + tien0246 padding). Transcoding to standard v29...");
                        metaBytes = MetadataObfuscatedFF.Transcode(metaBytes);
                        Console.WriteLine($"Transcoded metadata: {metaBytes.Length / 1024 / 1024} MB");
                    }
                    if (Init(il2cppPath, metaBytes, out var metadata, out var il2Cpp))
                    {
                        Dump(metadata, il2Cpp, outputDir);
                    }
                }
                catch (Exception e)
                {
                    Console.WriteLine(e);
                }
            }
            if (config.RequireAnyKey)
            {
                Console.WriteLine("Press any key to exit...");
                try { Console.ReadKey(true); }
                catch (InvalidOperationException) { /* stdin redirected — just exit */ }
            }
        }

        static void ShowHelp()
        {
            Console.WriteLine($"usage: {AppDomain.CurrentDomain.FriendlyName} <executable-file> <global-metadata> [acert|libtersafe] <output-directory>");
            Console.WriteLine("  [acert|libtersafe] is optional — supply it for a NEW Tencent-encrypted build");
            Console.WriteLine("  so the metadata header can be auto-extracted (iOS: acert, Android: libtersafe.so).");
        }

        private static bool Init(string il2cppPath, byte[] metadataBytes, out Metadata metadata, out Il2Cpp il2Cpp)
        {
            Console.WriteLine("Initializing metadata...");
            metadata = new Metadata(new MemoryStream(metadataBytes));
            Console.WriteLine($"Metadata Version: {metadata.Version}");

            Console.WriteLine("Initializing il2cpp file...");
            var il2cppBytes = File.ReadAllBytes(il2cppPath);
            var il2cppMagic = BitConverter.ToUInt32(il2cppBytes, 0);
            var il2CppMemory = new MemoryStream(il2cppBytes);
            switch (il2cppMagic)
            {
                default:
                    throw new NotSupportedException("ERROR: il2cpp file not supported.");
                case 0x6D736100:
                    var web = new WebAssembly(il2CppMemory);
                    il2Cpp = web.CreateMemory();
                    break;
                case 0x304F534E:
                    var nso = new NSO(il2CppMemory);
                    il2Cpp = nso.UnCompress();
                    break;
                case 0x905A4D: //PE
                    il2Cpp = new PE(il2CppMemory);
                    break;
                case 0x464c457f: //ELF
                    if (il2cppBytes[4] == 2) //ELF64
                    {
                        il2Cpp = new Elf64(il2CppMemory);
                    }
                    else
                    {
                        il2Cpp = new Elf(il2CppMemory);
                    }
                    break;
                case 0xCAFEBABE: //FAT Mach-O
                case 0xBEBAFECA:
                    var machofat = new MachoFat(new MemoryStream(il2cppBytes));
                    Console.Write("Select Platform: ");
                    for (var i = 0; i < machofat.fats.Length; i++)
                    {
                        var fat = machofat.fats[i];
                        Console.Write(fat.magic == 0xFEEDFACF ? $"{i + 1}.64bit " : $"{i + 1}.32bit ");
                    }
                    Console.WriteLine();
                    var key = Console.ReadKey(true);
                    var index = int.Parse(key.KeyChar.ToString()) - 1;
                    var magic = machofat.fats[index % 2].magic;
                    il2cppBytes = machofat.GetMacho(index % 2);
                    il2CppMemory = new MemoryStream(il2cppBytes);
                    if (magic == 0xFEEDFACF)
                        goto case 0xFEEDFACF;
                    else
                        goto case 0xFEEDFACE;
                case 0xFEEDFACF: // 64bit Mach-O
                    il2Cpp = new Macho64(il2CppMemory);
                    break;
                case 0xFEEDFACE: // 32bit Mach-O
                    il2Cpp = new Macho(il2CppMemory);
                    break;
            }
            var version = config.ForceIl2CppVersion ? config.ForceVersion : metadata.Version;
            il2Cpp.SetProperties(version, metadata.metadataUsagesCount);
            Console.WriteLine($"Il2Cpp Version: {il2Cpp.Version}");
            if (config.ForceDump || il2Cpp.CheckDump())
            {
                if (il2Cpp is ElfBase elf)
                {
                    Console.WriteLine("Detected this may be a dump file.");
                    Console.WriteLine("Input il2cpp dump address or input 0 to force continue:");
                    var DumpAddr = Convert.ToUInt64(Console.ReadLine(), 16);
                    if (DumpAddr != 0)
                    {
                        il2Cpp.ImageBase = DumpAddr;
                        il2Cpp.IsDumped = true;
                        if (!config.NoRedirectedPointer)
                        {
                            elf.Reload();
                        }
                    }
                }
                else
                {
                    il2Cpp.IsDumped = true;
                }
            }

            Console.WriteLine("Searching...");
            try
            {
                if (MetadataObfuscatedMLBB.Detected && il2Cpp is Macho64)
                {
                    Console.WriteLine("Using MLBB registration + inline Il2CppType table (Moonton/ByteDance)...");
                    il2Cpp.InlineTypes = true;
                    // MLBB 2.2.23 UnityFramework: il2cpp_codegen_register(code, metadata, opts)
                    // is emitted at the init stub sub_5DF2B04 (ADRL X0=code, X1=metadata).
                    // Version is 29.1 (genericAdjustorThunks present; codeGenModules at u64 idx15).
                    il2Cpp.SetProperties(29.1, metadata.metadataUsagesCount);
                    il2Cpp.Init(0x75b9040, 0x78107f8);
                    goto dumpPhase;
                }
                if (isGenshin)
                {
                    Console.WriteLine("Using Genshin custom init (no standard CodeRegistration)...");
                    il2Cpp.GenshinInit(
                        methodPointersAddr: 0x1138748B8,
                        methodPointersCount: 700_050,
                        typesAddr: 0x113DCC228,
                        typesCount: 658_061,
                        typeStride: 16,
                        genericInstsAddr: 0x113372CA0,
                        genericInstsCount: 66_796,
                        invokerPointersAddr: 0x1133106E0,
                        invokerPointersCount: 50_360,
                        genericMethodPointersAddr: 0x113271670,
                        genericMethodPointersCount: 12_518
                    );
                    // Patch byvalTypeIndex in transcoded metadata using the binary's type table mapping
                    if (il2Cpp.genshinTypeDefToTypesIdx != null)
                    {
                        var header = metadata.header;
                        int tdOff = (int)header.typeDefinitionsOffset;
                        int tdSize = metadata.SizeOf(typeof(Il2CppTypeDefinition));
                        int tdCount = header.typeDefinitionsSize / tdSize;
                        int byvalOff = 8; // offset of byvalTypeIndex within Il2CppTypeDefinition (after nameIndex + namespaceIndex)
                        for (int ti = 0; ti < tdCount; ti++)
                        {
                            if (il2Cpp.genshinTypeDefToTypesIdx.TryGetValue(ti, out int typesIdx))
                            {
                                int pos = tdOff + ti * tdSize + byvalOff;
                                BitConverter.GetBytes(typesIdx).CopyTo(metadataBytes, pos);
                            }
                        }
                        Console.WriteLine($"  Patched byvalTypeIndex for {il2Cpp.genshinTypeDefToTypesIdx.Count} types");
                        metadata = new Metadata(new MemoryStream(metadataBytes));
                    }
                    goto dumpPhase;
                }
                var flag = il2Cpp.PlusSearch(metadata.methodDefs.Count(x => x.methodIndex >= 0), metadata.typeDefs.Length, metadata.imageDefs.Length);
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    if (!flag && il2Cpp is PE)
                    {
                        Console.WriteLine("Use custom PE loader");
                        il2Cpp = PELoader.Load(il2cppPath);
                        il2Cpp.SetProperties(version, metadata.metadataUsagesCount);
                        flag = il2Cpp.PlusSearch(metadata.methodDefs.Count(x => x.methodIndex >= 0), metadata.typeDefs.Length, metadata.imageDefs.Length);
                    }
                }
                if (!flag)
                {
                    flag = il2Cpp.Search();
                }
                if (!flag)
                {
                    flag = il2Cpp.SymbolSearch();
                }
                if (!flag)
                {
                    Console.WriteLine("ERROR: Can't use auto mode to process file, try manual mode.");
                    Console.Write("Input CodeRegistration: ");
                    var codeRegistration = Convert.ToUInt64(Console.ReadLine(), 16);
                    Console.Write("Input MetadataRegistration: ");
                    var metadataRegistration = Convert.ToUInt64(Console.ReadLine(), 16);
                    il2Cpp.Init(codeRegistration, metadataRegistration);
                }
                dumpPhase:
                if (il2Cpp.Version >= 27 && il2Cpp.IsDumped)
                {
                    var typeDef = metadata.typeDefs[0];
                    var il2CppType = il2Cpp.types[typeDef.byvalTypeIndex];
                    metadata.ImageBase = il2CppType.data.typeHandle - metadata.header.typeDefinitionsOffset;
                }
            }
            catch (Exception e)
            {
                Console.WriteLine(e);
                Console.WriteLine("ERROR: An error occurred while processing.");
                return false;
            }
            return true;
        }

        private static void Dump(Metadata metadata, Il2Cpp il2Cpp, string outputDir)
        {
            Console.WriteLine("Dumping...");
            var executor = new Il2CppExecutor(metadata, il2Cpp);
            var decompiler = new Il2CppDecompiler(executor);
            try
            {
                decompiler.Decompile(config, outputDir);
                Console.WriteLine("Done!");
            }
            catch (Exception e)
            {
                Console.WriteLine($"WARN: dump.cs partial — {e.GetType().Name}: {e.Message}");
            }
            if (config.GenerateStruct)
            {
                Console.WriteLine("Generate struct...");
                try
                {
                    var scriptGenerator = new StructGenerator(executor);
                    scriptGenerator.WriteScript(outputDir);
                    Console.WriteLine("Done!");
                }
                catch (Exception e)
                {
                    Console.WriteLine($"WARN: struct generation skipped — {e.GetType().Name}: {e.Message}");
                }
            }
            if (config.GenerateDummyDll)
            {
                Console.WriteLine("Generate dummy dll...");
                try
                {
                    DummyAssemblyExporter.Export(executor, outputDir, config.DummyDllAddToken);
                    Console.WriteLine("Done!");
                }
                catch (Exception e)
                {
                    Console.WriteLine($"WARN: dummy dll generation skipped — {e.GetType().Name}: {e.Message}");
                    Console.WriteLine(e.StackTrace);
                }
            }
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Mono.Cecil;

namespace Il2CppDumper
{
    public static class DummyAssemblyExporter
    {
        public static void Export(Il2CppExecutor il2CppExecutor, string outputDir, bool addToken)
        {
            Directory.SetCurrentDirectory(outputDir);
            if (Directory.Exists("DummyDll"))
                Directory.Delete("DummyDll", true);
            Directory.CreateDirectory("DummyDll");
            Directory.SetCurrentDirectory("DummyDll");
            var dummy = new DummyAssemblyGenerator(il2CppExecutor, addToken);
            int written = 0, retried = 0, failed = 0, idx = 0;
            var usedNames = new HashSet<string>(StringComparer.Ordinal);
            foreach (var assembly in dummy.Assemblies)
            {
                idx++;
                var filename = SanitizeFilename(assembly.MainModule.Name, idx, usedNames);
                try
                {
                    using var stream = new MemoryStream();
                    assembly.Write(stream);
                    File.WriteAllBytes(filename, stream.ToArray());
                    written++;
                }
                catch (Exception e1)
                {
                    // Some games (R6M, COPS, …) embed malformed enum values inside the game's
                    // own custom attributes. Mono.Cecil's signature serializer aborts the entire
                    // assembly write when it hits one. Strip every custom attribute from this
                    // assembly's module(s) and retry — we lose attribute info, but the type /
                    // method tree still ends up on disk.
                    StripAllCustomAttributes(assembly);
                    try
                    {
                        using var stream = new MemoryStream();
                        assembly.Write(stream);
                        File.WriteAllBytes(filename, stream.ToArray());
                        retried++;
                    }
                    catch (Exception e2)
                    {
                        failed++;
                        var safeLabel = SanitizeForLog(assembly.MainModule.Name);
                        Console.WriteLine($"  skipped #{idx} ({safeLabel}): {e2.GetType().Name}: {e2.Message}");
                    }
                }
            }
            if (retried > 0 || failed > 0)
            {
                Console.WriteLine($"  ({written} dummy DLLs written cleanly, {retried} written without attribute info, {failed} skipped)");
            }
        }

        // Walk every type in every module and strip custom attributes from the type and from
        // each of its members. After this, Cecil's signature writer has nothing to choke on.
        private static void StripAllCustomAttributes(AssemblyDefinition assembly)
        {
            assembly.CustomAttributes.Clear();
            foreach (var module in assembly.Modules)
            {
                module.CustomAttributes.Clear();
                foreach (var type in module.Types)
                {
                    StripFromType(type);
                }
            }
        }

        private static void StripFromType(TypeDefinition type)
        {
            type.CustomAttributes.Clear();
            foreach (var f in type.Fields) f.CustomAttributes.Clear();
            foreach (var m in type.Methods)
            {
                m.CustomAttributes.Clear();
                foreach (var p in m.Parameters) p.CustomAttributes.Clear();
                if (m.MethodReturnType != null) m.MethodReturnType.CustomAttributes.Clear();
                foreach (var gp in m.GenericParameters) gp.CustomAttributes.Clear();
            }
            foreach (var p in type.Properties) p.CustomAttributes.Clear();
            foreach (var e in type.Events) e.CustomAttributes.Clear();
            foreach (var gp in type.GenericParameters) gp.CustomAttributes.Clear();
            foreach (var nested in type.NestedTypes) StripFromType(nested);
        }

        // Replace control / non-printable bytes in a Mach-O / PE-style "image name" with
        // something safe for the filesystem and unique within the run.
        private static string SanitizeFilename(string name, int idx, HashSet<string> used)
        {
            var sb = new StringBuilder(name.Length + 4);
            foreach (var ch in name)
            {
                if (ch >= 0x20 && ch < 0x7F && ch != '/' && ch != '\\' && ch != ':' && ch != '*' && ch != '?'
                    && ch != '"' && ch != '<' && ch != '>' && ch != '|')
                {
                    sb.Append(ch);
                }
                else
                {
                    sb.Append('_');
                }
            }
            var clean = sb.ToString();
            if (clean.Length == 0 || clean == ".dll" || clean == ".") clean = $"_assembly_{idx:X}.dll";
            // Ensure uniqueness across the run by appending the assembly index when colliding.
            var unique = clean;
            if (!used.Add(unique))
            {
                unique = clean.EndsWith(".dll", StringComparison.Ordinal)
                    ? clean.Substring(0, clean.Length - 4) + $"_{idx:X}.dll"
                    : clean + $"_{idx:X}";
                used.Add(unique);
            }
            return unique;
        }

        private static string SanitizeForLog(string name)
        {
            var sb = new StringBuilder(name.Length);
            foreach (var ch in name)
            {
                sb.Append(ch >= 0x20 && ch < 0x7F ? ch : '?');
            }
            return sb.ToString();
        }
    }
}

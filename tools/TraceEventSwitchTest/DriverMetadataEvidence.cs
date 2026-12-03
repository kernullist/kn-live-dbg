using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;

internal static class DriverMetadataEvidence
{
    internal static int Run(string path, string leaf, string reference)
    {
        using (var reader = new ETWTraceEventSource(path))
        using (var hash = SHA256.Create())
        {
            var loaders = new List<Func<object>>();
            var versions = new List<object>();
            var symbols = new SymbolTraceEventParser(reader);
            var ids = new Dictionary<Tuple<ulong, long>, object>();
            Func<TraceEvent, string> digest = e => BitConverter.ToString(hash.ComputeHash(e.EventData())).Replace("-", "").ToLowerInvariant();
            Func<string, bool> match = name => String.Equals(name, leaf, StringComparison.OrdinalIgnoreCase);
#pragma warning disable 618
            symbols.ImageIDDbgID_RSDS += e =>
            {
                if (e.ProcessID != 0) { return; }
                ids[Tuple.Create(e.ImageBase, e.TimeStampQPC)] = new { guid = e.GuidSig.ToString("B").ToUpperInvariant(), age = e.Age, sha = digest(e) };
            };
            symbols.ImageIDFileVersion += e =>
            {
                if (e.ProcessID == 0 && match(e.OrigFileName))
                {
                    versions.Add(new { tick = e.TimeStampQPC.ToString(), binary = e.BinFileVersion, size = unchecked((uint)e.ImageSize),
                        stamp = unchecked((uint)e.TimeDateStamp), sha = digest(e) });
                }
            };
            reader.Kernel.ImageGroup += e =>
            {
                if (e.ProcessID != 0 || !match(Path.GetFileName(e.FileName))) { return; }
                var key = Tuple.Create(e.ImageBase, e.TimeStampQPC);
                string sha = digest(e);
                int opcode = (int)e.Opcode;
                uint check = unchecked((uint)e.ImageChecksum);
                loaders.Add(() => { object rsds; ids.TryGetValue(key, out rsds); return new { tick = key.Item2.ToString(), sha, opcode, check, rsds }; });
            };
#pragma warning restore 618
            if (!reader.Process()) { return 3; }
            string fixedVersion = null;
            if (reference != null)
            {
                var f = FileVersionInfo.GetVersionInfo(Path.GetFullPath(reference));
                fixedVersion = String.Format("{0}.{1}.{2}.{3}", f.FileMajorPart, f.FileMinorPart, f.FileBuildPart, f.FilePrivatePart);
            }
            Console.WriteLine(new JavaScriptSerializer().Serialize(new { loaders = loaders.Select(get => get()).ToArray(), versions, fixedVersion }));
        }
        return 0;
    }
}

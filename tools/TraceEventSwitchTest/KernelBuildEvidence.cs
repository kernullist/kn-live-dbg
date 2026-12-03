using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using Microsoft.Diagnostics.Symbols;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;

internal static class KernelBuildEvidence
{
    private sealed class Markers
    {
        internal uint Stamp;
        internal long Size;
        internal int Age, Infos, Ids;
        internal Guid Guid;
        internal string InfoHash, IdHash;
    }

    internal static int Run(string path, string pdb)
    {
        using (var source = new ETWTraceEventSource(path))
        using (var hash = SHA256.Create())
        {
            var markers = new Dictionary<Tuple<ulong, long>, Markers>();
            var rows = new List<Func<object>>();
            int otherPid = 0;
            string system = null, windows = null, mappedRoot = null, systemHash = null, volumeHash = null;
            Func<TraceEvent, string> digest = e => BitConverter.ToString(hash.ComputeHash(e.EventData())).Replace("-", "").ToLowerInvariant();
            Func<ulong, long, Markers> at = (imageBase, tick) =>
            {
                var key = Tuple.Create(imageBase, tick);
                Markers row;
                if (!markers.TryGetValue(key, out row)) { markers.Add(key, row = new Markers()); }
                return row;
            };
            var symbols = new SymbolTraceEventParser(source);
#pragma warning disable 618
            source.Kernel.SysConfigSystemPaths += e =>
            {
                system = e.SystemDirectory.TrimEnd('\\'); windows = e.SystemWindowsDirectory.TrimEnd('\\');
                systemHash = digest(e);
            };
            source.Kernel.SysConfigVolumeMapping += e =>
            {
                if (!String.Equals(e.NtPath.TrimEnd('\\'), @"\SystemRoot", StringComparison.OrdinalIgnoreCase)) { return; }
                mappedRoot = e.DosPath.TrimEnd('\\'); volumeHash = digest(e);
            };
            symbols.ImageID += e =>
            {
                if (e.ProcessID != 0) { return; }
                var m = at(e.ImageBase, e.TimeStampQPC);
                ++m.Infos; m.Stamp = unchecked((uint)e.TimeDateStamp); m.Size = e.ImageSize; m.InfoHash = digest(e);
            };
            symbols.ImageIDDbgID_RSDS += e =>
            {
                if (e.ProcessID != 0) { return; }
                var m = at(e.ImageBase, e.TimeStampQPC);
                ++m.Ids; m.Guid = e.GuidSig; m.Age = e.Age; m.IdHash = digest(e);
            };
            source.Kernel.ImageGroup += e =>
            {
                if (!String.Equals(Path.GetFileName(e.FileName), "ntoskrnl.exe", StringComparison.OrdinalIgnoreCase)) { return; }
                if (e.ProcessID != 0) { ++otherPid; return; }
                var m = at(e.ImageBase, e.TimeStampQPC);
                string loader = digest(e);
                int opcode = (int)e.Opcode;
                uint checksum = unchecked((uint)e.ImageChecksum);
                rows.Add(() => new { loader, opcode, checksum, infos = m.Infos, rsds = m.Ids, bytes = m.Size,
                    stamp = m.Stamp, guid = m.Guid.ToString("B").ToUpperInvariant(), age = m.Age,
                    infoHash = m.InfoHash, idHash = m.IdHash });
            };
#pragma warning restore 618
            if (!source.Process()) { return 3; }
            object symbolFile = null;
            if (pdb != null)
            {
                using (var reader = new SymbolReader(TextWriter.Null, ""))
                {
                    var module = reader.OpenNativeSymbolFile(Path.GetFullPath(pdb));
                    if (module == null) { return 3; }
                    symbolFile = new { guid = module.PdbGuid.ToString("B").ToUpperInvariant(), age = module.PdbAge };
                }
            }
            bool systemRoot = windows != null && String.Equals(windows, mappedRoot, StringComparison.OrdinalIgnoreCase) &&
                String.Equals(system, windows + @"\System32", StringComparison.OrdinalIgnoreCase);
            Console.WriteLine(new JavaScriptSerializer().Serialize(new { rows = rows.Select(f => f()).ToArray(), otherPid, symbolFile,
                systemRoot, systemHash, volumeHash }));
            return 0;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using Microsoft.Diagnostics.Symbols;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;

internal static partial class ReadyStackEvidence
{
    internal sealed class DirectoryMismatch : Exception
    {
        internal DirectoryMismatch(string reason) : base(reason) { }
    }
    private sealed class WaitImagePoint
    {
        public string Leaf;
        public long Tick;
        public ulong Base, Size;
        public int Opcode;
    }

    private sealed class WaitBuild
    {
        public long Size;
        public int InfoCount, PdbCount, Age, Stamp;
        public Guid Guid;
        public string Pdb;
    }

    internal static int DirectoryNames(string path, string selection, string target, string directory)
    {
        long tick;
        int issuer;
        if (!long.TryParse(selection, NumberStyles.None, CultureInfo.InvariantCulture, out tick) || tick <= 0 ||
            !int.TryParse(target, NumberStyles.None, CultureInfo.InvariantCulture, out issuer) || issuer <= 0) { return 2; }
        using (File.OpenRead(path))
        using (var source = new ETWTraceEventSource(path))
        using (var hash = SHA256.Create())
        using (var reader = new SymbolReader(TextWriter.Null, ""))
        {
            var images = new List<WaitImagePoint>();
            var builds = new Dictionary<Tuple<ulong, long>, WaitBuild>();
            Func<ulong, long, WaitBuild> marker = (address, time) =>
            {
                var key = Tuple.Create(address, time);
                WaitBuild b;
                if (!builds.TryGetValue(key, out b))
                {
                    if (builds.Count == 8192) { throw new DirectoryMismatch("build_marker_limit"); }
                    builds.Add(key, b = new WaitBuild());
                }
                return b;
            };
            var provider = new SymbolTraceEventParser(source);
            Stack stack = null;
            int readyCount = 0, readyCpu = -1, readyTid = -1;
#pragma warning disable 618
            source.Kernel.DispatcherReadyThread += e =>
            {
                if (e.TimeStampQPC != tick) { return; }
                ++readyCount; readyCpu = e.ProcessorNumber; readyTid = e.AwakenedThreadID;
            };
            source.Kernel.StackWalkStack += e =>
            {
                if (e.EventTimeStampQPC != tick) { return; }
                if (stack != null) { throw new DirectoryMismatch("multiple_inline_stacks"); }
                stack = ReadStack(e, hash);
            };
            source.Kernel.ImageGroup += e =>
            {
                if (e.ProcessID != 0) { return; }
                string leaf = Path.GetFileName(e.FileName).ToLowerInvariant();
                if (leaf != "ntoskrnl.exe" && leaf != "ntfs.sys") { return; }
                if (images.Count == 32) { throw new DirectoryMismatch("image_record_limit"); }
                images.Add(new WaitImagePoint { Leaf = leaf, Tick = e.TimeStampQPC, Base = e.ImageBase,
                    Size = checked((ulong)e.ImageSize), Opcode = (int)e.Opcode });
            };
            provider.ImageID += e =>
            {
                if (e.ProcessID != 0) { return; }
                var b = marker(e.ImageBase, e.TimeStampQPC);
                ++b.InfoCount; b.Size = e.ImageSize; b.Stamp = e.TimeDateStamp;
            };
            provider.ImageIDDbgID_RSDS += e =>
            {
                if (e.ProcessID != 0) { return; }
                var b = marker(e.ImageBase, e.TimeStampQPC);
                ++b.PdbCount; b.Guid = e.GuidSig; b.Age = e.Age; b.Pdb = Path.GetFileName(e.PdbFileName);
            };
#pragma warning restore 618
            if (!source.Process() || source.EventsLost != 0 || readyCount != 1 || stack == null ||
                stack.Cpu != readyCpu || readyTid != issuer) { throw new DirectoryMismatch("ready_trigger"); }

            var frames = new object[stack.Addresses.Length];
            var symbols = new Dictionary<string, NativeSymbolModule>(StringComparer.OrdinalIgnoreCase);
            foreach (var group in images.GroupBy(e => e.Leaf))
            {
                var points = group.OrderBy(e => e.Tick).ToArray();
                if (points.Length != 2) { throw new DirectoryMismatch("image_lifetime_count"); }
                var first = points[0];
                var last = points[1];
                if (first.Opcode != 3 || last.Opcode != 4 || !(first.Tick < tick && tick < last.Tick) ||
                    first.Base != last.Base || first.Size == 0 || first.Size != last.Size)
                { throw new DirectoryMismatch("image_lifetime_bounds"); }
                string pdb = first.Leaf == "ntoskrnl.exe" ? "ntkrnlmp.pdb" : "ntfs.pdb";
                WaitBuild a, b;
                if (!builds.TryGetValue(Tuple.Create(first.Base, first.Tick), out a) ||
                    !builds.TryGetValue(Tuple.Create(last.Base, last.Tick), out b) ||
                    a.InfoCount != 1 || b.InfoCount != 1 || a.PdbCount != 1 || b.PdbCount != 1 ||
                    a.Size != (long)first.Size || b.Size != a.Size || b.Stamp != a.Stamp ||
                    a.Guid == Guid.Empty || a.Guid != b.Guid || a.Age <= 0 || b.Age != a.Age ||
                    !string.Equals(pdb, a.Pdb, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(pdb, b.Pdb, StringComparison.OrdinalIgnoreCase))
                { throw new DirectoryMismatch("image_build_marker"); }
                for (int i = 0; i < frames.Length; ++i)
                {
                    ulong address = stack.Addresses[i];
                    if (address < first.Base || address - first.Base >= first.Size) { continue; }
                    if (frames[i] != null) { throw new DirectoryMismatch("image_range_overlap"); }
                    uint rva = checked((uint)(address - first.Base));
                    frames[i] = new { leaf = first.Leaf, rva, guid = a.Guid, age = a.Age,
                        function = PublicName(pdb, a.Guid, a.Age, rva, directory, reader, symbols) };
                }
            }
            Console.WriteLine(new JavaScriptSerializer().Serialize(new { schema = "kn.traceevent_directory_stack.v1",
                qpc = selection, issuer, cpu = stack.Cpu, width = stack.Width, pid = stack.Pid, tid = stack.Tid,
                stack_payload_sha256 = stack.Sha256, frames }));
            return 0;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using Microsoft.Diagnostics.Symbols;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Etlx;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

internal static class ReadyStackEvidence
{
    private sealed class Stack
    {
        public ulong[] Addresses;
        public int Width, Cpu;
        public uint Pid, Tid;
        public string Sha256;
    }

    private static Stack ReadStack(StackWalkStackTraceData e, SHA256 hash)
    {
        byte[] bytes = e.EventData();
        if (bytes.Length <= 16 || (e.PointerSize != 4 && e.PointerSize != 8) || e.FrameCount <= 0 || e.FrameCount > 192
            || bytes.Length != 16 + e.PointerSize * e.FrameCount || BitConverter.ToInt64(bytes, 0) != e.EventTimeStampQPC)
        { throw new InvalidDataException("Invalid inline stack"); }
        var stack = new Stack { Addresses = new ulong[e.FrameCount], Width = e.PointerSize, Cpu = e.ProcessorNumber,
            Pid = BitConverter.ToUInt32(bytes, 8), Tid = BitConverter.ToUInt32(bytes, 12),
            Sha256 = BitConverter.ToString(hash.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant() };
        for (int i = 0; i < e.FrameCount; ++i) { stack.Addresses[i] = e.InstructionPointer(i); }
        return stack;
    }

    internal static int Records(string path, long tick, int issuer)
    {
        using (var source = new ETWTraceEventSource(path))
        using (var hash = SHA256.Create())
        {
            var records = new List<object>();
            int readyCount = 0;
            int? cpu = null;
#pragma warning disable 618
            source.Kernel.DispatcherReadyThread += e =>
            {
                if (e.TimeStampQPC == tick && e.AwakenedThreadID == issuer) { ++readyCount; cpu = e.ProcessorNumber; }
            };
            source.Kernel.StackWalkStack += e =>
            {
                if (e.EventTimeStampQPC != tick) { return; }
                if (records.Count == 16) { throw new InvalidDataException("Too many candidate stacks"); }
                var stack = ReadStack(e, hash);
                records.Add(new { qpc = e.TimeStampQPC.ToString(CultureInfo.InvariantCulture), cpu = stack.Cpu,
                    width = stack.Width, pid = stack.Pid, tid = stack.Tid, frames = e.FrameCount,
                    stack_payload_sha256 = stack.Sha256, stack_payload_bytes = e.EventDataLength });
            };
#pragma warning restore 618
            if (!source.Process() || source.EventsLost != 0 || readyCount != 1) { return 1; }
            Console.WriteLine(new JavaScriptSerializer().Serialize(new { schema = "kn.traceevent_ready_stack_records.v1", cpu, records }));
            return 0;
        }
    }

    private static string PublicName(TraceModuleFile image, uint rva, string directory, SymbolReader reader,
        Dictionary<string, NativeSymbolModule> symbols)
    {
        if (directory == null) { return null; }
        string leaf = Path.GetFileName(image.PdbName);
        if (!Regex.IsMatch(leaf ?? "", @"\A[A-Za-z0-9_.-]{1,120}\.pdb\z", RegexOptions.IgnoreCase))
        { throw new InvalidDataException("Invalid PDB leaf"); }
        string path = Path.Combine(directory, leaf, image.PdbSignature.ToString("N").ToUpperInvariant()
            + image.PdbAge.ToString("x", CultureInfo.InvariantCulture), leaf);
        NativeSymbolModule symbol;
        if (!symbols.TryGetValue(path, out symbol))
        {
            if (!File.Exists(path)) { throw new FileNotFoundException("Expected local PDB"); }
            symbol = reader.OpenNativeSymbolFile(path);
            if (symbol == null || symbol.PdbGuid != image.PdbSignature || symbol.PdbAge != image.PdbAge)
            { throw new InvalidDataException("PDB identity mismatch"); }
            symbols.Add(path, symbol);
        }
        uint start = 0;
        return symbol.FindNameForRva(rva, ref start);
    }

    internal static int MergeImageIds(string original, string destination)
    {
        string folder = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(destination)), ".kn-image-ids-" + Guid.NewGuid().ToString("N"));
        string temporary = Path.Combine(folder, "image-ids.etl");
        using (File.OpenRead(original))
        {
            if (File.Exists(destination)) { return 2; }
            Directory.CreateDirectory(folder);
            try
            {
                TraceEventSession.Merge(new[] { Path.GetFullPath(original) }, temporary, TraceEventMergeOptions.ImageIDsOnly);
                File.Move(temporary, destination);
            }
            finally { File.Delete(temporary); Directory.Delete(folder); }
        }
        return 0;
    }

    internal static int Run(string path, string selection, string directory, bool directoryImages = false)
    {
        using (File.OpenRead(path)) { return Compare(path, selection, directory, directoryImages); }
    }

    private static int Compare(string path, string selection, string directory, bool directoryImages)
    {
        var wanted = new HashSet<long>();
        foreach (string value in selection.Split(','))
        {
            long tick;
            if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out tick)
                || tick <= 0 || !wanted.Add(tick) || wanted.Count > 16) { return 2; }
        }
        var stacks = new Dictionary<long, Stack>();
        using (var source = new ETWTraceEventSource(path))
        using (var hash = SHA256.Create())
        {
            source.Kernel.StackWalkStack += e =>
            {
                long tick = e.EventTimeStampQPC;
                if (!wanted.Contains(tick)) { return; }
                stacks.Add(tick, ReadStack(e, hash));
            };
            if (!source.Process() || stacks.Count != wanted.Count) { return 1; }
        }

        string etlx = Path.Combine(Path.GetTempPath(), "kn-ready-" + Guid.NewGuid().ToString("N") + ".etlx");
        try
        {
            TraceLog.CreateFromEventTraceLogFile(path, etlx, new TraceLogOptions { ConversionLog = TextWriter.Null });
            using (var log = new TraceLog(etlx))
            using (var reader = new SymbolReader(TextWriter.Null, ""))
            {
                var symbols = new Dictionary<string, NativeSymbolModule>(StringComparer.OrdinalIgnoreCase);
                var json = new JavaScriptSerializer();
                var thread = new Guid("3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c");
                foreach (var e in log.Events)
                {
                    Stack stack;
                    if (e.TaskGuid != thread || (int)e.Opcode != 50) { continue; }
                    // Keep the original integer clock shared by both readers.
#pragma warning disable 618
                    long tick = e.TimeStampQPC;
#pragma warning restore 618
                    if (!stacks.TryGetValue(tick, out stack)) { continue; }
                    if (!wanted.Remove(tick) || e.ProcessorNumber != stack.Cpu)
                    { throw new InvalidDataException("Ambiguous ready event"); }
                    var frames = new List<object>();
                    for (var item = e.CallStack(); item != null; item = item.Caller)
                    {
                        var code = item.CodeAddress;
                        var image = code.ModuleFile;
                        ulong raw = stack.Addresses[frames.Count];
                        // ETLX can move a return PC back one byte to locate its calling instruction.
                        if (image == null || (code.Address != raw && (raw == 0 || code.Address != raw - 1)))
                        { throw new InvalidDataException("Raw and indexed stacks disagree"); }
                        uint rva = checked((uint)(raw - image.ImageBase));
                        string leaf = Path.GetFileName(image.Name);
                        string pdb = Path.GetFileName(image.PdbName);
                        bool known = (string.Equals(leaf, "ntoskrnl", StringComparison.OrdinalIgnoreCase) ||
                                      string.Equals(leaf, "ntoskrnl.exe", StringComparison.OrdinalIgnoreCase))
                                     && string.Equals(pdb, "ntkrnlmp.pdb", StringComparison.OrdinalIgnoreCase);
                        known |= string.Equals(leaf, "ntfs.sys", StringComparison.OrdinalIgnoreCase)
                                 && string.Equals(pdb, "ntfs.pdb", StringComparison.OrdinalIgnoreCase);
                        frames.Add(new { leaf, rva, guid = image.PdbSignature, age = image.PdbAge,
                            pdb_leaf = Path.GetFileName(image.PdbName),
                            function = (!directoryImages || known) ? PublicName(image, rva, directory, reader, symbols) : null });
                    }
                    if (frames.Count != stack.Addresses.Length) { throw new InvalidDataException("Frame count mismatch"); }
                    Console.WriteLine(json.Serialize(new { schema = "kn.traceevent_ready_stack.v1",
                        qpc = tick.ToString(CultureInfo.InvariantCulture), cpu = stack.Cpu,
                        width = stack.Width, pid = stack.Pid, tid = stack.Tid, stack_payload_sha256 = stack.Sha256, frames }));
                }
                return wanted.Count == 0 ? 0 : 1;
            }
        }
        finally { File.Delete(etlx); }
    }
}

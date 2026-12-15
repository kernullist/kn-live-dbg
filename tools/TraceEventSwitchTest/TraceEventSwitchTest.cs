using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Tracing;

internal static class TraceEventSwitchTest
{
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetStdHandle(int handle);

    [DllImport("kernel32.dll")]
    private static extern uint GetFileType(IntPtr handle);

    private static int Canary(string path, string provider)
    {
        Guid id;
        if (!Guid.TryParseExact(provider, "D", out id) || id == Guid.Empty || new FileInfo(path).Length > (4 << 20)) { return 2; }
        using (var source = new ETWTraceEventSource(path))
        using (var digest = System.Security.Cryptography.SHA256.Create())
        {
            var rows = new System.Collections.Generic.List<object>();
            var invalid = false;
            source.AllEvents += e =>
            {
                if (e.ProviderGuid != id || invalid) { return; }
                if (rows.Count >= 320 || (e.Version != 2 && e.Version != 3) ||
                    e.EventDataLength != (e.Version == 3 ? 192 : 48)) { invalid = true; return; }
                rows.Add(new {
                    event_id = (int)e.ID, pid = (uint)e.ProcessID, tid = (uint)e.ThreadID, cpu = e.ProcessorNumber,
#pragma warning disable 618
                    canary_raw_timestamp = e.TimeStampQPC.ToString(CultureInfo.InvariantCulture),
#pragma warning restore 618
                    marker_sha256 = BitConverter.ToString(digest.ComputeHash(e.EventData())).Replace("-", "").ToLowerInvariant()
                });
            };
            if (!source.Process() || invalid) { return 1; }
            Console.WriteLine(new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(rows));
            return 0;
        }
    }

    private static int Transfers(string path)
    {
        using (var source = new ETWTraceEventSource(path))
        using (var writer = new StreamWriter(Console.OpenStandardOutput()))
        {
            Action<TraceEvent, string, int> emit = (e, stream, bytes) =>
            {
                writer.WriteLine(string.Format(CultureInfo.InvariantCulture,
                    "{{\"stream\":\"{0}\",\"raw_timestamp\":\"{1}\",\"pid\":{2},\"transfer_bytes\":{3},\"opcode\":{4},\"version\":{5}}}",
#pragma warning disable 618
                    stream, e.TimeStampQPC, unchecked((uint)e.ProcessID), unchecked((uint)bytes), (int)e.Opcode, e.Version));
#pragma warning restore 618
            };
            source.Kernel.TcpIpSend += e => emit(e, "tcp", e.size);
            source.Kernel.TcpIpRecv += e => emit(e, "tcp", e.size);
            source.Kernel.UdpIpSend += e => emit(e, "udp", e.size);
            source.Kernel.UdpIpRecv += e => emit(e, "udp", e.size);
            source.Kernel.TcpIpSendIPV6 += e => emit(e, "tcp", e.size);
            source.Kernel.TcpIpRecvIPV6 += e => emit(e, "tcp", e.size);
            source.Kernel.UdpIpSendIPV6 += e => emit(e, "udp", e.size);
            source.Kernel.UdpIpRecvIPV6 += e => emit(e, "udp", e.size);
            return source.Process() ? 0 : 1;
        }
    }

    private static int Main(string[] args)
    {
        if (GetFileType(GetStdHandle(-11)) != 3) { return 2; }
        try
        {
            if (args.Length == 3 && args[1] == "--canary") { return Canary(args[0], args[2]); }
            if (args.Length == 2 && args[1] == "--transfer-rows") { return Transfers(args[0]); }
            if ((args.Length == 2 || args.Length == 3) && args[1] == "--kernel-build-rows")
            { return KernelBuildEvidence.Run(args[0], args.Length == 3 ? args[2] : null); }
            if (args.Length == 5 && (args[1] == "--notify-driver-records" || args[1] == "--notify-driver-terminals"))
            {
                int issuer;
                long begin, end;
                if (!int.TryParse(args[2], NumberStyles.None, CultureInfo.InvariantCulture, out issuer) ||
                    !long.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out begin) ||
                    !long.TryParse(args[4], NumberStyles.None, CultureInfo.InvariantCulture, out end)) { return 2; }
                return DirectoryDriverEvidence.Run(args[0], issuer, begin, end, args[1] == "--notify-driver-terminals");
            }
            if (args.Length == 3 && args[1] == "--merge-image-ids")
            { return ReadyStackEvidence.MergeImageIds(args[0], args[2]); }
            if ((args.Length == 3 || args.Length == 4) && args[1] == "--driver-metadata")
            { return DriverMetadataEvidence.Run(args[0], args[2], args.Length == 4 ? args[3] : null); }
            if (args.Length == 5 && args[1] == "--directory-ready-names")
            { return ReadyStackEvidence.DirectoryNames(args[0], args[2], args[3], args[4]); }
            if ((args.Length == 3 || args.Length == 4) && args[1] == "--ready-stack")
            { return ReadyStackEvidence.Run(args[0], args[2], args.Length == 4 ? args[3] : null); }
            if (args.Length == 3 && args[1] == "--ready-inline-frames")
            { return ReadyStackEvidence.Run(args[0], args[2], null, inlineOnly: true); }
            if (args.Length == 4 && (args[1] == "--ready-stack-records" || args[1] == "--directory-ready-stack-records"))
            {
                long tick;
                int issuer;
                if (!long.TryParse(args[2], NumberStyles.None, CultureInfo.InvariantCulture, out tick) || tick <= 0 ||
                    !int.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out issuer) || issuer <= 0) { return 2; }
                return ReadyStackEvidence.Records(args[0], tick, issuer, args[1] == "--directory-ready-stack-records");
            }
            if (args.Length == 3 && args[1] == "--file-names") { return FileNameEvidence.Run(args[0], args[2]); }
            if (args.Length == 3 && args[1] == "--file-lifetime") { return FileLifetimeEvidence.Run(args[0], args[2]); }
            if (args.Length == 3 && args[1] == "--manifest-notification") { return FileLifetimeEvidence.ManifestNotification(args[0], args[2]); }
            if (args.Length == 4 && args[1] == "--rename-threads")
            {
                int issuer, actor;
                if (!int.TryParse(args[2], out issuer) || !int.TryParse(args[3], out actor) || issuer <= 0 || actor <= 0) { return 2; }
                return FileLifetimeEvidence.RenameThreads(args[0], issuer, actor);
            }
            if (args.Length != 1) { return 2; }
            using (var source = new ETWTraceEventSource(args[0]))
            using (var writer = new StreamWriter(Console.OpenStandardOutput()))
            {
                source.Kernel.ThreadCSwitch += e =>
                {
                    if (e.Version < 2 || e.Version > 5) { return; }
                    if (e.EventDataLength != (e.Version == 5 ? 28 : 24)) { throw new InvalidDataException(); }
                    writer.WriteLine(string.Format(CultureInfo.InvariantCulture,
                        "{{\"raw_timestamp\":\"{0}\",\"cpu\":{1},\"version\":{2},\"new_thread_id\":{3},\"old_thread_id\":{4}," +
                        "\"old_state\":{5},\"old_wait_reason\":{6},\"new_priority\":{7},\"old_priority\":{8}," +
                        "\"old_wait_ideal_processor\":{9},\"new_wait_time\":{10}}}",
                        // Original event coordinates are integer QPC ticks. Milliseconds lose identity.
#pragma warning disable 618
                        e.TimeStampQPC, e.ProcessorNumber, e.Version, unchecked((uint)e.NewThreadID), unchecked((uint)e.OldThreadID),
#pragma warning restore 618
                        unchecked((sbyte)e.OldThreadState), unchecked((sbyte)e.OldThreadWaitReason),
                        unchecked((sbyte)e.NewThreadPriority), unchecked((sbyte)e.OldThreadPriority),
                        unchecked((sbyte)e.OldThreadWaitIdealProcessor), unchecked((uint)e.NewThreadWaitTime)));
                };
                if (!source.Process()) { return 1; }
            }
            return 0;
        }
        catch (ReadyStackEvidence.DirectoryMismatch e)
        {
            Console.Error.WriteLine(e.Message);
            return 1;
        }
        catch (Exception e)
        {
            Console.Error.WriteLine(e.GetType().Name);
            return 1;
        }
    }
}

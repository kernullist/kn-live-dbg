// Independent .NET Framework reader for a live I/O collector in the regression.
using System;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

class IoWaitStateOracle
{
    [DllImport("kernel32.dll")]
    static extern ulong GetTickCount64();

    [DllImport("kernel32.dll")]
    static extern SafeWaitHandle OpenThread(uint access, bool inherit, int threadId);

    [DllImport("kernel32.dll")]
    static extern uint GetProcessIdOfThread(SafeWaitHandle thread);

    [DllImport("kernel32.dll")]
    static extern uint WaitForSingleObject(SafeWaitHandle thread, uint timeout);

    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationThread(SafeWaitHandle thread, int informationClass, out uint value,
                                               uint size, out uint returned);

    static uint Pending(SafeWaitHandle thread)
    {
        uint value, returned;
        // ThreadIsIoPending in the Windows SDK. Keep the original ULONG from the independent reader.
        if (NtQueryInformationThread(thread, 16, out value, sizeof(uint), out returned) != 0 || returned != sizeof(uint))
            throw new InvalidOperationException("ThreadIsIoPending unavailable");
        return value;
    }

    static int Main(string[] args)
    {
        bool pending = args.Length == 3 && args[2] == "--pending-io";
        if (!pending && args.Length != 2) return 2;
        int pid = int.Parse(args[0]), tid = int.Parse(args[1]);
        using (Process process = Process.GetProcessById(pid))
        using (SafeWaitHandle handle = pending ? OpenThread(0x100040, false, tid) : null)
        {
            if (pending && (handle.IsInvalid || GetProcessIdOfThread(handle) != pid)) return 1;
            long processBirth = process.StartTime.ToUniversalTime().ToFileTimeUtc();
            for (int i = 0; i < 5; ++i)
            {
                ulong begin = GetTickCount64();
                if (pending && WaitForSingleObject(handle, 0) != 258) return 1;
                uint first = pending ? Pending(handle) : 0;
                process.Refresh();
                bool found = false;
                foreach (ProcessThread thread in process.Threads)
                {
                    using (thread)
                    {
                        if (thread.Id != tid) continue;
                        long threadBirth = thread.StartTime.ToUniversalTime().ToFileTimeUtc();
                        System.Diagnostics.ThreadState state = thread.ThreadState;
                        string reason = state == System.Diagnostics.ThreadState.Wait ? thread.WaitReason.ToString() : "None";
                        uint last = pending ? Pending(handle) : 0;
                        if (pending && WaitForSingleObject(handle, 0) != 258) return 1;
                        ulong end = GetTickCount64();
                        string format = "{{\"schema\":\"{8}\",\"pid\":{0},\"tid\":{1}," +
                            "\"process_created\":\"{2}\",\"thread_created\":\"{3}\",\"start_tick_ms\":\"{4}\",\"end_tick_ms\":\"{5}\"," +
                            "\"managed_thread_state\":{6},\"managed_wait_reason\":\"{7}\"" +
                            (pending ? ",\"nt_pending_before\":{9},\"nt_pending_after\":{10}" : "") + "}}";
                        Console.WriteLine(string.Format(CultureInfo.InvariantCulture, format, pid, tid, processBirth, threadBirth, begin, end,
                            (int)state, reason, pending ? "kn.io_thread_port_witness.v1" : "kn.io_thread_wait_witness.v1", first, last));
                        found = true;
                    }
                }
                if (!found) return 1;
                if (i < 4) Thread.Sleep(25);
            }
        }
        return 0;
    }
}

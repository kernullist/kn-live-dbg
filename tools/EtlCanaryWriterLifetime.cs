// Compiled by the trusted PowerShell supervisor. No PID or TID lookups.
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace KnLiveDbg
{
    public sealed class CanaryWriterLifetime : IDisposable
    {
        [DllImport("kernel32.dll")]
        private static extern bool DuplicateHandle(SafeProcessHandle source, IntPtr value, IntPtr current,
            out SafeWaitHandle copy, uint access, bool inherit, uint options);
        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")]
        private static extern uint GetProcessId(SafeWaitHandle process);
        [DllImport("kernel32.dll")]
        private static extern uint GetThreadId(SafeWaitHandle thread);
        [DllImport("kernel32.dll")]
        private static extern uint GetProcessIdOfThread(SafeWaitHandle thread);
        [DllImport("kernel32.dll")]
        private static extern uint WaitForSingleObject(SafeWaitHandle handle, uint timeout);
        [DllImport("kernel32.dll")]
        private static extern bool GetProcessTimes(SafeWaitHandle process, out long created, out long exited,
            out long kernel, out long user);
        [DllImport("kernel32.dll")]
        private static extern bool GetThreadTimes(SafeWaitHandle thread, out long created, out long exited,
            out long kernel, out long user);
        [DllImport("kernel32.dll")]
        private static extern bool GetExitCodeProcess(SafeWaitHandle process, out uint code);
        [DllImport("kernel32.dll")]
        private static extern bool GetExitCodeThread(SafeWaitHandle thread, out uint code);

        private SafeWaitHandle process, thread;
        private readonly byte[] session = new byte[16];
        public string SessionId => new Guid(session).ToString("D").ToUpperInvariant();
        public SafeWaitHandle ProcessHandle => process;
        public uint Pid { get; private set; }
        public uint Tid { get; private set; }
        public uint Owner { get; private set; }
        public long ProcessCreated { get; private set; }
        public long ThreadCreated { get; private set; }
        public long ProcessExited { get; private set; }
        public long ThreadExited { get; private set; }
        public long Ready { get; private set; }
        public long ExitObserved { get; private set; }

        private CanaryWriterLifetime() { }

        public static CanaryWriterLifetime Bind(Process observer)
        {
            var frame = new byte[48];
            var read = observer.StandardError.BaseStream.ReadExactlyAsync(frame).AsTask();
            if (!read.Wait(30000)) throw new IOException("Writer frame timeout");
            var pid = BitConverter.ToUInt32(frame, 4);
            var tid = BitConverter.ToUInt32(frame, 8);
            var child = BitConverter.ToInt64(frame, 16);
            var worker = BitConverter.ToInt64(frame, 24);
            if (BitConverter.ToUInt32(frame, 0) != 0x314c4e4b || BitConverter.ToUInt32(frame, 12) != 0 ||
                pid == 0 || pid == observer.Id || tid == 0 || child <= 0 || worker <= 0 || worker == child)
                throw new IOException("Invalid writer frame");
            var live = new CanaryWriterLifetime();
            try
            {
                Array.Copy(frame, 32, live.session, 0, 16);
                // Query limited information and synchronize on these two objects only.
                if (new Guid(live.session) == Guid.Empty ||
                    !DuplicateHandle(observer.SafeHandle, (IntPtr)child, GetCurrentProcess(),
                        out live.process, 0x101000, false, 0) ||
                    !DuplicateHandle(observer.SafeHandle, (IntPtr)worker, GetCurrentProcess(),
                        out live.thread, 0x100800, false, 0))
                    throw new IOException("Cannot retain writer handles");
                live.Pid = GetProcessId(live.process);
                live.Tid = GetThreadId(live.thread);
                live.Owner = GetProcessIdOfThread(live.thread);
                if (live.Pid != pid || live.Tid != tid || live.Owner != pid ||
                    !GetProcessTimes(live.process, out var pc, out _, out _, out _) ||
                    !GetThreadTimes(live.thread, out var tc, out _, out _, out _) || pc <= 0 || tc < pc)
                    throw new IOException("Writer identity mismatch");
                live.ProcessCreated = pc;
                live.ThreadCreated = tc;
                return live;
            }
            catch
            {
                live.Dispose();
                throw;
            }
        }

        public void Release(Stream pipe)
        {
            if (Ready != 0 || WaitForSingleObject(process, 0) != 258 || WaitForSingleObject(thread, 0) != 258)
                throw new IOException("Writer is no longer waiting");
            Ready = Stopwatch.GetTimestamp();
            pipe.Write(session, 0, session.Length);
            pipe.Flush();
        }

        public void Finish()
        {
            if (Ready <= 0 || ExitObserved != 0 || WaitForSingleObject(process, 0) != 0 ||
                WaitForSingleObject(thread, 0) != 0 ||
                !GetProcessTimes(process, out var pc, out var pe, out _, out _) ||
                !GetThreadTimes(thread, out var tc, out var te, out _, out _) ||
                pc != ProcessCreated || tc != ThreadCreated || te < tc || pe < te ||
                !GetExitCodeThread(thread, out var threadCode) || threadCode != 0 ||
                !GetExitCodeProcess(process, out var processCode) || processCode != 0)
                throw new IOException("Unconfirmed writer exit");
            ProcessExited = pe;
            ThreadExited = te;
            ExitObserved = Stopwatch.GetTimestamp();
        }

        public void Dispose()
        {
            thread?.Dispose();
            process?.Dispose();
        }
    }
}

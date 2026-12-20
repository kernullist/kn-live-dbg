// Standalone x64 control for the owned pressure fixture. No driver required.
#include "../user/KmonOwnedPriority.h"
#include <cstdio>

namespace
{
    struct Fake
    {
        static inline int Level, Writes, Reads, FailWrite, FailRead;
        static inline bool Normal;

        static void Reset()
        {
            Level = THREAD_PRIORITY_NORMAL;
            Writes = Reads = FailWrite = FailRead = 0;
            Normal = true;
        }

        static bool NormalProcess() { return Normal; }
        static int Read() { return ++Reads == FailRead ? THREAD_PRIORITY_ERROR_RETURN : Level; }
        static bool Set(int value)
        {
            if (++Writes == FailWrite) { return false; }
            Level = value;
            return true;
        }
    };

    bool Failures()
    {
        using Guard = KmonOwnedPriority<Fake>;
        Fake::Reset();
        {
            Guard level;
            Fake::Normal = false;
            if (level.Start(true) || level.Finish() || Fake::Writes) { return false; }
            Fake::Normal = true;
            Fake::Level = THREAD_PRIORITY_BELOW_NORMAL;
            if (level.Start(true) || Fake::Writes) { return false; }
        }
        Fake::Reset();
        {
            Guard level;
            Fake::FailWrite = 1;
            if (level.Start(true) || level.Finish()) { return false; }
        }
        if (Fake::Writes != 1 || Fake::Level != THREAD_PRIORITY_NORMAL) { return false; }
        for (int read = 1; read <= 4; ++read)
        {
            Fake::Reset();
            {
                Guard level;
                Fake::FailRead = read;
                if (level.Start(true) != (read > 2)) { return false; }
                if (read > 2 && level.Finish()) { return false; }
            }
            if (Fake::Level != THREAD_PRIORITY_NORMAL || Fake::Writes != (read == 1 ? 0 : read == 4 ? 3 : 2))
            { return false; }
        }
        Fake::Reset();
        {
            Guard level;
            Fake::FailWrite = 2;
            if (!level.Start(true) || level.Start(false) || level.Finish()) { return false; }
        }
        if (Fake::Level != THREAD_PRIORITY_NORMAL || Fake::Writes != 3) { return false; }
        Fake::Reset();
        Guard level;
        if (!level.Start(true)) { return false; }
        Fake::Normal = false;
        return !level.Finish() && Fake::Level == THREAD_PRIORITY_NORMAL;
    }

    bool Live(bool above)
    {
        const int expected = above ? THREAD_PRIORITY_ABOVE_NORMAL : THREAD_PRIORITY_NORMAL;
        KmonOwnedPriority<> level;
        if (!level.Start(above) || GetThreadPriority(GetCurrentThread()) != expected ||
            !level.Finish() || level.Finish() || level.Before != THREAD_PRIORITY_NORMAL ||
            level.Applied != expected || level.AtReturn != expected || level.Restored != THREAD_PRIORITY_NORMAL ||
            level.ApplyBegin > level.ApplyEnd || level.ApplyEnd > level.RestoreBegin ||
            level.RestoreBegin > level.RestoreEnd) { return false; }
        try
        {
            KmonOwnedPriority<> interrupted;
            if (!interrupted.Start(above)) { return false; }
            throw 1;
        }
        catch (int) {}
        return GetThreadPriority(GetCurrentThread()) == THREAD_PRIORITY_NORMAL;
    }
}

int main()
{
    if (!Failures()) { return 1; }
    if (!Live(false)) { return 2; }
    if (!Live(true)) { return 3; }
    std::puts("priority failure, retry, readback, return and unwind checks passed");
    return 0;
}

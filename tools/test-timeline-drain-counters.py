"""Compile the production timeline queue, drain and reader against a local memory transport."""

from pathlib import Path
import os
import subprocess
import tempfile


def section(text, start, end):
    if text.count(start) != 1:
        raise ValueError(f"expected one {start}")
    i = text.index(start)
    return text[i:text.index(end, i + len(start))] + "\n"


def function(text, start):
    return section(text, start, "\n}\n") + "}\n"


def main():
    root = Path(__file__).resolve().parents[1]
    driver = (root / "driver/Driver.cpp").read_text(encoding="utf-8-sig")
    client = (root / "user/DeviceClient.cpp").read_text(encoding="utf-8-sig")
    decoder = (root / "user/TimelineImageReference.h").read_text(encoding="utf-8-sig")
    with tempfile.TemporaryDirectory(prefix="kn-drain-") as tmp:
        folder = Path(tmp)
        fragments = {
            "state.inl": section(driver, "static KSPIN_LOCK g_KnDbgTimelineLock;", "// Iotrace:"),
            "queue.inl": "".join(function(driver, name) for name in ("static bool KnDbgCheckInputHeader(",
                          "static void KnDbgReleaseImageFile(", "static void KnDbgTimelinePushEvent(",
                          "static void KnDbgTimelineClearLocked(")),
            "drain.inl": function(driver, "static NTSTATUS KnDbgHandleTimelineDrain("),
            "reader.inl": function(decoder, "inline bool DecodeTimelineDrainEvent(") +
                          function(client, "bool DeviceClient::DrainTimelineEvents(").replace(
                              "DeviceClient::", "MemoryReader::", 1),
        }
        for name, source in fragments.items():
            (folder / name).write_text(source, encoding="utf-8")
        binary = folder / "test.exe"
        flags = ["/nologo", "/std:c++17", "/W4", "/WX", "/O2", "/EHsc", "/utf-8",
                 "/DUNICODE", "/D_UNICODE", "/DNOMINMAX", "/DWIN32_LEAN_AND_MEAN"]
        env = os.environ.copy()
        for key in ("CL", "_CL_", "LINK", "_LINK_"):
            env.pop(key, None)
        subprocess.run(["cl.exe", *flags, f"/I{folder}", f"/I{root / 'shared'}", f"/Fe{binary}",
                        root / "tools/timeline-drain-counters-fixture.cpp"], cwd=folder,
                       env=env, check=True, timeout=180)
        subprocess.run([binary], cwd=folder, check=True, timeout=60)


if __name__ == "__main__":
    main()

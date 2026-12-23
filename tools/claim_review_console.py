"""Verify the current question in a private Windows console before timing an answer."""
import ctypes as ct
from ctypes import wintypes as wt
import msvcrt
import os
import sys

from owned_module_benchmark import check


ENABLE_LINE_INPUT = 0x0002
KEY_EVENT = 0x0001


class Coord(ct.Structure):
    _fields_ = [("x", wt.SHORT), ("y", wt.SHORT)]


class Info(ct.Structure):
    _fields_ = [("size", Coord), ("cursor", Coord), ("attributes", wt.WORD),
                ("left", wt.SHORT), ("top", wt.SHORT), ("right", wt.SHORT),
                ("bottom", wt.SHORT), ("maximum", Coord)]


class InputRecord(ct.Structure):
    # INPUT_RECORD starts with the type and a DWORD-aligned 16-byte union.
    _fields_ = [("kind", wt.WORD), ("down", wt.BOOL), ("rest", ct.c_byte * 12)]


def require(ok):
    if not ok:
        raise ct.WinError(ct.get_last_error())


class Console:
    def __init__(self, stack):
        self.kernel = ct.WinDLL("kernel32", use_last_error=True)
        self.input = wt.HANDLE(msvcrt.get_osfhandle(sys.stdin.fileno()))
        # stderr can be write-only. Read back the active buffer, not a file.
        fd = os.open("CONOUT$", os.O_RDONLY | os.O_BINARY)
        stack.callback(os.close, fd)
        self.output = wt.HANDLE(msvcrt.get_osfhandle(fd))

    def info(self):
        info = Info()
        require(self.kernel.GetConsoleScreenBufferInfo(self.output, ct.byref(info)))
        return info

    def check_pending_input(self):
        mode = wt.DWORD()
        require(self.kernel.GetConsoleMode(self.input, ct.byref(mode)))
        check(mode.value & ENABLE_LINE_INPUT, "line input required")
        # Inspect only the event types and key direction. Do not drain the queue.
        count = wt.DWORD()
        require(self.kernel.GetNumberOfConsoleInputEvents(self.input, ct.byref(count)))
        if count.value:
            check(count.value <= 1024, "busy console")
            records = (InputRecord * count.value)()
            got = wt.DWORD()
            require(self.kernel.PeekConsoleInputW(self.input, records, count.value, ct.byref(got)))
            check(got.value == count.value and not any(r.kind == KEY_EVENT and r.down for r in records),
                  "input before presentation")

    def present(self, text, show):
        before = self.info()
        width = before.right + 1
        check(before.left == 0 and 20 <= width <= before.size.x, "invalid console width")
        # Leave the last column free so wrap-at-EOL settings cannot add a row.
        step = width - 1
        lines = [line[i:i+step] for line in text.decode("ascii").split("\n")
                 for i in range(0, max(1, len(line)), step)]
        check(len(lines) <= before.bottom - before.top + 1, "question does not fit the console")
        show(("\r\n" + "\r\n".join(lines)).encode("ascii"))
        after = self.info()
        top = after.cursor.y - len(lines) + 1
        check(after.left == 0 and after.right == before.right and after.size.x == before.size.x
              and after.top <= top and after.cursor.y <= after.bottom
              and after.cursor.x == len(lines[-1]), "console layout changed")
        chars = ct.create_unicode_buffer(width)
        read = wt.DWORD()
        for y, line in enumerate(lines, top):
            require(self.kernel.ReadConsoleOutputCharacterW(self.output, chars, width, Coord(0, y), ct.byref(read)))
            check(read.value == width and chars[:] == line.ljust(width), "console differs from question")
        final = self.info()
        check(bytes(after) == bytes(final), "console changed during readback")
        self.check_pending_input()

    def answer(self, limit=9):
        # No buffered Python reader or read-ahead across question boundaries.
        chars = ct.create_unicode_buffer(limit)
        read = wt.DWORD()
        require(self.kernel.ReadConsoleW(self.input, chars, len(chars), ct.byref(read), None))
        return chars[:read.value].encode("utf-8", "surrogatepass")

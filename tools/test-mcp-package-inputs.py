"""Exercise the package reader on inert data. Never start an extracted executable."""

import hashlib
import json
from pathlib import Path
import runpy
import stat
import tempfile
import zipfile


P = runpy.run_path(str(Path(__file__).with_name("test-mcp-package-upgrade.py")))
NAME = P["MANIFEST"]
EXE = P["EXE"]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pack(path, files, *, change=None, product="KnLiveDbg", extra=None, duplicate=False):
    records = [dict(name=name, size=len(value), sha256=digest(value)) for name, value in files.items()]
    if change:
        change(records)
    doc = json.dumps(dict(name=product, version="1.2.3", platform="x64", configuration="Release", files=records))
    if duplicate:
        doc = '{"\\u006eame":"KnLiveDbg",' + doc[1:]
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
        if extra:
            z.writestr(extra, b"unused")
        z.writestr(NAME, doc)
    return digest(path.read_bytes())


def reject(action, message):
    try:
        action()
    except ValueError as error:
        assert str(error) == message, str(error)
    else:
        raise AssertionError(message)


def main():
    if not __debug__:
        raise SystemExit("enable assertions")
    with tempfile.TemporaryDirectory(prefix="kn-mcp-package-") as tmp:
        root = Path(tmp).resolve()
        files = {name: b"inert" for name in (EXE, *P["TOOLS"], "dbgeng.dll", "docs/RELEASE_NOTES_1.2.3.md")}
        z, dest = root / "basic.zip", root / "basic"
        pin = pack(z, files)
        reject(lambda: P["unpack"](z, "f" * 64, dest), "archive size or SHA-256 mismatch")
        reject(lambda: P["unpack"](z, pin, dest, True), "wrong package type")
        assert not dest.exists()
        hashes = P["unpack"](z, pin, dest)
        assert set(hashes) == set(files) | {NAME}
        P["verify_tree"](dest, hashes)
        (dest / EXE).write_bytes(b"other")
        reject(lambda: P["verify_tree"](dest, hashes), "installed contents differ from the selected package")

        link = zipfile.ZipInfo("link")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        cases = [
            ("unsafe package path", dict(extra="../escaped")),
            ("unsafe package path", dict(extra="relative/../escaped")),
            ("unsafe package path", dict(extra="relative:stream")),
            ("unsafe package path", dict(extra="NUL.txt")),
            ("unsafe package path", dict(extra="/escaped")),
            ("unsafe package path", dict(extra="name.")),
            ("nonregular ZIP member", dict(extra=link)),
            ("large or duplicate member", dict(extra=EXE.upper())),
            ("file and directory collision", dict(extra="TOOLS")),
            ("file and directory collision", dict(extra=EXE.lower() + "/child")),
            ("duplicate manifest field", dict(duplicate=True)),
            ("inconsistent file record", dict(change=lambda rows: rows.append(rows[0]))),
            ("inconsistent file record", dict(change=lambda rows: rows[0].update(size=True))),
            ("inconsistent file record", dict(change=lambda rows: rows[0].update(size=6))),
            ("member digest mismatch", dict(change=lambda rows: rows[0].update(sha256="1" * 64))),
            ("unlisted package member", dict(extra="unlisted")),
            ("unlisted package member", dict(change=lambda rows: rows.pop())),
            ("wrong package type", dict(product=P["FIXTURE"])),
        ]
        for i, (reason, options) in enumerate(cases):
            archive, target = root / f"{i}.zip", root / str(i)
            key = pack(archive, files, **options)
            reject(lambda: P["unpack"](archive, key, target), reason)
            assert not (root / "escaped").exists()
        print("Accepted inert release layout, rejected wrong digest, wrong mode, altered tree and", len(cases),
              "invalid archive or manifest cases")
    assert not root.exists()


if __name__ == "__main__":
    main()

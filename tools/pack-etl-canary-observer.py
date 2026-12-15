"""Build the private ETW observer from an approved checkout without ambient project modules."""
import argparse
import io
import os
from pathlib import Path
import sys
import zipfile

from owned_module_benchmark import encoded, publish_new, sha
from saved_etl_comparison import local_path, outputs_safe, write_result


ROOT = Path(__file__).resolve().parent
FILES = ("record-etl-canary.py", "etl_reader_process.py", "saved_etl_comparison.py", "owned_module_benchmark.py")


def package():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in FILES:
            path = ROOT / name
            if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 1 << 20:
                raise ValueError("invalid observer source")
            data = path.read_bytes()
            compile(data, name, "exec")
            entry = zipfile.ZipInfo("__main__.py" if name == FILES[0] else name)
            entry.create_system = 0
            archive.writestr(entry, data)
    return stream.getvalue()


def main():
    if not outputs_safe([*sys.argv[1:], *(str(ROOT / name) for name in FILES)]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--output", required=True, help="New .pyz file in a trusted build directory")
    args = parser.parse_args()
    try:
        target = local_path(args.output)
        if target.suffix.lower() != ".pyz" or os.path.lexists(target):
            return 2
        data = package()
        pin = publish_new(target, lambda stream: stream.write(data))
        if pin != sha(data) or target.read_bytes() != data:
            return 1
        return write_result(encoded(dict(observer_package_sha256=pin)))
    except (OSError, ValueError, SyntaxError):
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Private, receipt-bound scratch copies used by the offline KMON archive reader."""
from contextlib import ExitStack, contextmanager
import ctypes
from ctypes import wintypes
import hashlib
import os
import re
import uuid

from owned_module_benchmark import check
from windows_private_archive import discard_private_copy, private_archive_stream, set_file_info


PREFIX = ".knquery-replay-"
OWNER = "owner.knquerywork"


def copy_paths(work, reference):
    bundle = work / "observation.kncase"
    paths = dict(source=work / "image.json", recipe=work / "image" / "recipe.knverify", bundle=bundle,
                 mapping=work / (bundle.name + ".knmapping"), allocation=work / (bundle.name + ".knallocation"))
    if reference is not None:
        paths["reference"] = work / "image" / (reference + ".knblob")
    return paths


def owner_record(work, comparison_pin):
    identity = work.stat(follow_symlinks=False)
    check(identity.st_ino, "private replay directory identity unavailable")
    binding = f"{work.name}|{identity.st_dev}|{identity.st_ino}|{comparison_pin}".encode("ascii")
    return b"KNKQWRK1" + hashlib.sha256(binding).digest()


def names(path):
    result = set()
    with os.scandir(path) as entries:
        for entry in entries:
            check(len(result) < 8, "unexpected entries in the replay workspace")
            result.add(entry.name)
    return result


def sink_inputs(files, work):
    if not re.fullmatch(re.escape(PREFIX) + "[0-9a-f]{32}", work.name):
        return []
    with ExitStack() as stack:
        try:
            files.parents(stack, work.parent, set())
            stack.enter_context(files.hold(work, directory=True))
        except FileNotFoundError:
            return []
        entries = names(work)
        paths = [str(work / name) for name in entries]
        if "image" in entries:
            stack.enter_context(files.hold(work / "image", directory=True))
            paths.extend(str(work / "image" / name) for name in names(work / "image"))
        return paths


@contextmanager
def removable_directory(files, path):
    # DELETE access conflicts with the live reader's directory lease. The handle pins the name until disposition.
    handle = files.create(str(path), 0x10081, 3, None, 3, 0x02200000, None)
    if handle == ctypes.c_void_p(-1).value:
        error = ctypes.get_last_error()
        if error in (32, 33):
            raise ValueError("replay workspace is still in use")
        raise ctypes.WinError(error)
    try:
        tag = (wintypes.DWORD * 2)()
        check(files.info(handle, 9, tag, ctypes.sizeof(tag)) and tag[0] & 0x10 and
              not tag[0] & (0x400 | 0x1000 | 0x40000 | 0x400000), "unexpected replay directory attributes")
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        find = kernel.FindFirstStreamW
        find.argtypes, find.restype = (wintypes.LPCWSTR, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD), wintypes.HANDLE
        record = ctypes.create_string_buffer(1024)
        stream = find(str(path), 0, record, 0)
        if stream != ctypes.c_void_p(-1).value:
            kernel.FindClose.argtypes = (wintypes.HANDLE,)
            kernel.FindClose(stream)
            raise ValueError("replay directory has an alternate data stream")
        check(ctypes.get_last_error() == 38, "could not verify the replay directory streams")
        yield handle
    finally:
        files.close(handle)


def discard_workspace(files, store, work, protection, blobs, reference):
    check(work.parent == store and re.fullmatch(re.escape(PREFIX) + "[0-9a-f]{32}", work.name),
          "select one replay directory directly inside the private workspace")
    expected = {path: blobs[role] for role, path in copy_paths(work, reference).items() if blobs[role] is not None}
    count = removed_bytes = 0
    with removable_directory(files, work) as root:
        with private_archive_stream(files, work / OWNER, protection) as owner:
            token = owner_record(work, hashlib.sha256(blobs["comparison"]).hexdigest())
            check(owner.read(len(token) + 1) == token, "scratch ownership record differs")
            root_names = names(work)
            check(root_names <= {OWNER, "image", *(p.name for p in expected if p.parent == work)},
                  "unexpected file in the replay directory")
            present = {work / name for name in root_names if name not in ("image", OWNER)}
            with ExitStack() as directories:
                image_dir = work / "image"
                image = None
                if "image" in root_names:
                    image = directories.enter_context(removable_directory(files, image_dir))
                    image_names = names(image_dir)
                    check(image_names <= {p.name for p in expected if p.parent == image_dir}, "unexpected file in the replay image directory")
                    present.update(image_dir / name for name in image_names)
                with ExitStack() as leases:
                    copies = []
                    for path in sorted(present):
                        copy = leases.enter_context(private_archive_stream(files, path, protection))
                        size = os.fstat(copy.fileno()).st_size
                        original = expected[path]
                        check(size <= len(original) and copy.read(size) == memoryview(original)[:size],
                              "private copy differs from the archived member")
                        copies.append(copy)
                        removed_bytes += size
                    # Every candidate is a verified, single-link unnamed stream, still open exclusively.
                    for copy in copies:
                        discard_private_copy(copy)
                    count = len(copies)
                if image is not None:
                    set_file_info(image, 4, ctypes.c_ubyte(1))
            check(names(work) == {OWNER}, "unexpected file after clearing replay copies")
            discard_private_copy(owner)
        set_file_info(root, 4, ctypes.c_ubyte(1))
    return dict(removed_copy_files=count, removed_copy_bytes=str(removed_bytes))


@contextmanager
def private_workspace(files, store, protection, blobs, reference):
    work = store / (PREFIX + uuid.uuid4().hex)
    work.mkdir()
    created = work.stat(follow_symlinks=False)
    registered = False
    try:
        with files.hold(work, directory=True), private_archive_stream(files, work / OWNER, protection, create=True) as owner:
            try:
                check(os.path.samestat(created, work.stat(follow_symlinks=False)), "private replay directory identity changed")
                token = owner_record(work, hashlib.sha256(blobs["comparison"]).hexdigest())
                check(owner.write(token) == len(token), "incomplete workspace ownership record")
                owner.flush()
                os.fsync(owner.fileno())
                registered = True
            except BaseException:
                discard_private_copy(owner)
                raise
            yield work
    finally:
        if registered:
            discard_workspace(files, store, work, protection, blobs, reference)
        else:
            # No evidence copies are created before registration. Remove only an empty, ordinary directory.
            with removable_directory(files, work) as root:
                check(os.path.samestat(created, work.stat(follow_symlinks=False)), "private replay directory identity changed")
                if not names(work):
                    set_file_info(root, 4, ctypes.c_ubyte(1))

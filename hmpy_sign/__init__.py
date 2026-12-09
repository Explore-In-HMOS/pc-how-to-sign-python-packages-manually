"""hmpy-sign: sign native Python libraries so HarmonyOS PC can load them.

HarmonyOS PC only loads ELF files (.so libraries, executables) that carry a
code signature. Wheels from PyPI are not signed, so importing a package such
as numpy fails with "Error loading shared library ...: Permission denied".

This tool finds unsigned ELF files in a Python environment and adds a
self-signature to them. It works with any pip version and any Python.
"""

__version__ = "0.2.0"

import os
import sys
import sysconfig

from . import selfsign

ELF_MAGIC = b"\x7fELF"


def default_dirs():
    """site-packages and scripts (bin/) folders of the running Python.

    bin/ matters because some wheels (ruff, uv, ninja, cmake, ...) install an
    ELF executable there instead of a .so library.
    """
    paths = sysconfig.get_paths()
    dirs = []
    for key in ("purelib", "platlib", "scripts"):
        p = paths.get(key)
        if p and os.path.isdir(p) and p not in dirs:
            dirs.append(p)
    return dirs


def is_elf(path):
    try:
        with open(path, "rb") as f:
            return f.read(4) == ELF_MAGIC
    except OSError:
        return False


def _inside(path, roots):
    return any(path == r or path.startswith(r + os.sep) for r in roots)


def find_elf_files(dirs):
    """Yield the real path of every ELF file under dirs, once each.

    Symlinks that lead outside the scanned folders are ignored. In a venv,
    bin/python points to the base interpreter, which this tool must not touch.
    """
    roots = [os.path.realpath(d) for d in dirs]
    seen = set()
    for top in dirs:
        if os.path.isfile(top):
            candidates = [top]
        else:
            candidates = (
                os.path.join(root, name)
                for root, _dirs, files in os.walk(top)
                for name in files
            )
        for path in candidates:
            if os.path.islink(path) and not os.path.exists(path):
                continue
            real = os.path.realpath(path)
            if real in seen or not _inside(real, roots):
                continue
            seen.add(real)
            if is_elf(real):
                yield real


def status(path):
    """Return ("signed" | "unsigned" | "invalid" | "skip", reason)."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        return "skip", str(e)
    try:
        selfsign.parse_elf_header(data)
    except ValueError as e:
        return "skip", f"not a 64-bit ELF ({e})"
    if not selfsign.has_codesign_section(data):
        return "unsigned", None
    ok, reason = selfsign.check_selfsign(data)
    if ok:
        return "signed", None
    # A .codesign section that is not a valid self-signature may still be a
    # real (vendor) signature, e.g. on system libraries. Report, don't touch.
    return "invalid", reason


def sign(path, force=False):
    selfsign.sign_file_atomic(path, force)

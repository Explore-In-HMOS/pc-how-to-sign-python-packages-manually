"""Command line: python -m hmpy_sign [options] [PATH ...]"""

import argparse
import os
import sys

from . import __version__, default_dirs, find_elf_files, sign, status


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="hmpy-sign",
        description=(
            "Sign native libraries (.so) in a Python environment so HarmonyOS PC "
            "can load them. Without PATH, the site-packages of this Python is used."
        ),
    )
    p.add_argument("paths", nargs="*", metavar="PATH",
                   help="folders or files to scan (default: this Python's site-packages)")
    p.add_argument("--check", action="store_true",
                   help="only report, don't change any file (exit code 1 if something is unsigned)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="list every file, not only the ones that change")
    p.add_argument("--version", action="version", version=f"hmpy-sign {__version__}")
    args = p.parse_args(argv)

    dirs = args.paths or default_dirs()
    if not dirs:
        print("No site-packages folder found.", file=sys.stderr)
        return 2
    for d in dirs:
        if not os.path.exists(d):
            print(f"Not found: {d}", file=sys.stderr)
            return 2

    print("Scanning:")
    for d in dirs:
        print(f"  {d}")

    counts = {"signed": 0, "unsigned": 0, "invalid": 0, "skip": 0, "newly signed": 0, "failed": 0}
    for path in find_elf_files(dirs):
        state, reason = status(path)
        if state == "unsigned" and not args.check:
            try:
                sign(path)
                state = "newly signed"
            except Exception as e:  # keep going, report at the end
                state, reason = "failed", str(e)
        counts[state] += 1
        if args.verbose or state in ("unsigned", "newly signed", "failed", "invalid"):
            label = {"newly signed": "SIGNED", "unsigned": "UNSIGNED", "failed": "FAILED",
                     "invalid": "OTHER-SIGNATURE", "signed": "ok", "skip": "skip"}[state]
            print(f"  {label:15} {path}" + (f"  ({reason})" if reason else ""))

    print()
    total = sum(counts.values())
    if args.check:
        print(f"{total} ELF files: {counts['signed']} signed, {counts['unsigned']} unsigned, "
              f"{counts['invalid']} with another signature, {counts['skip']} skipped.")
        if counts["unsigned"]:
            print("Run without --check to sign them.")
            return 1
        return 0
    print(f"{total} ELF files: {counts['newly signed']} signed now, {counts['signed']} already signed, "
          f"{counts['invalid']} with another signature, {counts['skip']} skipped, {counts['failed']} failed.")
    return 1 if counts["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())

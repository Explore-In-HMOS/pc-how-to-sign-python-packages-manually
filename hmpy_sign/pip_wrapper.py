import subprocess
import sys

from . import default_dirs, find_elf_files, sign, status

SIGN_AFTER = {"install"}


def sign_quietly():
    """Sign unsigned ELF files in site-packages. Return (signed, failed)."""
    signed = failed = 0
    for path in find_elf_files(default_dirs()):
        state, _reason = status(path)
        if state != "unsigned":
            continue
        try:
            sign(path)
            signed += 1
        except Exception as e:
            failed += 1
            print(f"hmpy-pip: could not sign {path}: {e}", file=sys.stderr)
    return signed, failed


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    rc = subprocess.call([sys.executable, "-m", "pip", *args])
    if args and args[0] in SIGN_AFTER:
        signed, failed = sign_quietly()
        if signed or failed:
            print(f"hmpy-pip: signed {signed} native file{'s' if signed != 1 else ''}"
                  + (f", {failed} failed" if failed else "")
                  + " so HarmonyOS can load them.")
        if failed and rc == 0:
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())

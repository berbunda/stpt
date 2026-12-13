"""Compare two STPT builds, sign a checked manifest, or verify a release."""

import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def manifest(directory, version):
    deb = version.replace("-", "+build")
    names = ("stpt", "stpt.exe", f"stpt_{deb}-1_amd64.deb")
    lines = []
    for name in names:
        path = directory / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"expected a nonempty regular file: {path}")
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        lines.append(f"{digest}  {name}\n")
    return "".join(lines).encode("ascii")


def release(action, version, directory, other):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+-[0-9]+", version):
        raise ValueError("expected version x.y.z-b")
    data = manifest(directory, version)
    sums = directory / "SHA256SUMS"
    signature = directory / "SHA256SUMS.sig"
    if action == "compare":
        if directory.samefile(other) or data != manifest(other, version):
            raise ValueError("expected matching artifacts from two separate builds")
        with sums.open("xb") as output:
            output.write(data)
        return

    if sums.read_bytes() != data:
        raise ValueError("SHA256SUMS does not match the requested release")
    # Sign or verify the exact bytes just checked, even if SHA256SUMS changes.
    with tempfile.TemporaryDirectory() as tmp:
        checked = Path(tmp) / "manifest"
        checked.write_bytes(data)
        cmd = ["openssl", "pkeyutl", "-rawin", "-inkey", str(other), "-in", str(checked)]
        if action == "sign":
            result = subprocess.run(cmd + ["-sign"], stdout=subprocess.PIPE, check=True)
            with signature.open("xb") as output:
                output.write(result.stdout)
        else:
            subprocess.run(cmd + ["-verify", "-pubin", "-sigfile", str(signature)], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action, arg in [("compare", "second_build"), ("sign", "private_key"),
                        ("verify", "trusted_public_key")]:
        cmd = commands.add_parser(action)
        cmd.add_argument("version")
        cmd.add_argument("directory", type=Path)
        cmd.add_argument("other", metavar=arg, type=Path)
    args = parser.parse_args()
    try:
        release(args.action, args.version, args.directory, args.other)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"release: {error}")
    print(f"{args.action} OK: STPT {args.version}")


if __name__ == "__main__":
    main()

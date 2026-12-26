"""RL012: reconstruct the vendored crates offline. Requires Python 3.11+ and Git."""

import argparse
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
OMIT = {
    "quinn": {".cargo_vcs_info.json", "Cargo.lock"},
    "rustls": {".cargo_vcs_info.json", "Cargo.lock", ".clippy.toml"},
}


def inputs(root):
    packages = tomllib.loads((root / "Cargo.lock").read_text("utf-8"))["package"]
    tags = {}
    for name in OMIT:
        versions = [p["version"] for p in packages if p["name"] == name and "source" not in p]
        if len(versions) != 1 or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", versions[0]):
            raise ValueError(f"Cargo.lock: expected one local {name} version")
        tags[name] = f"{name}-{versions[0]}"

    pins = {}
    manifest = root / "patches/SHA256SUMS"
    for n, line in enumerate(manifest.read_text("utf-8").splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (\S+)", line)
        if not match or match[2] in pins:
            raise ValueError(f"{manifest}:{n}: invalid or duplicate entry: {line}")
        pins[match[2]] = match[1]
    required = {tag + ext for tag in tags.values() for ext in (".crate", ".patch")}
    if pins.keys() != required:
        raise ValueError(f"{manifest}: missing or unexpected entries: {sorted(pins.keys() ^ required)}")
    return tags, pins


def archive_path(directory, filename):
    if directory is not None:
        return directory / filename
    cargo = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    matches = list((cargo / "registry/cache").glob(f"index.crates.io-*/{filename}"))
    if len(matches) != 1:
        raise ValueError(f"{filename}: found {len(matches)} cached copies, specify --archives DIR")
    return matches[0]


def checked(path, pins):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != pins[path.name]:
        raise ValueError(f"{path}: SHA-256 mismatch")
    return data


def reconstruct(dest, name, tag, archive, patch):
    dest.mkdir()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as crate:
        for member in crate:
            prefix, *parts = member.name.split("/")
            if (not member.isfile() or prefix != tag or not parts
                    or any(p in ("", ".", "..", ".git") or "\\" in p or ":" in p for p in parts)):
                raise ValueError(f"{tag}: unexpected archive member {member.name}")
            if "/".join(parts) in OMIT[name]:
                continue
            path = dest.joinpath(*parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as out:
                out.write(crate.extractfile(member).read())

    # Never let git apply discover a parent checkout, even with TMPDIR inside it.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CEILING_DIRECTORIES"] = str(dest.parent)
    result = subprocess.run(
        ["git", "-c", "core.autocrlf=false", "apply", "-p1", "--whitespace=nowarn", "-"],
        cwd=dest, env=env, input=patch, capture_output=True,
    )
    if result.returncode:
        raise ValueError(f"{tag}.patch: {result.stderr.decode(errors='replace').strip()}")


def files(path, prefix="vendor"):
    info = path.lstat()
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"{prefix}: unexpected reparse point")
    if stat.S_ISDIR(info.st_mode):
        for child in path.iterdir():
            yield from files(child, f"{prefix}/{child.name}")
    elif stat.S_ISREG(info.st_mode):
        yield prefix, path.read_bytes()
    else:
        raise ValueError(f"{prefix}: expected regular file or directory")


def verify(root, archives):
    tags, pins = inputs(root)
    with tempfile.TemporaryDirectory(prefix="stpt-rl012-") as tmp:
        for name, tag in tags.items():
            archive = checked(archive_path(archives, tag + ".crate"), pins)
            patch = checked(root / "patches" / (tag + ".patch"), pins)
            reconstruct(Path(tmp) / name, name, tag, archive, patch)
        expected = dict(files(Path(tmp)))

    actual = dict(files(root / "vendor"))
    listing = subprocess.check_output(["git", "ls-files", "-z", "--", "vendor/"], cwd=root)
    tracked = set(listing.decode("utf-8").split("\0")) - {""}
    errors = []
    for path in sorted(expected.keys() | actual.keys() | tracked):
        if path not in expected:
            errors.append(f"extra: {path}")
        elif path not in actual:
            errors.append(f"missing: {path}")
        elif path not in tracked:
            errors.append(f"untracked: {path}")
        elif actual[path].replace(b"\r\n", b"\n") != expected[path]:
            errors.append(f"changed: {path}")
    if errors:
        raise ValueError("\n".join(errors))
    print(f"OK: {', '.join(tags.values())}, {len(expected)} files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, help="directory containing both .crate files")
    try:
        verify(ROOT, parser.parse_args().archives)
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as error:
        sys.exit(f"verify_vendor: {error}")

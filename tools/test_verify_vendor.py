"""Exercise the release check in a disposable Git checkout."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from verify_vendor import ROOT, archive_path, files, inputs


def snapshot(root):
    return {
        "Cargo.lock": (root / "Cargo.lock").read_bytes(),
        **dict(files(root / "vendor")),
        **dict(files(root / "patches", "patches")),
    }


def exercise(root, archives):
    tags, _ = inputs(ROOT)
    for subdir in ("vendor", "patches"):
        shutil.copytree(ROOT / subdir, root / subdir)
    shutil.copyfile(ROOT / "Cargo.lock", root / "Cargo.lock")
    (root / "tools").mkdir()
    shutil.copyfile(ROOT / "tools/verify_vendor.py", root / "tools/verify_vendor.py")
    cache = root / "archive cache"
    cache.mkdir()
    for tag in tags.values():
        shutil.copyfile(archive_path(archives, tag + ".crate"), cache / (tag + ".crate"))

    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    # Also exercise a temporary directory underneath an existing Git checkout.
    env.update(TMPDIR=str(root), TEMP=str(root), TMP=str(root))
    subprocess.run(["git", "init", "-q"], cwd=root, env=env, check=True)
    subprocess.run(["git", "-c", "core.autocrlf=false", "add", "vendor"],
                   cwd=root, env=env, check=True)

    def run(label, expected_error=None):
        before = snapshot(root)
        result = subprocess.run(
            [sys.executable, "tools/verify_vendor.py", "--archives", str(cache)],
            cwd=root, env=env, capture_output=True, text=True,
        )
        if snapshot(root) != before:
            raise RuntimeError(f"{label}: verifier modified its inputs")
        if expected_error is None:
            passed = result.returncode == 0 and result.stdout.startswith("OK:")
        else:
            passed = result.returncode == 1 and expected_error in result.stderr
        if not passed:
            raise RuntimeError(f"{label}: {result.returncode} {result.stdout} {result.stderr}")
        print(f"PASS: {label}")

    run("clean")
    manifest = root / "patches/SHA256SUMS"
    original = manifest.read_bytes()
    crate = tags["quinn"] + ".crate"
    lines = original.splitlines(keepends=True)
    manifest.write_bytes(b"".join(
        b"0" * 64 + line[64:] if line.rstrip().endswith(crate.encode()) else line
        for line in lines
    ))
    run("archive checksum", f"{crate}: SHA-256 mismatch")
    manifest.write_bytes(original)

    patch = root / "patches" / (tags["rustls"] + ".patch")
    original = patch.read_bytes()
    patch.write_bytes(original + b"\n")
    run("patch bytes", f"{patch.name}: SHA-256 mismatch")
    patch.write_bytes(original)

    path = root / "vendor/quinn/src/runtime.rs"
    original = path.read_bytes()
    path.write_bytes(original.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    run("CRLF checkout")
    path.write_bytes(original + b" ")
    run("changed file", "changed: vendor/quinn/src/runtime.rs")
    path.write_bytes(original)

    extra = root / "vendor/rustls/extra.rs"
    extra.write_bytes(b"")
    run("extra file", "extra: vendor/rustls/extra.rs")
    extra.unlink()
    path.unlink()
    run("missing file", "missing: vendor/quinn/src/runtime.rs")
    path.write_bytes(original)
    run("restored")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, help="directory containing both .crate files")
    args = parser.parse_args()
    before = snapshot(ROOT)
    with tempfile.TemporaryDirectory(prefix="stpt-rl012-test-") as tmp:
        exercise(Path(tmp), args.archives)
    if snapshot(ROOT) != before:
        sys.exit("original checkout changed")

"""Reject Windows release artifacts containing builder profile paths."""

import os
from pathlib import Path
import re
import sys


def check(data, profile, username):
    # Native diagnostics may include DOS aliases, mixed separators and wide
    # strings at either byte alignment. Check the directory even if its leaf
    # was shortened or the account has since been renamed.
    forbidden = [r"[a-z]:/users/"]
    if profile:
        forbidden.append(re.escape(profile.replace("\\", "/").rstrip("/")) + "/")
    if username:
        forbidden.append("/" + re.escape(username) + "/")
    pattern = re.compile("|".join(forbidden), re.IGNORECASE)
    for offset, encoding in ((0, "utf-8"), (0, "utf-16le"), (1, "utf-16le")):
        text = data[offset:].decode(encoding, errors="replace").replace("\\", "/")
        if pattern.search(text):
            raise ValueError("builder profile path in executable")


if __name__ == "__main__":
    try:
        check(Path(sys.argv[1]).read_bytes(), os.environ["USERPROFILE"], os.environ["USERNAME"])
    except (OSError, ValueError, KeyError) as error:
        sys.exit(f"release: {error}")
    print("Windows profile path check passed")

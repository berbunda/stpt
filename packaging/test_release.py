import subprocess
import tempfile
import unittest
from pathlib import Path

from release import release


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.first, self.second = root / "a", root / "b"
        for folder in (self.first, self.second):
            folder.mkdir()
            for name in ("stpt", "stpt.exe", "stpt_1.2.3+build4-1_amd64.deb"):
                (folder / name).write_bytes(name.encode())

    def test_compare(self):
        with self.assertRaises(ValueError):
            release("compare", "1.2.3-4", self.first, self.first)
        (self.second / "stpt.exe").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            release("compare", "1.2.3-4", self.first, self.second)
        self.assertFalse((self.first / "SHA256SUMS").exists())

    def test_signature(self):
        folder = self.first
        key, public = folder.parent / "key", folder.parent / "public"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-out", key], check=True)
        subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", public], check=True)
        release("compare", "1.2.3-4", folder, self.second)
        release("sign", "1.2.3-4", folder, key)
        release("verify", "1.2.3-4", folder, public)
        with self.assertRaises(FileExistsError):
            release("compare", "1.2.3-4", folder, self.second)
        with self.assertRaises(ValueError):
            release("verify", "1.2.3-5", folder, public)
        (folder / "stpt").write_bytes(b"tampered")
        for action in ("sign", "verify"):
            with self.assertRaises(ValueError):
                release(action, "1.2.3-4", folder, key if action == "sign" else public)
        # Replacing both the artifact and the digest must still fail verification.
        (self.second / "stpt").write_bytes(b"tampered")
        (folder / "SHA256SUMS").unlink()
        release("compare", "1.2.3-4", folder, self.second)
        with self.assertRaises(subprocess.CalledProcessError):
            release("verify", "1.2.3-4", folder, public)


if __name__ == "__main__":
    unittest.main()

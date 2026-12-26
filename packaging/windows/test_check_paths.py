import unittest

from check_paths import check


class ProfilePaths(unittest.TestCase):
    def test_native_paths(self):
        for path in (
            r"C:\Users\BUILDE~1\CARGO~1\registry",
            r"D:\Profiles\Renamed.Account/.rustup",
            r"E:/other/Builder/.cargo",
        ):
            for prefix, encoding in ((b"", "utf-8"), (b"", "utf-16le"), (b"x", "utf-16le")):
                with self.subTest(path=path, prefix=prefix, encoding=encoding):
                    with self.assertRaises(ValueError):
                        check(prefix + path.encode(encoding), r"D:\profiles\renamed.account", "builder")

    def test_neutral_paths(self):
        check(b"/rust/library/std\0E:/cache/registry\0/stpt/src", r"C:\Users\Build", "Build")


if __name__ == "__main__":
    unittest.main()

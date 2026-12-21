import pathlib
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from super_inspect import inspect_super

class SuperInspectTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.image = pathlib.Path(tmp.name) / "super.img"
        self.image.write_bytes(bytes(4096) + bytes.fromhex("67446c61"))

    @patch("super_inspect.shutil.which", return_value="/usr/bin/lpdump")
    @patch("super_inspect.subprocess.run")
    def test_report(self, run, which):
        run.return_value = SimpleNamespace(stdout='{"partitions":[{"name":"system_a"}]}')
        result = inspect_super(self.image, slot=1)
        self.assertEqual(result["metadata"]["partitions"][0]["name"], "system_a")
        self.assertFalse(result["extents_verified"])
        self.assertEqual(run.call_args.args[0], ["/usr/bin/lpdump", "--json", "--slot", "1", str(self.image.resolve())])
        self.assertTrue(run.call_args.kwargs["check"])

    @patch("super_inspect.shutil.which", return_value=None)
    def test_missing_tool(self, which):
        with self.assertRaises(FileNotFoundError):
            inspect_super(self.image)

    def test_wrong_format(self):
        self.image.write_bytes(b"ANDROID!")
        with self.assertRaises(ValueError):
            inspect_super(self.image)

    @patch("super_inspect.shutil.which", return_value="/usr/bin/lpdump")
    @patch("super_inspect.subprocess.run")
    def test_invalid_schema(self, run, which):
        run.return_value = SimpleNamespace(stdout='{}')
        with self.assertRaises(ValueError):
            inspect_super(self.image)

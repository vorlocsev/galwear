import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = pathlib.Path(self.tmp.name)
        self.root = base / "galwear"
        self.ws = base / "aosp"
        (self.root / "build").mkdir(parents=True)
        (self.root / "src/abi_probe").mkdir(parents=True)
        for name in ("aosp15-soong-preflight.sh", "aosp15-integrate-probe.sh"):
            shutil.copyfile(ROOT / "build" / name, self.root / "build" / name)
        for name in ("Android.bp", "binder_echo.cpp"):
            shutil.copyfile(ROOT / "src/abi_probe" / name, self.root / "src/abi_probe" / name)
        (self.ws / ".repo").mkdir(parents=True)
        (self.ws / "external").mkdir()
        lock = json.loads((ROOT / "build/aosp15-priority-lock.json").read_text())
        for name in lock["projects"]:
            path = self.ws / ("build/make" if name == "platform/build" else name.removeprefix("platform/"))
            path.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "init", "-q", str(path)], check=True)
            subprocess.run(["git", "-C", str(path), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-q", "--allow-empty", "-m", "fixture"], check=True)
            lock["projects"][name] = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()
        (self.ws / "build/envsetup.sh").touch()
        (self.ws / "build/soong/soong_ui.bash").touch()
        self.lock = self.root / "build/aosp15-priority-lock.json"
        self.lock.write_text(json.dumps(lock))

    def run_script(self, name):
        return subprocess.run(["bash", str(self.root / "build" / name), str(self.ws)], capture_output=True, text=True, timeout=30)

    def test_stage_and_no_overwrite(self):
        r = self.run_script("aosp15-integrate-probe.sh")
        self.assertEqual(r.returncode, 0, r.stderr)
        dest = self.ws / "external/galwear_abi_probe"
        for name in ("Android.bp", "binder_echo.cpp"):
            self.assertEqual((dest / name).read_bytes(), (ROOT / "src/abi_probe" / name).read_bytes())
        self.assertNotEqual(self.run_script("aosp15-integrate-probe.sh").returncode, 0)

    def test_revision_mismatch(self):
        lock = json.loads(self.lock.read_text())
        lock["projects"]["platform/bionic"] = "0" * 40
        self.lock.write_text(json.dumps(lock))
        self.assertNotEqual(self.run_script("aosp15-integrate-probe.sh").returncode, 0)
        self.assertFalse((self.ws / "external/galwear_abi_probe").exists())

if __name__ == "__main__":
    unittest.main()

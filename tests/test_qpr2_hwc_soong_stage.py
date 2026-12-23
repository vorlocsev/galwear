import pathlib
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_hwc_soong_stage as stage

class HwcSoongStageTests(unittest.TestCase):
    def test_real_sources_staged_without_activation(self):
        with tempfile.TemporaryDirectory() as d:
            workspace = pathlib.Path(d)
            result = stage.stage(ROOT/"src/hal", workspace)
            dest = workspace/stage.DESTINATION
            self.assertTrue((dest/"Android.bp").is_file())
            self.assertEqual((dest/"hwcomposer_r800.c").read_bytes(),
                             (ROOT/"src/hal/hwcomposer_r800.c").read_bytes())
            self.assertTrue((dest/"include/hardware/hwcomposer.h").is_file())
            self.assertFalse(result["installable"])
            self.assertFalse(result["vintf_installed"])
            self.assertFalse(result["soong_build_verified"])
            self.assertFalse(result["safe_to_flash"])
            with self.assertRaises(ValueError):
                stage.stage(ROOT/"src/hal", workspace)

    def test_reject_activation_properties(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            source = root/"source"
            shutil.copytree(ROOT/"src/hal", source)
            bp = source/"Android.bp"
            bp.write_text(bp.read_text().replace("installable: false,",
                          'init_rc: ["service.rc"], installable: false,'))
            workspace = root/"workspace"
            workspace.mkdir()
            with self.assertRaises(ValueError):
                stage.stage(source, workspace)
            self.assertFalse((workspace/stage.DESTINATION).exists())

    def test_reject_symlink_destination(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            workspace = root/"workspace"
            workspace.mkdir()
            (workspace/"vendor").symlink_to(root, target_is_directory=True)
            with self.assertRaises(ValueError):
                stage.stage(ROOT/"src/hal", workspace)

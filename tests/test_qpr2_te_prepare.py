from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build"))
import r800_qpr2_te_prepare as te

class TePrepareTests(unittest.TestCase):
    def fixture(self):
        return te.ANCHOR + "{\n" + te.CALL + "\n}\nvoid other(void)\n{\n" + te.CALL + "}\n"

    def test_scoped_profile(self):
        result = te.prepare(self.fixture())
        for token in ("static bool r800_te_init;", "module_param(r800_te_init, bool, 0444)",
                      "prev_state == DSIM_STATE_OFF", "lcd_info.id == 0x407052",
                      "lcd_info.mode == DECON_MIPI_COMMAND_MODE", "lcd_info.data_lane == 1"):
            self.assertIn(token, result)
        self.assertIn("void other(void)\n{\n" + te.CALL, result)
        self.assertNotIn("static u32 saved", result)

    def test_changed_context_and_duplicate_rejected(self):
        with self.assertRaises(ValueError):
            te.prepare(te.ANCHOR + "{\n}\n")
        with self.assertRaises(ValueError):
            te.prepare(te.prepare(self.fixture()))

    def test_restore_on_ioctl_success_and_failure(self):
        self.assertIsNotNone(shutil.which("cc"), "Host C compiler required")
        prefix = """
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
typedef unsigned int u32;
#define DSIM_CMD_TE_CTRL0 0
#define DSIM_CMD_TE_CTRL1 1
#define EXYNOS_PANEL_IOC_DISPLAYON 42
#define module_param(name, type, mode)
struct dsim_device { u32 id; };
static u32 regs[2][2] = {{11, 22}, {33, 44}};
static int callback_result;
static u32 dsim_read(u32 id, u32 reg) { return regs[id][reg]; }
static void dsim_write(u32 id, u32 reg, u32 value) { regs[id][reg] = value; }
static int dsim_call_panel_ops(struct dsim_device *d, u32 cmd, void *arg)
{
    assert(cmd == EXYNOS_PANEL_IOC_DISPLAYON && arg == NULL);
    assert(regs[d->id][0] == 0 && regs[d->id][1] == 0);
    return callback_result;
}
"""
        suffix = """
int main(void)
{
    struct dsim_device d = {0};
    assert(!r800_te_init);
    callback_result = 0;
    assert(r800_te_displayon(&d) == 0);
    assert(regs[0][0] == 11 && regs[0][1] == 22);
    assert(regs[1][0] == 33 && regs[1][1] == 44);
    d.id = 1;
    callback_result = -5;
    assert(r800_te_displayon(&d) == -5);
    assert(regs[1][0] == 33 && regs[1][1] == 44);
    assert(regs[0][0] == 11 && regs[0][1] == 22);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            source, binary = path/"te.c", path/"te-test"
            source.write_text(prefix + te.WRAPPER + suffix)
            subprocess.run(["cc", "-std=c99", "-Wall", "-Wextra", "-Werror",
                            str(source), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)

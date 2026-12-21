"""Read ELF dependency metadata without loading the target."""
import os
from pathlib import Path
import re
import shutil
import subprocess
from elf_abi import inspect_file

def inspect_dynamic(path):
    path = Path(path).resolve(strict=True)
    if not path.is_file() or path.stat().st_size > 256 * 1024**2:
        raise ValueError("Expected bounded regular ELF file")
    report = inspect_file(path)
    tool = shutil.which("readelf")
    if not tool:
        raise FileNotFoundError("readelf required")
    result = subprocess.run([tool, "-W", "-l", "-d", str(path)],
                            env={**os.environ, "LC_ALL": "C"},
                            capture_output=True, text=True, errors="strict",
                            check=True, timeout=30)
    if result.stderr.strip():
        raise ValueError("readelf reported diagnostics")
    out = result.stdout
    def tags(name):
        return re.findall(r"\(" + name + r"\)[^\n]*?\[([^\]\n]+)\]", out)
    interp = re.findall(r"\[Requesting program interpreter: ([^\]\n]+)\]", out)
    soname = tags("SONAME")
    if len(interp) > 1 or len(soname) > 1:
        raise ValueError("Ambiguous ELF metadata")
    return {**report, "needed": tags("NEEDED"), "soname": soname[0] if soname else None,
            "interpreter": interp[0] if interp else None,
            "runpath": tags("RUNPATH"), "rpath": tags("RPATH"),
            "dependencies_resolved": False}

"""Read a regular file from an EXT-family image using trusted debugfs."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from formats import probe

def extract_file(image, member, destination, max_output=256 * 1024**2):
    if not re.fullmatch(r"/[A-Za-z0-9_./+@-]+", member) or any(
        p in ("", ".", "..") for p in member[1:].split("/")
    ):
        raise ValueError("Unsupported member path")
    image = Path(image).resolve(strict=True)
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    with image.open("rb") as src:
        if probe(src) != "ext4_family":
            raise ValueError("Expected EXT-family image")
    tool = shutil.which("debugfs")
    if not tool:
        raise FileNotFoundError("debugfs not found")
    stat = subprocess.run([tool, "-R", "stat " + member, str(image)],
                          capture_output=True, text=True, check=True, timeout=30)
    match = re.search(r"\bSize:\s*(\d+)", stat.stdout)
    if not re.search(r"\bType:\s*regular\b", stat.stdout) or not match:
        raise ValueError("Expected regular file")
    size = int(match.group(1))
    if size > max_output:
        raise ValueError("File exceeds output limit")
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".galwear-ext-") as tmp:
        output = Path(tmp) / "payload"
        # debugfs command parser sees only a fixed relative output name.
        subprocess.run([tool, "-R", "dump " + member + " payload", str(image)],
                       cwd=tmp, capture_output=True, check=True, timeout=60)
        if output.is_symlink() or not output.is_file() or output.stat().st_size != size:
            raise ValueError("Unexpected extracted file")
        h = hashlib.sha256()
        with output.open("rb") as src:
            for data in iter(lambda: src.read(1024 * 1024), b""):
                h.update(data)
        os.link(output, destination)
        return {"member": member, "size": size, "sha256": h.hexdigest()}

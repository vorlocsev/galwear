"""Extract one explicitly selected logical partition using trusted AOSP tools."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from formats import probe
from super_inspect import inspect_super

def extract_partition(image, partition, destination, slot=0, max_output=16 * 1024**3):
    if not re.fullmatch(r"[A-Za-z0-9_]{1,64}", partition):
        raise ValueError("Invalid partition name")
    image = Path(image).resolve(strict=True)
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    report = inspect_super(image, slot)
    matches = [p for p in report["metadata"]["partitions"] if p.get("name") == partition]
    if len(matches) != 1:
        raise ValueError("Partition missing or ambiguous")
    size = matches[0].get("size")
    if type(size) is not int or not 0 < size <= max_output:
        raise ValueError("Missing or excessive partition size")
    tool = shutil.which("lpunpack")
    if not tool:
        raise FileNotFoundError("AOSP lpunpack not found")
    if shutil.disk_usage(destination.parent).free < size:
        raise OSError("Insufficient free space")
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".galwear-lp-") as tmp:
        subprocess.run([tool, "-S", str(slot), "-p", partition, str(image), tmp],
                       check=True, timeout=600, capture_output=True)
        output = Path(tmp) / (partition + ".img")
        if output.is_symlink() or not output.is_file() or output.stat().st_size != size:
            raise ValueError("Unexpected extracted partition")
        with output.open("rb") as src:
            fmt = probe(src)
            src.seek(0)
            h = hashlib.sha256()
            for data in iter(lambda: src.read(1024 * 1024), b""):
                h.update(data)
        os.link(output, destination)
        return {"partition": partition, "slot": slot, "size": size,
                "sha256": h.hexdigest(), "format": fmt}

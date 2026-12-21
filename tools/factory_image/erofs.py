"""Validate EROFS images without extracting or mounting them."""
from pathlib import Path
import shutil
import subprocess
from formats import probe

def validate(image, timeout=120):
    image = Path(image).resolve(strict=True)
    if not image.is_file():
        raise ValueError("Expected regular image")
    with image.open("rb") as src:
        if probe(src) != "erofs":
            raise ValueError("Expected EROFS image")
    tool = shutil.which("fsck.erofs")
    if not tool:
        raise FileNotFoundError("fsck.erofs not found")
    subprocess.run([tool, str(image)], check=True, timeout=timeout,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return {"format": "erofs", "fsck_passed": True,
            "extraction_performed": False, "data_integrity_verified": False}

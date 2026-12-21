"""Dispatch supported read-only filesystem operations."""
from pathlib import Path
from formats import probe
from ext_extract import extract_file
from erofs import validate

def capabilities(image):
    with Path(image).open("rb") as src:
        fmt = probe(src)
    return {"format": fmt, "extract_file": fmt == "ext4_family",
            "validate": fmt == "erofs"}

def extract(image, member, destination, max_output=256 * 1024**2):
    if max_output <= 0:
        raise ValueError("Output limit must be positive")
    caps = capabilities(image)
    if not caps["extract_file"]:
        raise NotImplementedError("Extraction unavailable for " + caps["format"])
    return {"format": caps["format"], **extract_file(image, member, destination, max_output)}

def validate_image(image):
    caps = capabilities(image)
    if not caps["validate"]:
        raise NotImplementedError("Validation unavailable for " + caps["format"])
    return validate(image)

"""Inspect raw Android super metadata using a trusted host lpdump."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
from formats import probe

def inspect_super(image, slot=0, executable="lpdump", timeout=60):
    image = Path(image).resolve(strict=True)
    if not image.is_file():
        raise ValueError("Expected a regular image file")
    if not 0 <= slot <= 31:
        raise ValueError("Invalid metadata slot")
    with image.open("rb") as src:
        if probe(src) != "android_super_candidate":
            raise ValueError("Expected raw super image; decode sparse first")
    tool = shutil.which(executable)
    if not tool:
        raise FileNotFoundError("AOSP lpdump not found")
    result = subprocess.run([tool, "--json", "--slot", str(slot), str(image)],
                            capture_output=True, text=True, timeout=timeout, check=True)
    metadata = json.loads(result.stdout)
    if not isinstance(metadata, dict) or not isinstance(metadata.get("partitions"), list):
        raise ValueError("Unexpected lpdump JSON schema")
    return {"schema": 1, "image": image.name, "slot": slot,
            "metadata": metadata, "extents_verified": False}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("--slot", type=int, default=0)
    args = parser.parse_args()
    try:
        report = inspect_super(args.image, args.slot)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Super inspection failed: {exc}\n")
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()

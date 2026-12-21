"""Convert sparse images without publishing incomplete output."""
import argparse
import json
import os
from pathlib import Path
import tempfile
from sparse import decode

def convert(source, destination, max_output=16 * 1024**3):
    source, destination = Path(source), Path(destination)
    if max_output <= 0:
        raise ValueError("Output limit must be positive")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    temporary = None
    try:
        with source.open("rb") as src:
            with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".galwear-", delete=False) as dst:
                temporary = Path(dst.name)
                result = decode(src, dst, max_output=max_output)
                dst.flush()
                os.fsync(dst.fileno())
        # Atomic no-clobber publication on filesystems supporting hard links.
        os.link(temporary, destination)
        return result
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--max-output", type=int, default=16 * 1024**3)
    args = parser.parse_args()
    try:
        result = convert(args.source, args.destination, args.max_output)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Conversion failed: {exc}\n")
    print(json.dumps(result))

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Compare Binder identifier presence, not binary layout or runtime behavior."""
import argparse
import hashlib
import json
from pathlib import Path
import re

BASELINE = (
    "BINDER_VERSION", "BINDER_WRITE_READ", "BINDER_SET_MAX_THREADS",
    "BINDER_SET_CONTEXT_MGR", "BC_TRANSACTION", "BC_REPLY",
    "BR_TRANSACTION", "BR_REPLY",
)
REVIEW = (
    "BINDER_SET_CONTEXT_MGR_EXT", "BINDER_GET_NODE_INFO_FOR_REF",
    "BINDER_ENABLE_ONEWAY_SPAM_DETECTION", "BR_ONEWAY_SPAM_SUSPECT",
    "BINDER_FREEZE", "BINDER_GET_FROZEN_INFO", "BR_FROZEN_REPLY",
    "BC_TRANSACTION_SG", "BC_REPLY_SG",
    "BC_REQUEST_FREEZE_NOTIFICATION", "BR_FROZEN_BINDER",
)

def identifiers(path):
    data = path.read_bytes()
    source = data.decode("utf-8")
    source = re.sub(r"/\*.*?\*/|//[^\n]*", " ", source, flags=re.S)
    return set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", source)), hashlib.sha256(data).hexdigest()

def audit(kernel_header, kernel_driver, android_header):
    sources = {}
    hashes = {}
    for key, path in (("kernel_header", kernel_header), ("kernel_driver", kernel_driver),
                      ("android_header", android_header)):
        sources[key], hashes[key] = identifiers(path)
    rows = []
    for token in BASELINE + REVIEW:
        rows.append(dict(identifier=token, category="baseline" if token in BASELINE else "review",
                         **{key: token in ids for key, ids in sources.items()}))
    baseline_present = all(row["kernel_header"] and row["kernel_driver"] and row["android_header"]
                           for row in rows if row["category"] == "baseline")
    return dict(schema=1, source_sha256=hashes, identifiers=rows,
                baseline_identifiers_present=baseline_present,
                android_identifiers_absent_in_kernel_header=[
                    row["identifier"] for row in rows if row["android_header"] and not row["kernel_header"]],
                layout_verified=False, ioctl_values_verified=False,
                runtime_compatibility_verified=False, safe_to_flash=False)

def main():
    parser = argparse.ArgumentParser()
    for arg in ("kernel_header", "kernel_driver", "android_header"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    result = audit(args.kernel_header, args.kernel_driver, args.android_header)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["baseline_identifiers_present"] else 1)

if __name__ == "__main__":
    main()

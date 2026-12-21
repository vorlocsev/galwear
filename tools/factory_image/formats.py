"""Classify image headers; a signature is not structural validation."""
import struct

HEADER_LIMIT = 8196

def classify(header):
    def u32(offset):
        return struct.unpack_from("<I", header, offset)[0] if len(header) >= offset + 4 else None
    if header.startswith(b"ANDROID!"):
        return "android_boot"
    if header.startswith(b"VNDRBOOT"):
        return "vendor_boot"
    if u32(0) == 0xED26FF3A:
        return "android_sparse"
    if u32(4096) == 0x616C4467 or u32(8192) == 0x616C4467:
        return "android_super_candidate"
    if u32(1024) == 0xE0F5E1E2:
        return "erofs"
    if header[1080:1082] == b"\x53\xef":
        return "ext4_family"
    return "unknown"

def probe(stream):
    return classify(stream.read(HEADER_LIMIT))

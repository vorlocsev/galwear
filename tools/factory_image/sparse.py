"""Decode Android sparse v1 images into a caller-owned temporary output."""
import struct
import zlib

def exact(src, n):
    data = src.read(n)
    if len(data) != n:
        raise ValueError("Truncated sparse image")
    return data

def decode(src, dst, max_output=16 * 1024**3, max_chunks=1000000):
    magic, major, minor, fh, ch, block, blocks, chunks, checksum = struct.unpack("<I4H4I", exact(src, 28))
    if magic != 0xED26FF3A or major != 1 or minor != 0:
        raise ValueError("Unsupported sparse header")
    if fh < 28 or ch < 12 or not block or block % 4:
        raise ValueError("Invalid header sizes")
    if blocks * block > max_output or chunks > max_chunks:
        raise ValueError("Sparse limits exceeded")
    exact(src, fh - 28)
    written = 0
    crc = 0
    def emit(data):
        nonlocal written, crc
        if dst.write(data) != len(data):
            raise OSError("Short output write")
        written += len(data)
        crc = zlib.crc32(data, crc)
    for _ in range(chunks):
        kind, reserved, count, total = struct.unpack("<2H2I", exact(src, 12))
        exact(src, ch - 12)
        size = count * block
        if written + size > blocks * block:
            raise ValueError("Chunk exceeds declared output")
        if kind == 0xCAC4:
            if count or total != ch + 4:
                raise ValueError("Invalid CRC chunk")
            if struct.unpack("<I", exact(src, 4))[0] != crc:
                raise ValueError("Chunk CRC mismatch")
            continue
        payload = {0xCAC1: size, 0xCAC2: 4, 0xCAC3: 0}.get(kind)
        if payload is None or total != ch + payload:
            raise ValueError("Invalid chunk type or length")
        pattern = exact(src, 4) if kind == 0xCAC2 else bytes(4)
        while size:
            n = min(size, 1024 * 1024)
            emit(exact(src, n) if kind == 0xCAC1 else pattern * (n // 4))
            size -= n
    if written != blocks * block or src.read(1):
        raise ValueError("Sparse length mismatch")
    if checksum and checksum != crc:
        raise ValueError("Image CRC mismatch")
    return {"size": written, "crc32": crc}

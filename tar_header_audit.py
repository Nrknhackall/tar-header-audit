"""Read-only checksum and boundary checks for 512-byte TAR records."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

BLOCK = 512


def _number(field: bytes) -> int:
    field = field.rstrip(b"\0 ").lstrip(b" ")
    if not field:
        return 0
    if field[0] & 0x80:  # POSIX base-256 numeric field
        raw = bytearray(field)
        if raw[0] & 0x40:
            raise ValueError("negative base-256 number is not valid for TAR size/checksum fields")
        raw[0] &= 0x7F
        return int.from_bytes(raw, "big", signed=False)
    if any(value < ord("0") or value > ord("7") for value in field):
        raise ValueError("invalid octal/base-256 number")
    try:
        return int(field, 8)
    except ValueError as exc:
        raise ValueError("invalid octal/base-256 number") from exc


def audit(data: bytes) -> list[str]:
    issues: list[str] = []
    offset = 0
    entries = 0
    zero_blocks = 0
    while offset < len(data):
        block = data[offset:offset + BLOCK]
        if len(block) < BLOCK:
            issues.append(f"offset {offset}: trailing partial 512-byte block ({len(block)} bytes)")
            break
        if not any(block):
            zero_blocks += 1
            offset += BLOCK
            continue
        if zero_blocks:
            issues.append(f"offset {offset}: non-zero header follows archive end marker")
            zero_blocks = 0
        entries += 1
        try:
            stored = _number(block[148:156])
            check_block = block[:148] + b" " * 8 + block[156:]
            unsigned_checksum = sum(check_block)
            signed_checksum = sum(value if value < 0x80 else value - 0x100 for value in check_block)
            if stored not in (unsigned_checksum, signed_checksum):
                issues.append(
                    f"offset {offset}: header checksum mismatch (stored {stored}, "
                    f"calculated unsigned {unsigned_checksum} or signed {signed_checksum})"
                )
            size = _number(block[124:136])
        except ValueError as exc:
            issues.append(f"offset {offset}: {exc}")
            break
        data_start = offset + BLOCK
        padded = ((size + BLOCK - 1) // BLOCK) * BLOCK
        next_offset = data_start + padded
        if next_offset > len(data):
            available = max(0, len(data) - data_start)
            issues.append(f"offset {offset}: entry declares {size} data bytes; archive ends before padded entry boundary (available {available})")
            break
        offset = next_offset
    if not entries and zero_blocks < 2:
        issues.append("file: no TAR entry header found")
    if entries and zero_blocks == 0:
        issues.append("file: archive is missing zero end-marker blocks")
    if zero_blocks == 1:
        issues.append("file: archive has only one zero end-marker block")
    return issues


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit TAR header checksums and entry boundaries without extracting")
    parser.add_argument("file", type=Path)
    args = parser.parse_args(argv)
    try:
        content = args.file.read_bytes()
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    issues = audit(content)
    if issues:
        print("\n".join(issues))
        return 1
    print("TAR audit passed: header checksums and entry boundaries are valid.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

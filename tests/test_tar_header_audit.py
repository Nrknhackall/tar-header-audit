import unittest

from tar_header_audit import audit


def make_header(name=b"sample.txt", content_size=3):
    header = bytearray(512)
    header[:len(name)] = name
    header[100:108] = b"0000644\0"
    header[108:116] = b"0000000\0"
    header[116:124] = b"0000000\0"
    header[124:136] = f"{content_size:011o}\0".encode()
    header[136:148] = b"00000000000\0"
    header[148:156] = b"        "
    header[156:157] = b"0"
    checksum = sum(header)
    header[148:156] = f"{checksum:06o}\0 ".encode()
    return bytes(header)


def make_header_with_size_field(size_field):
    header = bytearray(make_header(content_size=0))
    header[124:136] = size_field
    header[148:156] = b"        "
    checksum = sum(header)
    header[148:156] = f"{checksum:06o}\0 ".encode()
    return bytes(header)


class TarAuditTests(unittest.TestCase):
    def test_valid_entry_and_end_markers(self):
        self.assertEqual(audit(make_header() + b"abc" + bytes(509) + bytes(1024)), [])

    def test_valid_empty_archive(self):
        self.assertEqual(audit(bytes(1024)), [])

    def test_missing_end_markers(self):
        issues = audit(make_header(content_size=0))
        self.assertTrue(any("missing zero end-marker blocks" in issue for issue in issues))

    def test_checksum_mismatch(self):
        bad = bytearray(make_header())
        bad[0] ^= 1
        self.assertTrue(any("checksum mismatch" in issue for issue in audit(bytes(bad) + bytes(1024))))

    def test_legacy_signed_byte_checksum(self):
        header = bytearray(make_header(name=b"\xe9.txt", content_size=0))
        header[148:156] = b"        "
        checksum = sum(value if value < 0x80 else value - 0x100 for value in header)
        header[148:156] = f"{checksum:06o}\0 ".encode()
        self.assertEqual(audit(bytes(header) + bytes(1024)), [])

    def test_entry_data_truncated(self):
        self.assertTrue(any("ends before padded entry boundary" in issue for issue in audit(make_header(content_size=513))))

    def test_negative_octal_size_is_rejected(self):
        archive = make_header_with_size_field(b"-1" + bytes(10)) + bytes(1024)
        self.assertTrue(any("invalid octal/base-256 number" in issue for issue in audit(archive)))

    def test_non_octal_size_digit_is_rejected(self):
        archive = make_header_with_size_field(b"00000000008\0") + bytes(1024)
        self.assertTrue(any("invalid octal/base-256 number" in issue for issue in audit(archive)))

    def test_negative_base256_size_is_rejected(self):
        field = bytes([0xC0]) + bytes(11)
        archive = make_header_with_size_field(field) + bytes(1024)
        self.assertTrue(any("negative base-256 number" in issue for issue in audit(archive)))

    def test_partial_header(self):
        self.assertTrue(any("trailing partial 512-byte block" in issue for issue in audit(b"x" * 100)))

    def test_zero_filled_partial_trailing_block(self):
        issues = audit(bytes(1024) + b"\0")
        self.assertTrue(any("trailing partial 512-byte block" in issue for issue in issues))

    def test_single_end_marker_flagged(self):
        self.assertTrue(any("only one zero" in issue for issue in audit(make_header(content_size=0) + bytes(512))))


if __name__ == "__main__":
    unittest.main()

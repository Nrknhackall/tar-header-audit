# TAR Header Audit

Check 512-byte TAR headers, stored checksums, numeric entry sizes, padded entry boundaries, and end markers without extracting archive contents. Header checksums written with POSIX unsigned-byte arithmetic or the historical signed-byte calculation are accepted. Empty archives are accepted when they contain the required two zero end-marker blocks.

Octal numeric fields must contain only octal digits (plus permitted NUL/space padding), and negative base-256 values are rejected for fields such as entry size and checksum.

```powershell
python tar_header_audit.py backup.tar
```

Requires Python 3.10+ and the standard library only. Exit status is 0 when the audit passes, 1 when issues are found, and 2 when the file cannot be read.

Run tests with `python -m unittest discover -s tests -v`.

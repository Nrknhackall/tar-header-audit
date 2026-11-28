# TAR Header Audit

Check 512-byte TAR headers, stored checksums, numeric entry sizes, and padded entry boundaries without extracting archive contents.

```powershell
python tar_header_audit.py backup.tar
```

Requires Python 3.10+ and the standard library only. Exit status is 0 when the audit passes, 1 when issues are found, and 2 when the file cannot be read.

Run tests with `python -m unittest discover -s tests -v`.

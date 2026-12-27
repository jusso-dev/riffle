# Sample documents

Small files saved by real applications, used to test text extraction. Every name and number in them is synthetic.

| File | Saved by |
| --- | --- |
| `doc.*`, `deck.*`, `staff.*` | LibreOffice, from one source document each. `doc` has a page header and footer marked PROTECTED and a table of payroll details. |
| `browser.pdf` | Chrome, using "Print to PDF" |
| `pay-report.pdf` | LibreOffice, from a workbook with narrow columns that runs over two pages |
| `pay-listing.pdf` | CUPS, from a text file, as a print-out of an older system would be |
| `restricted.pdf` | `browser.pdf` encrypted with a blank user password by `qpdf` |
| `locked.pdf` | `browser.pdf` encrypted with a user password by `qpdf` |
| `attached.eml`, `forwarded.eml`, `archive.mbox` | The email and mailbox modules of Python. They hold bodies in several encodings, an inline logo, long names in another alphabet, a forwarded message and the files above. |
| `people-*.parquet`, `photo.parquet` | `pyarrow`, one for each kind of compression, and `v2`, `plain` and `delta` for the newer page layout and the less common encodings |
| `people-*.avro` | `fastavro`, one for each kind of compression |
| `app.db` | The SQLite module of Python, with a row too long for one page and a table kept without row numbers |
| `rows*.7z`, `rows.tar.xz` | `bsdtar`, one for each kind of compression, with the same table, a folder and an empty file |
| `rows.csv.*` | `xz`, `bzip2` and `zstd` |
| `locked.zip` | `zip`, with one of its two files encrypted with a password |
| `signed.eml`, `detached.eml`, `encrypted.eml`, `pay.csv.p7m` | `openssl`, with a certificate made for the purpose. The key was thrown away. |

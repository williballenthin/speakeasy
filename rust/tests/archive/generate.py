"""Write files.zip, the archive that tests/archive.rs compares with."""

import io
import warnings
import zipfile
from pathlib import Path

FILES = [
    ("out.txt", b"data" * 100),
    ("empty", b""),
    ("dir/\u00e9\u4e2d.bin", bytes(range(256))),
    ("C\\x:y", b"x"),
    ("out.txt", b"second"),
]

warnings.simplefilter("ignore")
buffer = io.BytesIO()
with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
    for name, data in FILES:
        archive.writestr(name, data)
(Path(__file__).parent / "files.zip").write_bytes(buffer.getvalue())

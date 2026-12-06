"""Build the standalone executable zipapp and its distribution archive."""
from pathlib import Path
import hashlib
import shutil
import stat
import tempfile
import zipapp
from zipfile import ZipFile, ZIP_DEFLATED

DIST = Path("dist")
DIST.mkdir(exist_ok=True)
app = DIST / "relaylab.pyz"
with tempfile.TemporaryDirectory() as folder:
    shutil.copyfile("relaylab.py", Path(folder) / "__main__.py")
    zipapp.create_archive(folder, app, interpreter="/usr/bin/env python3", compressed=True)
app.chmod(app.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
archive = DIST / "relaylab-v1.0.zip"
with ZipFile(archive, "w", ZIP_DEFLATED) as distribution:
    distribution.write(app, app.name)
    for name in ("README.md", "compose.yaml"):
        distribution.write(name, name)
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
archive.with_suffix(".zip.sha256").write_text(f"{digest}  {archive.name}\n")

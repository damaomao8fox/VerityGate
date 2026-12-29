from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
import sys
base = Path('dist')
assert (base/'lib/playwright/driver/node.exe').is_file()
files = sorted(f.relative_to(base) for f in base.rglob('*') if f.is_file() and '__pycache__' not in f.parts and f.suffix!='.pyc' and f.name not in ('startup.log','address.txt','inventory.txt') and f.relative_to(base).parts[0]!='var')
with ZipFile('app.zip','w',ZIP_DEFLATED,compresslevel=6) as z:
    for file in files:
        z.write(base/file,file.as_posix())
    z.writestr('inventory.txt','\n'.join(f.as_posix() for f in files))
print(len(files),Path('app.zip').stat().st_size)

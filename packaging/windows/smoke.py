import subprocess, pathlib, time, sys, urllib.request, json, os
root=pathlib.Path(sys.argv[1]).resolve()
with subprocess.Popen([str(root/'python.exe'),'-B','start.py','--test'],cwd=root,stdin=subprocess.PIPE) as proc:
    try:
        for _ in range(200):
            if proc.poll() is not None:
                print((root/'startup.log').read_text(encoding='utf-8')[-1600:])
                raise RuntimeError('failed')
            if (root/'address.txt').exists():
                url=(root/'address.txt').read_text()
                try:
                    with urllib.request.urlopen(url,timeout=2) as r:
                        assert b'/assets/' in r.read()
                    break
                except OSError: pass
            time.sleep(.2)
        else: raise TimeoutError()
        for path in ['api/health','api/v2/health','api/projects']:
            with urllib.request.urlopen(url+path,timeout=10) as r:
                print(path,r.status,r.read()[:100])
    finally:
        proc.stdin.close()
        proc.wait(12)
    assert proc.returncode==0
subprocess.run([str(root/'python.exe'),'-B','-c',"""import os
os.environ['VERITYGATE_CHROMIUM_EXECUTABLE']=r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
from veritygate.environment_check import _browser
print(_browser(True))
"""],cwd=root,check=True)

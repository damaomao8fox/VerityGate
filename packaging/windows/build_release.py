"""Build a Windows x64 release from one Git revision, using the pinned public
1.1.0 installer for unchanged third-party CPython and Playwright dependencies.
Get the runtime base from the public VerityGate v1.1.0 GitHub release.
Requires Python 3.10+, Git, Node.js and npm, NSIS 3, and .NET Framework 4.x (64-bit CSC).
Does not install the application, change the registry, or read application data.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from zipfile import ZipFile, ZIP_DEFLATED

BASE_SHA256 = "5df1468ad25676050026baab967a6a4d64925b4bac7c931c90535b73322c8ec8"
ROOT = Path(__file__).resolve().parents[2]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(*cmd, work):
    subprocess.run([str(part) for part in cmd], cwd=work, check=True)


def build(args):
    if os.name != "nt":
        raise SystemExit("The Windows installer must be built on Windows.")
    rev = subprocess.check_output(
        ["git", "-C", str(ROOT), "rev-parse", "--verify", args.ref + "^{commit}"],
        text=True).strip()
    base = args.runtime_installer.resolve(strict=True)
    if digest(base.read_bytes()) != BASE_SHA256:
        raise SystemExit("Expected the official VerityGate-1.1.0-Setup-x64.exe (see BASE_SHA256).")
    out = args.output.resolve()
    if out == ROOT or ROOT in out.parents:
        raise SystemExit("Choose an output directory outside the source checkout.")
    out.mkdir(parents=True, exist_ok=False)
    src = out / "source"
    src.mkdir()
    archive = out / "source-input.zip"
    run("git", "-C", ROOT, "archive", "--format=zip", "--output=" + str(archive), rev,
        work=out)
    with ZipFile(archive) as z:
        z.extractall(src)
    v = re.search(r'^__version__ = "([0-9]+\.[0-9]+\.[0-9]+)"',
                  (src / "veritygate/__init__.py").read_text("utf8"), re.M)
    if not v:
        raise RuntimeError("Missing source version")
    version = v.group(1)
    desktop = src / "packaging/windows"
    for name in ("App.cs", "Setup.cs"):
        if f'AssemblyFileVersion("{version}.0")' not in (desktop / name).read_text("utf8"):
            raise RuntimeError("Windows file version differs from Python version: " + name)
    if json.loads((src / "frontend/package.json").read_text("utf8"))["version"] != version:
        raise RuntimeError("Frontend and backend versions do not match")

    frontend = src / "frontend"
    npm = shutil.which("npm.cmd")
    if not npm:
        raise RuntimeError("npm.cmd was not found")
    run(npm, "ci", "--no-audit", "--no-fund", *(["--offline"] if args.npm_offline else []),
        work=frontend)
    run(npm, "run", "build", work=frontend)

    csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    common = [csc, "/nologo", "/codepage:65001", "/platform:x64", "/target:winexe",
              "/r:System.Windows.Forms.dll", "/r:System.Drawing.dll"]
    run(*common, "/out:VerityGate.exe", desktop / "App.cs", work=out)
    run(*common, "/out:RemoveWorker.exe", desktop / "Remove.cs", work=out)
    shutil.copyfile(desktop / "uninstall.nsi", out / "uninstall.nsi")
    run(args.makensis.resolve(strict=True), "/INPUTCHARSET", "UTF8", "uninstall.nsi", work=out)
    run(out / "BuildUninstaller.exe", work=out)
    if not (out / "uninstall.exe").is_file():
        raise RuntimeError("NSIS did not generate the uninstaller")
    payload = out / "payload.zip"
    with ZipFile(base) as deps, ZipFile(payload, "w", ZIP_DEFLATED, compresslevel=6) as z:
        clean_lines = lambda b: b.replace(b"\r\n", b"\n")
        if clean_lines(deps.read("requirements.lock")) != clean_lines((src / "requirements.lock").read_bytes()):
            raise RuntimeError("Dependencies changed: rebuild the runtime from the new lock first.")
        # Allow-list runtime files. Never ship an old app, report, configuration, or database.
        for n in sorted(deps.namelist()):
            if n.endswith("/") or ".." in Path(n).parts or n.startswith(("/", "\\")):
                continue
            if n.startswith("lib/") or ("/" not in n and (
                n.endswith((".dll", ".pyd")) or n in {
                    "python.exe", "pythonw.exe", "python312._pth", "python312.zip", "python.cat"})):
                z.writestr(n, deps.read(n))
        for sub in ("veritygate", "examples", "scripts", "frontend/dist"):
            for path in sorted((src / sub).rglob("*")):
                if path.is_file():
                    z.write(path, path.relative_to(src).as_posix())
        z.write(src / "requirements.lock", "requirements.lock")
        z.write(desktop / "start.py", "start.py")
        for name in ("VerityGate.exe", "uninstall.exe"):
            z.write(out / name, name)
        items = z.namelist()
        if len(set(items)) != len(items) or "frontend/dist/index.html" not in items:
            raise RuntimeError("Unexpected payload contents")
        z.writestr("inventory.txt", "\n".join(sorted(items)))
    setup = out / f"VerityGate-{version}-Setup-x64.exe"
    run(*common, "/main:Setup", "/r:System.IO.Compression.dll",
        "/r:System.IO.Compression.FileSystem.dll", "/r:Microsoft.CSharp.dll",
        "/resource:" + str(payload) + ",payload", "/out:" + str(setup),
        desktop / "Setup.cs", desktop / "Remove.cs", work=out)
    manifest = {"version": version, "source_commit": rev, "architecture": "x86_64",
                "runtime_base_sha256": BASE_SHA256, "payload_sha256": digest(payload.read_bytes()),
                "installer": setup.name, "installer_bytes": setup.stat().st_size,
                "installer_sha256": digest(setup.read_bytes())}
    (out / "windows-build.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime-installer", required=True, type=Path)
    p.add_argument("--makensis", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path, help="A new directory outside the checkout")
    p.add_argument("--ref", default="HEAD", help="Committed source revision (default: HEAD)")
    p.add_argument("--npm-offline", action="store_true", help="Use local npm cache only")
    build(p.parse_args())
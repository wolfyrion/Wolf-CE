#!/usr/bin/env python3
"""Write the boot image for tools/check-kernels.sh: busybox as /bin, the
init script, cecore_test with the build's fixtures and libraries at their
own paths, and every shared library they load (by ldd)."""
import pathlib, subprocess, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from fullsystem_vm import write_initramfs

build, busybox, init, out = map(pathlib.Path, sys.argv[1:5])
build = build.resolve()
wanted = [build / "cecore_test", build / "cescan"]
for p in sorted(build.iterdir()):
    n = p.name
    if p.is_file() and ("fixture" in n or n.startswith("lib") and (n.endswith(".so") or n == "libcecore.so.2")):
        wanted.append(p)
# The stand-in IL2CPP game and its GameAssembly.so (fake_il2cpp/), which the
# IL2CPP bridge check starts.
for p in [build / "fake_il2cpp_game", *sorted((build / "fake_il2cpp").glob("*.so"))]:
    if p.is_file():
        wanted.append(p)
libs = set()
for p in wanted:
    r = subprocess.run(["ldd", str(p)], capture_output=True, text=True)
    for line in r.stdout.splitlines():
        parts = line.split()
        path = parts[2] if "=>" in parts and len(parts) > 2 and parts[2].startswith("/") else (parts[0] if parts and parts[0].startswith("/") else None)
        if path: libs.add(pathlib.Path(path).resolve() if False else pathlib.Path(path))
files = {}
def add(name, path):
    name = name.lstrip("/")
    if name not in files: files[name] = path.resolve()
for p in wanted: add(str(p), p)
# The program interpreter by the name the programs ask for (/lib64/...).
for p in wanted:
    r = subprocess.run(["readelf", "-l", str(p)], capture_output=True, text=True)
    for line in r.stdout.splitlines():
        if "program interpreter:" in line:
            interp = line.split(":", 1)[1].strip().rstrip("]")
            add(interp, pathlib.Path(interp))
for l in libs:
    add(str(l), l)
    if l.is_symlink(): add(str(l.resolve()), l.resolve())
# glibc's converters, which the text scans load (UTF-16, UTF-32...).
for gconv in (pathlib.Path("/usr/lib/gconv"), pathlib.Path("/usr/lib/x86_64-linux-gnu/gconv")):
    if gconv.is_dir():
        for f in gconv.iterdir():
            if f.is_file(): add(str(f), f)
        d = gconv / "gconv-modules.d"
        if d.is_dir():
            for f in d.iterdir(): add(str(f), f)
# The source folder's examples and tables, which some checks read.
src = build.parent
for sub in ("examples", "test/data", "fuzz/corpus/cheat_table"):
    d = src / sub
    if d.is_dir():
        for f in d.rglob("*"):
            if f.is_file() and f.stat().st_size < (2 << 20): add(str(f), f)
stamp = out.parent / "wolfce-build-dir"
stamp.write_text(str(build) + "\n")
entries = [("bin/busybox", busybox.resolve()), ("init", init.resolve()), ("wolfce-build-dir", stamp)]
entries += [(n, p) for n, p in sorted(files.items()) if not n.startswith("bin/")]
write_initramfs(out, entries)
print(f"{out}: {len(entries)} files, {out.stat().st_size >> 20} MiB")

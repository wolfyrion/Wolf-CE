#!/usr/bin/env python3
"""Cheat Engine's mono_* Lua functions on a native Linux Mono game.

Runs test/native_mono_game.cs (built as Assembly-CSharp.dll, as in a Unity
game) two ways: under mono-sgen (Mono built into the program) and in a host
that loads Mono privately as libmonobdwgc-2.0.so, as a native Unity player
does, and as a copy of mono-sgen named Game.bin.x86_64, the way FNA and
MonoGame games ship Mono. In each, `wolfce-cli lua` finds the class, a nested class by its own
name, its method's compiled code, its fields and static fields, the live
object (unityInstances, unityRegister), resolves a "Namespace.Class:Method"
symbol, reads the same through getDotNetDataCollector, runs a method of
another assembly with injectDotNetDLL, and changes a static and an
instance field the game then prints. A
second run reuses the agent the first one left. gui_unity_smoke --mono then
drives the Unity browser on the same game.
"""
import argparse
import os
import pathlib
import queue
import shutil
import subprocess
import sys
import tempfile
import threading

here = pathlib.Path(__file__).resolve().parent
failures = 0


def check(name, ok, detail=""):
    global failures
    print(f"NATIVE_MONO_CHECK {'OK' if ok else 'FAILED'}: {name}")
    if not ok:
        failures += 1
        if detail:
            print(detail.strip()[-2000:])


def reader(stream, lines):
    for line in stream:
        lines.put(line.rstrip("\n"))


def wait_for(lines, wanted, seconds):
    try:
        while True:
            line = lines.get(timeout=seconds)
            if line == wanted:
                return True
    except queue.Empty:
        return False


SCRIPT = r'''
openProcess({pid})
assert(LaunchMonoDataCollector(), "collector")
local klass = assert(mono_findClass("Wolf.Game", "Player"))
assert(mono_class_getName(klass) == "Player" and mono_class_getNamespace(klass) == "Wolf.Game", "names")
local method = assert(mono_findMethod("Wolf.Game", "Player", "TakeDamage"))
local code = assert(mono_compile_method(method))
assert(getAddress("Wolf.Game.Player:TakeDamage") == code, "symbol")
local statics = assert(mono_class_getStaticFieldAddress(0, klass))
local fields = {{}}
for _, f in ipairs(mono_class_enumFields(klass)) do fields[f.name] = f end
assert(fields.Health and not fields.Health.isStatic and fields.Lives and fields.Lives.isStatic and fields.Main, "fields")
assert(readInteger(statics + fields.Lives.offset) == 3 or {second}, "static value")
local player = readQword(statics + fields.Main.offset)
assert(player ~= 0 and readQword(player + fields.Gold.offset) == 4242, "instance value")
writeInteger(statics + fields.Lives.offset, {lives})
writeInteger(player + fields.Health.offset, {health})
local images = mono_enumImages()
assert(#images >= 2, "images")
local nested = assert(mono_findClass("", "Inventory"), "nested class by its own name")
assert(mono_class_getName(nested) == "Inventory", "nested name")
local live = unityInstances("Wolf.Game.Player")
assert(#live == 1 and live[1] == player, "the one live object: " .. #live)
local at, count = unityRegister("Wolf.Game.Player", "hero")
assert(at == player and count >= 3 and getAddress("hero.Health") == player + fields.Health.offset, "unityRegister")
unityUnregister("hero")
-- CE's DotNetDataCollector over the same runtime.
local dc = getDotNetDataCollector()
assert(dc.Attached, "collector attached")
assert(#dc:enumDomains() >= 1, "domains")
local module
for _, m in ipairs(dc:enumModuleList(dc:enumDomains()[1].DomainHandle)) do
  if m.Name == "Assembly-CSharp" then module = m.ModuleHandle end
end
assert(module, "Assembly-CSharp module")
local typedef
for _, t in ipairs(dc:enumTypeDefs(module)) do if t.Name == "Wolf.Game.Player" then typedef = t end end
assert(typedef and typedef.TypeDefToken == klass and typedef.Extends ~= 0, "typedef")
local takeDamage
for _, m in ipairs(dc:getTypeDefMethods(module, klass)) do if m.Name == "TakeDamage" then takeDamage = m end end
assert(takeDamage and takeDamage.Token >> 24 == 6, "method and its MethodDef token")
local data = dc:getTypeDefData(module, klass)
local names = {{}}
for _, f in ipairs(data.Fields) do names[f.Name] = f end
assert(data.ClassName == "Wolf.Game.Player" and names.Health.Offset == fields.Health.offset and names.Lives.Address, "type data")
assert(dc:getAddressData(player).ClassName == "Wolf.Game.Player", "address data")
assert(dc:enumAllObjectsOfType(module, klass)[1] == player, "objects of a type")
assert(getDotNetDataCollector():getTypeDefParent(module, klass).TypedefToken == typedef.Extends, "parent")
-- injectDotNetDLL: an assembly loaded into the game runs its static method.
assert(injectDotNetDLL("{inject}", "Wolf.Inject.Entry", "Run", "20") == 41, "injectDotNetDLL")
local none, why = injectDotNetDLL("{inject}", "Wolf.Inject.Entry", "Throw", "boom")
assert(none == nil and why:find("exception"), "an exception is reported")
assert(injectDotNetDLL("{inject}", "Wolf.Inject.Missing", "Run", "1") == nil, "a missing class")
print("LUA_NATIVE_MONO_OK")
'''


def exercise(label, command, cli, cwd):
    game = subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines = queue.Queue()
    threading.Thread(target=reader, args=(game.stdout, lines), daemon=True).start()
    try:
        if not wait_for(lines, "READY", 30):
            check(f"{label}: the game starts", False)
            return
        for run, (health, lives) in enumerate(((777, 9), (555, 4))):
            script = SCRIPT.format(pid=game.pid, lives=lives, health=health, second="true" if run else "false",
                                   inject=str(cwd / "Inject.dll"))
            lua = subprocess.run([str(cli), "lua", "-e", script], capture_output=True, text=True, timeout=120)
            check(f"{label}: run {run + 1}: classes, methods, fields, statics and symbols",
                  lua.returncode == 0 and "LUA_NATIVE_MONO_OK" in lua.stdout, lua.stdout + lua.stderr)
            check(f"{label}: run {run + 1}: the game sees the changed fields",
                  wait_for(lines, f"health {health} lives {lives}", 15))
        smoke = cli.parent / "gui_unity_smoke"
        if smoke.exists():
            gui = subprocess.run([str(smoke), "--mono", str(game.pid)], capture_output=True, text=True, timeout=120,
                                 env={**os.environ, "QT_QPA_PLATFORM": "offscreen"})
            check(f"{label}: the Unity browser lists the class, fields, statics and the live object",
                  gui.returncode == 0 and "GUI_UNITY_MONO_SMOKE OK" in gui.stdout, gui.stdout + gui.stderr)
        check(f"{label}: the game keeps running", game.poll() is None)
    finally:
        game.kill()
        game.wait()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=pathlib.Path)
    args = parser.parse_args()
    mono, mcs = shutil.which("mono"), shutil.which("mcs")
    if not mono or not mcs:
        print("NATIVE_MONO_RESULT=SKIPPED (mono and mcs are needed)")
        return 0
    cli = (args.build / "wolfce-cli").resolve()
    runtime = next((p for p in (pathlib.Path("/usr/lib/libmonosgen-2.0.so.1"),
                                pathlib.Path("/usr/lib/x86_64-linux-gnu/libmonosgen-2.0.so.1")) if p.exists()), None)
    with tempfile.TemporaryDirectory() as temp:
        work = pathlib.Path(temp)
        subprocess.run([mcs, "-target:library", "-out:" + str(work / "Assembly-CSharp.dll"), str(here / "native_mono_game.cs")],
                       check=True)
        (work / "launch.cs").write_text("public static class Launcher { public static void Main() { Wolf.Game.Program.Main(); } }\n")
        subprocess.run([mcs, "-r:" + str(work / "Assembly-CSharp.dll"), "-out:" + str(work / "game.exe"), str(work / "launch.cs")],
                       check=True)
        subprocess.run([mcs, "-target:library", "-r:" + str(work / "Assembly-CSharp.dll"), "-out:" + str(work / "Inject.dll"),
                        str(here / "native_mono_inject.cs")], check=True)
        exercise("mono-sgen", [mono, "game.exe"], cli, work)
        # Mono built into a program named for the game, as FNA and MonoGame
        # games ship it (Terraria.bin.x86_64, Celeste.bin.x86_64).
        shutil.copy(pathlib.Path(mono).resolve(), work / "Game.bin.x86_64")
        exercise("Mono built into Game.bin.x86_64", [str(work / "Game.bin.x86_64"), "game.exe"], cli, work)
        if runtime:
            subprocess.run(["cc", "-O1", "-o", str(work / "host"), str(here / "mono_embed_fixture.c"), "-ldl"], check=True)
            shutil.copy(runtime.resolve(), work / "libmonobdwgc-2.0.so")
            exercise("libmonobdwgc-2.0.so loaded privately",
                     [str(work / "host"), str(work / "libmonobdwgc-2.0.so"), "game.exe", "x", str(runtime.parent), "/etc"],
                     cli, work)
        else:
            check("libmonosgen-2.0.so.1 for the embedded run", False)
    print(f"NATIVE_MONO_RESULT={'PASSED' if not failures else 'FAILED'} failed={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

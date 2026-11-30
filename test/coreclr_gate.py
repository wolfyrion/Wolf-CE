#!/usr/bin/env python3
"""Cheat Engine's .NET data collector on a .NET (CoreCLR) game.

Builds test/coreclr_game.cs with the .NET SDK (a stand-in for a game such as
Stardew Valley on .NET), runs it, and in `wolfce-cli lua` reads it through
getDotNetDataCollector: the game's module, the class, its parent, fields with
their offsets, static fields' addresses, the live object, a method's code and
getAddressData. Then it changes a static and an instance field the game
prints. The collector runs the game's own libmscordaccore.so in
wolfce-dotnet-helper. Skipped without the dotnet command.

Usage: test/coreclr_gate.py <build-dir>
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
    print(f"CORECLR_CHECK {'OK' if ok else 'FAILED'}: {name}")
    if not ok:
        failures += 1
        if detail:
            print(detail.strip()[-3000:])


def reader(stream, lines):
    for line in stream:
        lines.put(line.rstrip("\n"))


def wait_for(lines, wanted, seconds):
    try:
        while True:
            if lines.get(timeout=seconds) == wanted:
                return True
    except queue.Empty:
        return False


SCRIPT = r'''
openProcess({pid})
local dc = getDotNetDataCollector()
assert(dc.Attached, "attached")
assert(#dc:enumDomains() >= 1, "domains")
local module
for _, m in ipairs(dc:enumModuleList(dc:enumDomains()[1].DomainHandle)) do
  if m.Name == "fixture" then module = m.ModuleHandle end
end
assert(module, "the game's module")
local player, actor
for _, t in ipairs(dc:enumTypeDefs(module)) do
  if t.Name == "Wolf.Game.Player" then player = t end
  if t.Name == "Wolf.Game.Actor" then actor = t end
end
assert(player and actor and player.Extends == actor.TypeDefToken, "the class and what it extends")
assert(dc:getTypeDefParent(module, player.TypeDefToken).TypedefToken == actor.TypeDefToken, "parent")
local nested = false
for _, t in ipairs(dc:enumTypeDefs(module)) do nested = nested or t.Name == "Wolf.Game.Player+Inventory" end
assert(nested, "a nested class")
local data = dc:getTypeDefData(module, player.TypeDefToken)
local f = {{}}
for _, x in ipairs(data.Fields) do f[x.Name] = x end
assert(data.ClassName == "Wolf.Game.Player" and f.Health and f.Gold and f.Level and f.Lives and f.Main, "fields")
assert(f.Lives.IsStatic and f.Lives.Address and not f.Health.IsStatic, "static and instance fields")
assert(readInteger(f.Lives.Address) == {lives_before}, "a static field's value")
local main = readQword(f.Main.Address)
assert(main and main ~= 0, "a static reference")
assert(readInteger(main + f.Health.Offset) == {health_before} and readQword(main + f.Gold.Offset) == 4242 and
       readInteger(main + f.Level.Offset) == 7, "instance fields at their offsets (and the parent's)")
assert(dc:getAddressData(main).ClassName == "Wolf.Game.Player", "getAddressData")
local objects = dc:enumAllObjectsOfType(module, player.TypeDefToken)
assert(#objects == 1 and objects[1] == main, "the one live object: " .. #objects)
local code
for _, m in ipairs(dc:getTypeDefMethods(module, player.TypeDefToken)) do
  if m.Name == "TakeDamage" then code = m.NativeCode end
end
assert(code and code ~= 0, "a method's compiled code")
writeInteger(f.Lives.Address, {lives})
writeInteger(main + f.Health.Offset, {health})
print("LUA_CORECLR_OK")
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=pathlib.Path)
    args = parser.parse_args()
    dotnet = shutil.which("dotnet")
    if not dotnet:
        print("CORECLR_RESULT=SKIPPED (the dotnet command is needed)")
        return 0
    cli = (args.build / "wolfce-cli").resolve()
    with tempfile.TemporaryDirectory() as temp:
        work = pathlib.Path(temp) / "fixture"
        env = {**os.environ, "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1",
               "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1"}
        made = subprocess.run([dotnet, "new", "console", "-o", str(work), "--force"], capture_output=True, text=True, env=env)
        if made.returncode != 0:
            check("the .NET SDK makes a project", False, made.stdout + made.stderr)
            return 1
        (work / "Program.cs").unlink()
        shutil.copy(here / "coreclr_game.cs", work / "Game.cs")
        built = subprocess.run([dotnet, "build", "-c", "Release", "-o", str(work / "out")], cwd=work,
                               capture_output=True, text=True, env=env)
        if built.returncode != 0:
            check("the game builds", False, built.stdout + built.stderr)
            return 1
        game = subprocess.Popen([dotnet, str(work / "out" / "fixture.dll")], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, env=env)
        lines = queue.Queue()
        threading.Thread(target=reader, args=(game.stdout, lines), daemon=True).start()
        try:
            check("the game starts", wait_for(lines, "READY", 60))
            before = (100, 3)
            for run, (health, lives) in enumerate(((77, 9), (55, 4))):
                script = SCRIPT.format(pid=game.pid, health=health, lives=lives,
                                       health_before=before[0], lives_before=before[1])
                lua = subprocess.run([str(cli), "lua", "-e", script], capture_output=True, text=True, timeout=180)
                check(f"run {run + 1}: domains, modules, classes, fields, statics, objects and methods",
                      lua.returncode == 0 and "LUA_CORECLR_OK" in lua.stdout, lua.stdout + lua.stderr)
                check(f"run {run + 1}: the game sees the changed fields", wait_for(lines, f"health {health} lives {lives}", 15))
                before = (health, lives)
            smoke = cli.parent / "gui_unity_smoke"
            if smoke.exists():
                gui = subprocess.run([str(smoke), "--dotnet", str(game.pid)], capture_output=True, text=True, timeout=180,
                                     env={**os.environ, "QT_QPA_PLATFORM": "offscreen"})
                check("the Unity browser lists the .NET class, its fields, a static and the live object",
                      gui.returncode == 0 and "GUI_UNITY_DOTNET_SMOKE OK" in gui.stdout, gui.stdout + gui.stderr)
            check("the game keeps running", game.poll() is None)
        finally:
            game.kill()
            game.wait()
    print(f"CORECLR_RESULT={'PASSED' if not failures else 'FAILED'} failed={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

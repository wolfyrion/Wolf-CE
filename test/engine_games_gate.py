#!/usr/bin/env python3
"""Games on free engines, made for the test, through the CLI, Lua and GUI.

usage: engine_games_gate.py WOLFCE_DIR [--engine pygame ...] [--report JSON]

Runs inside test/engines/Containerfile (tools/check-engines.sh) with
CAP_SYS_PTRACE; the engines are Arch Linux's packages. Each engine runs its
test game from test/engines under Xvfb, and Wolf CE must read the game's own
variables the way that engine keeps them, see a counter move, write a value
the engine lets be written in place, and show them in the GUI. Each has a
refusal case.

  pygame:   test/engines/pygame_game.py; the game's globals in __main__
            (analysis/python_reader), the Ren'Py / Python browser and the
            Appearance Finder (gui_engines_smoke --python PID __main__).
  monogame, fna: test/engines/xna_game, one XNA game built on MonoGame
            (DesktopGL, from NuGet) and on FNA (its release, FNA-<v>.zip in
            WOLFCE_DIR/../dl, with FNA3D and FAudio built from it), on .NET:
            the player's class and fields through Lua's
            getDotNetDataCollector, find_appearance and set_appearance over
            wolfce-cli mcp, and the Appearance Finder (gui_engines_smoke
            --look), each change seen by the game itself.
  love:     test/engines/love_game on Arch Linux's love (LÖVE 11 on LuaJIT
            2.1): its globals and the player table through wolfce-cli luajit
            and Lua's luajitVariables (analysis/luajit_reader), numbers and a
            boolean written in place, find_appearance and set_appearance,
            the LÖVE / Lua browser and the Appearance Finder
            (gui_engines_smoke --luajit).
  godotcs:  test/godot_csharp_probe, a Godot 4 C# game (Godot.NET.Sdk from
            NuGet) on Godot's official .NET build (WOLFCE_GODOT_MONO, the
            binary): its Player class through Lua's getDotNetDataCollector,
            find_appearance and set_appearance, and the Appearance Finder.
  defold:   test/engines/defold_game built with Defold's bob.jar (its GitHub
            release, bob-<v>.jar in WOLFCE_DIR/../dl; Java 25) and run on its
            dmengine (LuaJIT 2.1): the same checks as LÖVE.
"""
import argparse
import json
import os
import pathlib
import queue
import re
import shutil
import subprocess
import sys
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("wolfce", type=pathlib.Path)
    parser.add_argument("--engine", action="append", choices=["pygame", "monogame", "fna", "love", "defold", "godotcs"])
    parser.add_argument("--report", type=pathlib.Path)
    args = parser.parse_args()
    engines = args.engine or ["pygame", "monogame", "fna", "love", "defold"] + (["godotcs"] if os.environ.get("WOLFCE_GODOT_MONO") else [])
    cli = str(args.wolfce / "bin" / "wolfce-cli")
    smoke = str(args.wolfce / "bin" / "gui_engines_smoke")
    libs = f"{args.wolfce / 'lib'}:{args.wolfce / 'lib64'}"
    results, failures = {}, 0
    xvfb = subprocess.Popen(["Xvfb", ":8", "-screen", "0", "1024x768x24"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    env = dict(os.environ, DISPLAY=":8", SDL_AUDIODRIVER="dummy", HOME="/tmp")

    def run(*argv, timeout=180):
        done = subprocess.run([cli, *map(str, argv)], capture_output=True, text=True, timeout=timeout)
        return done.returncode, done.stdout + done.stderr

    def python_variables(pid, module):
        code, out = run("python", pid, module)
        found = {}
        for line in out.splitlines():
            m = re.match(r"^  (\S+)\s+(\S+)\s+(.*?)(?:  \(double at (0x[0-9a-f]+)\))?$", line)
            if m:
                found[m.group(1)] = (m.group(2), m.group(3).strip(), m.group(4))
        return code, out, found

    for engine in engines:
        checks = {}

        def check(title, ok, detail=""):
            nonlocal failures
            checks[title] = bool(ok)
            print(f"  {engine}: {title}: {'OK' if ok else 'FAILED'}", flush=True)
            if not ok:
                failures += 1
                if detail:
                    print(str(detail)[-2500:], flush=True)
            return bool(ok)

        if engine == "pygame":
            game = subprocess.Popen([sys.executable, str(HERE / "engines" / "pygame_game.py")], env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            try:
                pid, seen = None, []
                for _ in range(50):  # pygame may warn first
                    line = game.stdout.readline()
                    if not line:
                        break
                    seen.append(line)
                    words = line.split()
                    if len(words) == 2 and words[0] == "PYGAME_READY":
                        pid = int(words[1])
                        break
                check("the game runs", pid is not None, "".join(seen))
                if not pid:
                    continue
                code, out, found = python_variables(pid, "__main__")
                want = {"money": ("int", "1234"), "affection": ("int", "7"), "hair_color": ("str", "auburn"),
                        "has_key": ("bool", "True"), "wolf_marker": ("int", "31337")}
                check("wolfce-cli python reads the game's globals: ints, a string, a bool and a float",
                      code == 0 and all(found.get(k, ("", ""))[:2] == v for k, v in want.items()) and
                      found.get("skin_tone", ("",))[0] == "float", out)
                first = int(found.get("frames", ("", "0"))[1] or 0)
                time.sleep(1.5)
                _, out2, later = python_variables(pid, "__main__")
                check("the frame counter is read as it moves", int(later.get("frames", ("", "0"))[1] or 0) > first, out2)
                wait_for = game_lines(game)
                code, out = run("python", pid, "__main__", "--set", "skin_tone", "0.25")
                check("wolfce-cli python --set changes the float in place and the game shows it (skin_tone 0.5 to 0.25)",
                      code == 0 and wait_for(r"^SKIN 0\.25$"), out)
                refused = run("python", pid, "__main__", "--set", "money", "5")
                _, _, kept = python_variables(pid, "__main__")
                check("an int is refused with the reason (shared, immutable) and keeps its value",
                      refused[0] != 0 and "immutable" in refused[1] and kept.get("money", ("", ""))[1] == "1234", refused[1])
                lua = subprocess.run([cli, "lua", "-e",
                    f"assert(openProcess({pid}))\nlocal v = {{}}\nfor _, x in ipairs(pythonVariables('__main__')) do v[x.Name] = x end\n"
                    "assert(v.money.Value == '1234' and v.hair_color.Value == 'auburn' and v.skin_tone.Address, 'values')\n"
                    "assert(pythonSetValue('__main__', 'skin_tone', 0.75))\n"
                    "local no, why = pythonSetValue('__main__', 'hair_color', 1)\n"
                    "assert(no == nil and tostring(why):find('immutable'), tostring(why))\nprint('LUA_OK')"],
                    capture_output=True, text=True, timeout=300)
                check("Lua pythonVariables reads the globals, pythonSetValue changes the float (the game shows it) and "
                      "refuses a string", "LUA_OK" in lua.stdout and wait_for(r"^SKIN 0\.75$"), lua.stdout + lua.stderr)
                missing = run("python", pid, "no_such_module")
                check("a module that is not there is refused", missing[0] != 0, missing[1])
                gui = subprocess.run([smoke, "--python", str(pid), "__main__"], capture_output=True, text=True, timeout=600,
                                     env=dict(os.environ, QT_QPA_PLATFORM="offscreen", LD_LIBRARY_PATH=libs))
                check("the Ren'Py / Python browser shows the globals and the Appearance Finder finds and changes skin_tone",
                      gui.returncode == 0 and "PYTHON_GUI OK" in gui.stdout, gui.stdout + gui.stderr)
            finally:
                game.kill()
                game.wait()
        if engine == "godotcs":
            godot_csharp(args.wolfce, cli, smoke, libs, env, check)
        if engine in ("love", "defold"):
            lua_game(engine, args.wolfce, cli, smoke, libs, env, check)
        if engine in ("monogame", "fna"):
            xna(engine, args.wolfce, cli, smoke, libs, env, check)
        results[engine] = checks
    xvfb.kill()
    if args.report:
        args.report.write_text(json.dumps(results, indent=2) + "\n")
    print("ENGINE_GAMES " + ("OK" if not failures else f"FAILED ({failures})"))
    return 1 if failures else 0


def mcp(cli, *flags):
    server = subprocess.Popen([cli, "mcp", *flags], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True)
    ids = [0]

    def rpc(method, params=None):
        ids[0] += 1
        server.stdin.write(json.dumps({"jsonrpc": "2.0", "id": ids[0], "method": method, "params": params or {}}) + "\n")
        server.stdin.flush()
        return json.loads(server.stdout.readline())

    rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "gate", "version": "1"}})
    server.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")

    def tool(name, **arguments):
        result = rpc("tools/call", {"name": name, "arguments": arguments})["result"]
        return result.get("isError", False), result["content"][0]["text"]
    return server, tool


def game_lines(game):
    """A queue of the game's output lines and a wait_for(pattern, seconds) over it."""
    lines = queue.Queue()
    threading.Thread(target=lambda: [lines.put(l.rstrip("\n")) for l in game.stdout], daemon=True).start()

    def wait_for(pattern, seconds=20):
        end = time.time() + seconds
        while time.time() < end:
            try:
                line = lines.get(timeout=max(0.1, end - time.time()))
            except queue.Empty:
                break
            if re.search(pattern, line):
                return line
        return None
    return wait_for


def lua_game(engine, wolfce, cli, smoke, libs, env, check):
    if engine == "love":
        command, cwd, name = ["love", str(HERE / "engines" / "love_game")], None, "LÖVE"
    else:
        root = wolfce.parent
        jars = sorted((root / "dl").glob("bob-*.jar"))
        if not check("Defold's bob.jar is there", jars, f"no bob-*.jar in {root / 'dl'}"):
            return
        work = root / "defold"
        shutil.rmtree(work, ignore_errors=True)
        shutil.copytree(HERE / "engines" / "defold_game", work / "project")
        built = subprocess.run(["java", "-jar", str(jars[-1]), "--root", "project", "--platform", "x86_64-linux", "--archive",
                                "--bundle-output", "out", "--variant", "debug", "build", "bundle"],
                               cwd=work, capture_output=True, text=True, env=env, timeout=900)
        games = list((work / "out").glob("*/*.x86_64"))
        if not check("the game builds and bundles with bob.jar", built.returncode == 0 and games,
                     built.stdout[-3000:] + built.stderr[-3000:]):
            return
        command, cwd, name = [str(games[0])], str(games[0].parent), "Defold"
    game = subprocess.Popen(command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    wait_for = game_lines(game)

    def luajit(*argv):
        done = subprocess.run([cli, "luajit", str(game.pid), *argv], capture_output=True, text=True, timeout=120)
        found = {}
        for line in done.stdout.splitlines():
            m = re.match(r"^  (\S+)\s+(\S+)\s+(.*?)(?:  \(at (0x[0-9a-f]+)\))?$", line)
            if m:
                found[m.group(1)] = (m.group(2), m.group(3).strip(), m.group(4))
        return done.returncode, done.stdout + done.stderr, found

    try:
        if not check(f"the game runs ({name} under Xvfb)", wait_for(r"(LOVE|DEFOLD)_READY$", 90) and wait_for(r" frames 30$", 30)):
            return
        code, out, found = luajit()
        want = {"money": ("number", "1234"), "affection": ("number", "7"), "hair_color": ("string", "auburn"),
                "skin_tone": ("number", "0.5"), "has_key": ("boolean", "true"), "wolf_marker": ("number", "31337"),
                "player": ("table", None), "inventory": ("table", None)}
        check("wolfce-cli luajit reads the globals: numbers, a string, a boolean and tables",
              code == 0 and all(k in found and found[k][0] == t and (v is None or found[k][1] == v) for k, (t, v) in want.items()), out)
        code, out, player = luajit("player")
        check("wolfce-cli luajit reads the player table",
              code == 0 and player.get("name", ("",))[:2] == ("string", "Wolf") and player.get("height", ("", ""))[1] == "1.75", out)
        _, out2, later = luajit()
        check("the frame counter is read as it moves", int(later.get("frames", ("", "0"))[1]) > int(found.get("frames", ("", "0"))[1]), out2)
        code, out, _ = luajit("player", "--set", "skin_tone", "0.25")
        check("wolfce-cli luajit --set changes player.skin_tone and the game shows it", code == 0 and wait_for(r"skin 0\.25 "), out)
        refused = [luajit("--set", "hair_color", "red"), luajit("no_such_table"), luajit("--set", "money", "lots")]
        check("a string, a table that is not there and a value that is not a number are refused",
              all(r[0] != 0 for r in refused), "\n".join(r[1] for r in refused))
        lua = subprocess.run([cli, "lua", "-e",
            f"assert(openProcess({game.pid}))\nlocal v = {{}}\nfor _, x in ipairs(luajitVariables()) do v[x.Name] = x end\n"
            "assert(v.money.Value == '1234' and v.player.Table and v.has_key.Address, 'globals')\n"
            "local p = {}\nfor _, x in ipairs(luajitVariables('player')) do p[x.Name] = x end\n"
            "assert(p.skin_tone.Value == '0.25' and p.name.Value == 'Wolf', 'player')\n"
            "assert(luajitSetValue(v.money.Address, 99999))\nassert(not luajitSetValue(v.money.Address, 'x'))\n"
            "assert(luajitVariables('nope') == nil)\nprint('LUA_OK')"], capture_output=True, text=True, timeout=120)
        check("Lua luajitVariables and luajitSetValue read and change the game", "LUA_OK" in lua.stdout and wait_for(r" money 99999 "),
              lua.stdout + lua.stderr)
        server, tool = mcp(cli, "--allow-writes")
        try:
            tool("attach", target=str(game.pid))
            error, found = tool("find_appearance")
            fields = json.loads(found).get("fields", []) if not error else []
            skin = next((f for f in fields if f.get("field") == "skin_tone" and f.get("class") == "player"), None)
            check("find_appearance (wolfce-cli mcp) finds player.skin_tone", skin is not None, found)
            if skin:
                error, written = tool("set_appearance", index=skin["index"], value="0.4")
                check("set_appearance changes it and the game shows it", not error and wait_for(r"skin 0\.40 "), written)
        finally:
            server.kill()
        gui = subprocess.run([smoke, "--luajit", str(game.pid)], capture_output=True, text=True, timeout=600,
                             env=dict(os.environ, QT_QPA_PLATFORM="offscreen", LD_LIBRARY_PATH=libs))
        check("the LÖVE / Lua browser and the Appearance Finder read and change the game",
              gui.returncode == 0 and "LUAJIT_GUI OK" in gui.stdout, gui.stdout + gui.stderr)
        check("the game shows the GUI's changes", wait_for(r"skin 0\.75 money 4321 has_key false "))
        check("the game keeps running", game.poll() is None)
    finally:
        game.kill()
        game.wait()


GODOT_CS_LUA = r'''
assert(openProcess({pid}))
assert(wolfceIsCoreClr(), "Godot's .NET runtime")
local dc = getDotNetDataCollector()
local module
for _, m in ipairs(dc:enumModuleList(dc:enumDomains()[1].DomainHandle)) do
  if m.Name == "WolfProbeCs" then module = m.ModuleHandle end
end
assert(module, "the game's assembly, loaded from bytes, by its name")
local player
for _, t in ipairs(dc:enumTypeDefs(module)) do if t.Name == "Player" then player = t end end
assert(player, "the Player class")
local f = {{}}
for _, x in ipairs(dc:getTypeDefData(module, player.TypeDefToken).Fields) do f[x.Name] = x end
assert(f.Health and f.Money and f.SkinTone and f.HairColor and f.Hero and f.Hero.IsStatic, "fields")
local hero = readQword(f.Hero.Address)
assert(hero and hero ~= 0, "the static Hero")
assert(readInteger(hero + f.Health.Offset) == 4242 and readInteger(hero + f.Money.Offset) == 1234, "ints")
assert(math.abs(readFloat(hero + f.SkinTone.Offset) - 0.5) < 1e-6, "SkinTone")
local objects = dc:enumAllObjectsOfType(module, player.TypeDefToken)
assert(#objects == 1 and objects[1] == hero, "the one live Player")
writeInteger(hero + f.Health.Offset, 9999)
print("LUA_GODOT_CS_OK")
'''


def godot_csharp(wolfce, cli, smoke, libs, env, check):
    godot = os.environ["WOLFCE_GODOT_MONO"]
    root = wolfce.parent
    work = root / "godotcs"
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(HERE / "godot_csharp_probe", work)
    denv = dict(env, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1", NUGET_PACKAGES=str(root / "nuget"))
    built = subprocess.run(["dotnet", "build", "-c", "Debug"], cwd=work, capture_output=True, text=True, env=denv, timeout=900)
    if not check("the C# game builds with Godot.NET.Sdk from NuGet", built.returncode == 0, built.stdout + built.stderr):
        return
    line_buffered = ["stdbuf", "-oL"] if shutil.which("stdbuf") else []
    game = subprocess.Popen(line_buffered + [godot, "--headless", "--path", str(work)], env=denv,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    wait_for = game_lines(game)
    try:
        ready = wait_for(r"^CSHARP_READY \d+$", 90)
        if not check("the game runs on Godot's .NET build", ready):
            return
        pid = int(ready.split()[1])
        time.sleep(1)
        lua = subprocess.run([cli, "lua", "-e", GODOT_CS_LUA.format(pid=pid)], capture_output=True, text=True, timeout=300)
        check("Lua getDotNetDataCollector: the game's assembly (loaded from bytes), the Player class, its fields and the live object",
              "LUA_GODOT_CS_OK" in lua.stdout, lua.stdout + lua.stderr)
        check("the game sees the health Lua wrote", wait_for(r"^health 9999$"))
        server, tool = mcp(cli, "--allow-writes")
        try:
            tool("attach", target=str(pid))
            error, found = tool("find_appearance")
            fields = json.loads(found).get("fields", []) if not error else []
            skin = next((f for f in fields if f.get("field") == "SkinTone"), None)
            hair = next((f for f in fields if f.get("field") == "HairColor"), None)
            check("find_appearance (wolfce-cli mcp) finds the player's SkinTone, and HairColor as Godot's four floats",
                  skin is not None and hair is not None and "floats" in hair.get("type", "") and
                  hair.get("value", "").startswith("(0.65"), found)
            if skin:
                error, written = tool("set_appearance", index=skin["index"], value="0.25")
                check("set_appearance changes it and the game shows it", not error and wait_for(r"^skin 0\.25$"), written)
        finally:
            server.kill()
        server, tool = mcp(cli)
        try:
            tool("attach", target=str(pid))
            tool("find_appearance")
            error, refused = tool("set_appearance", index=0, value="0.9")
            check("set_appearance is refused without --allow-writes", error and "writes are disabled" in refused, refused)
        finally:
            server.kill()
        gui = subprocess.run([smoke, "--look", str(pid), "SkinTone", "0.75"], capture_output=True, text=True, timeout=600,
                             env=dict(os.environ, QT_QPA_PLATFORM="offscreen", LD_LIBRARY_PATH=libs))
        check("the Appearance Finder finds SkinTone and changes it", gui.returncode == 0 and "LOOK_GUI OK" in gui.stdout,
              gui.stdout + gui.stderr)
        check("the game shows the GUI's change", wait_for(r"^skin 0\.75$"))
        check("the game keeps running", game.poll() is None)
    finally:
        game.kill()
        game.wait()


DOTNET_LUA = r'''
assert(openProcess({pid}))
assert(wolfceIsCoreClr(), "a .NET game")
local dc = getDotNetDataCollector()
local module
for _, m in ipairs(dc:enumModuleList(dc:enumDomains()[1].DomainHandle)) do
  if m.Name == "WolfPack" then module = m.ModuleHandle end
end
assert(module, "the game's module")
local types = {{}}
for _, t in ipairs(dc:enumTypeDefs(module)) do types[t.Name] = t end
assert(types["WolfPack.Player"] and types["WolfPack.WolfGame"], "the game's classes")
local function fields(t)
  local f = {{}}
  for _, x in ipairs(dc:getTypeDefData(module, t.TypeDefToken).Fields) do f[x.Name] = x end
  return f
end
local p, g = fields(types["WolfPack.Player"]), fields(types["WolfPack.WolfGame"])
assert(p.SkinTone and p.HairColor and p.Money and g.Hero.IsStatic and g.Frames.IsStatic, "fields")
local hero = readQword(g.Hero.Address)
assert(hero and hero ~= 0, "the static Hero")
assert(readInteger(hero + p.Money.Offset) == 1234, "Money")
assert(math.abs(readFloat(hero + p.SkinTone.Offset) - 0.5) < 1e-6, "SkinTone")
local hair = readBytes(hero + p.HairColor.Offset, 4, true)
assert(hair[1] == 165 and hair[2] == 42 and hair[3] == 42, "HairColor, XNA's packed RGBA")
local frames = readInteger(g.Frames.Address)
sleep(500)
assert(readInteger(g.Frames.Address) > frames, "the frame counter moves")
local objects = dc:enumAllObjectsOfType(module, types["WolfPack.Player"].TypeDefToken)
assert(#objects == 1 and objects[1] == hero, "the one live Player")
writeInteger(hero + p.Money.Offset, 99999)
print("LUA_DOTNET_OK")
'''


def xna(engine, wolfce, cli, smoke, libs, env, check):
    root = wolfce.parent
    work = root / engine
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    source = HERE / "engines" / "xna_game"
    project = "WolfPack.MonoGame.csproj" if engine == "monogame" else "WolfPack.FNA.csproj"
    for name in ("Game.cs", project):
        shutil.copy(source / name, work / name)
    denv = dict(env, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1", NUGET_PACKAGES=str(root / "nuget"))
    build = ["dotnet", "build", project, "-c", "Release", "-o", str(work / "out")]
    if engine == "fna":
        releases = sorted((root / "dl").glob("FNA-*.zip"))
        if not check("the FNA release is there", releases, f"no FNA-*.zip in {root / 'dl'}"):
            return
        # Next to the game, not in it (the game's project takes every .cs under it).
        release = root / "fna-release"
        shutil.rmtree(release, ignore_errors=True)
        subprocess.run(["unzip", "-q", str(releases[-1]), "-d", str(release)], check=True)
        native = []
        for lib in ("FNA3D", "FAudio"):
            made = subprocess.run(f"cmake -S FNA/lib/{lib} -B build-{lib} -DCMAKE_BUILD_TYPE=Release && "
                                  f"cmake --build build-{lib} -j2", shell=True, cwd=release, capture_output=True, text=True)
            if not check(f"{lib} builds from the FNA release", made.returncode == 0, made.stdout + made.stderr):
                return
            native.append(str(release / f"build-{lib}"))
        denv["LD_LIBRARY_PATH"] = ":".join(native)
        build.append(f"-p:FNADir={release / 'FNA'}")
    built = subprocess.run(build, cwd=work, capture_output=True, text=True, env=denv, timeout=900)
    if not check(f"the game builds on {'MonoGame from NuGet' if engine == 'monogame' else 'FNA'}",
                 built.returncode == 0, built.stdout + built.stderr):
        return
    game = subprocess.Popen(["dotnet", str(work / "out" / "WolfPack.dll")], env=denv,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines = queue.Queue()
    threading.Thread(target=lambda: [lines.put(l.rstrip("\n")) for l in game.stdout], daemon=True).start()

    def wait_for(pattern, seconds=20):
        end = time.time() + seconds
        while time.time() < end:
            try:
                line = lines.get(timeout=max(0.1, end - time.time()))
            except queue.Empty:
                break
            if re.search(pattern, line):
                return line
        return None

    try:
        ready = wait_for(r"^XNA_READY \d+$", 90)
        # A second of frames first: the runtime loads a type's data as the game first uses it.
        if not check("the game runs (OpenGL under Xvfb)", ready and wait_for(r" frames 30$", 30)):
            return
        pid = game.pid
        lua = subprocess.run([cli, "lua", "-e", DOTNET_LUA.format(pid=pid)], capture_output=True, text=True, timeout=300)
        check("Lua getDotNetDataCollector: the player's class, its fields, the static, XNA's Color and the live object",
              "LUA_DOTNET_OK" in lua.stdout, lua.stdout + lua.stderr)
        check("the game sees the money Lua wrote", wait_for(r"money 99999 "))

        server, tool = mcp(cli, "--allow-writes")
        try:
            tool("attach", target=str(pid))
            error, found = tool("find_appearance")
            fields = json.loads(found).get("fields", []) if not error else []
            names = [f.get("field", f.get("name", "")) for f in fields]
            skin = next((i for i, n in enumerate(names) if "SkinTone" in n), None)
            check("find_appearance (wolfce-cli mcp) finds the player's SkinTone and HairColor",
                  skin is not None and any("HairColor" in n for n in names), found)
            if skin is not None:
                error, written = tool("set_appearance", index=fields[skin].get("index", skin), value="0.25")
                check("set_appearance changes SkinTone and the game shows it", not error and wait_for(r"skin 0\.25 "), written)
        finally:
            server.kill()
        server, tool = mcp(cli)
        try:
            tool("attach", target=str(pid))
            tool("find_appearance")
            error, refused = tool("set_appearance", index=0, value="0.9")
            check("set_appearance is refused without --allow-writes", error and "writes are disabled" in refused, refused)
        finally:
            server.kill()
        gui = subprocess.run([smoke, "--look", str(pid), "SkinTone", "0.75"], capture_output=True, text=True, timeout=600,
                             env=dict(os.environ, QT_QPA_PLATFORM="offscreen", LD_LIBRARY_PATH=libs))
        check("the Appearance Finder finds SkinTone and changes it", gui.returncode == 0 and "LOOK_GUI OK" in gui.stdout,
              gui.stdout + gui.stderr)
        check("the game shows the GUI's change", wait_for(r"skin 0\.75 "))
        check("the game keeps running", game.poll() is None)
    finally:
        game.kill()
        game.wait()


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""wolfce-cli unreal against a process laid out like an Unreal Engine 4.23+/5
game (test/unreal_fixture.c): names, the object list and finding an object
by name and by full name, a class's properties, and both tables found
without their addresses."""
import pathlib, subprocess, sys, tempfile

build = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "build").resolve()
cli = str(build / "wolfce-cli")
failed = 0


def check(name, ok, detail=""):
    global failed
    print(f"UNREAL_GATE_CHECK {'OK' if ok else 'FAILED'}: {name}" + ("" if ok else f" ({detail})"))
    failed += 0 if ok else 1


with tempfile.TemporaryDirectory() as temp:
    fixture = pathlib.Path(temp) / "unreal_fixture"
    subprocess.run(["gcc", "-O1", "-o", str(fixture), str(pathlib.Path(__file__).parent / "unreal_fixture.c")], check=True)
    game = subprocess.Popen([str(fixture)], stdout=subprocess.PIPE, text=True)
    try:
        names, objects = game.stdout.readline().split()
        base = [cli, "unreal", str(game.pid), "--names", "0x" + names, "--objects", "0x" + objects]
        run = lambda *extra: subprocess.run(base + list(extra), capture_output=True, text=True, timeout=30)
        listed = run()
        check("the object list shows full names", listed.returncode == 0 and "objects: 11" in listed.stdout and
              "Function /Script/Engine.Actor.K2_GetActorLocation" in listed.stdout and
              "Class /Script/Engine.Actor" in listed.stdout, listed.stdout + listed.stderr)
        by_name = run("--find", "K2_GetActorLocation")
        check("--find by name", by_name.returncode == 0 and
              len([l for l in by_name.stdout.splitlines() if not l.startswith("layout ")]) == 2, by_name.stdout + by_name.stderr)
        by_full = run("--find", "Class /Script/Engine.Actor")
        check("--find by full name", by_full.returncode == 0 and "Class /Script/Engine.Actor" in by_full.stdout,
              by_full.stdout + by_full.stderr)
        props = run("--properties", "Pawn")
        lines = [l for l in props.stdout.splitlines() if not l.startswith("layout ")]
        check("--properties lists own then inherited", props.returncode == 0 and len(lines) == 4 and
              "0x02a0        FloatProperty      Pawn.Health  (4 bytes)" in lines[1] and "Pawn.Speed[3]  (12 bytes)" in lines[2] and
              "Actor.RootComponent" in lines[3], props.stdout + props.stderr)
        live = run("--instances", "Package")
        check("--instances lists the live objects of a class", live.returncode == 0 and
              "Package /Script/CoreUObject" in live.stdout and "live object(s)" in live.stdout, live.stdout + live.stderr)
        found = run("--search", "actor")
        check("--search finds classes by part of their name", found.returncode == 0 and
              "Class /Script/Engine.Actor" in found.stdout and "Function" not in found.stdout, found.stdout + found.stderr)
        script = f'''
            assert(openProcess({game.pid}))
            local g = assert(unrealGlobals())
            assert(g.Names == 0x{names} and g.Objects == 0x{objects} and g.NameTable == "FNamePool" and
                   g.EngineVersion == "++UE5+Release-5.3", "globals")
            local actor = assert(unrealFindClass("Actor"))
            assert(unrealObjectName(actor) == "Class /Script/Engine.Actor", "name")
            local pawn = assert(unrealFindClass("Pawn"))
            local offset, bit = unrealOffset("Pawn", "Health")
            assert(offset == 0x2a0 and bit == nil, "offset")
            assert(unrealOffset("Pawn", "RootComponent") == 0x130, "inherited offset")
            assert(unrealOffset("Pawn", "NoSuchField") == nil and unrealFindClass("NoSuchClass") == nil, "missing")
            local props = unrealProperties(pawn)
            assert(#props == 3 and props[1].Name == "Health" and props[1].Type == "FloatProperty" and props[2].Count == 3, "props")
            local packages = unrealInstances("Package")
            assert(#packages >= 2 and unrealInstance("Package") == packages[1], "instances")
            local found = unrealSearch("act")
            assert(#found >= 1 and found[1].Name == "Actor", "search")
            assert(unrealFindObject("/Script/Engine") ~= nil, "object")
            local again = unrealGlobals(0x{names}, 0x{objects})
            assert(again.Names == 0x{names}, "by hand")
            assert(unrealGlobals(0x{objects}, 0x{names}) == nil, "swapped")
            local first = unrealInstances("Pawn")
            local at, count = unrealRegister("Pawn", "pawn")
            assert(#first == 1, "one live pawn")
            do
                assert(at == first[1] and count == 4 and getAddress("pawn.Health") == at + 0x2a0 and
                       getAddress("pawn.RootComponent+4") == at + 0x134, "register")
                unrealUnregister("pawn")
                assert(not pcall(getAddress, "pawn.Health"), "unregister")
            end
            assert(not pcall(unrealRegister, "Pawn", "bad name"), "symbol name")
            local player, playerClass, controller = unrealPlayer()
            assert(player == first[1] and playerClass == "Pawn" and controller ~= nil and unrealPlayer(2) == nil, "player")
            print("LUA_UNREAL_OK")
        '''
        lua = subprocess.run([cli, "lua", "-e", script], capture_output=True, text=True, timeout=120)
        check("Lua finds classes, offsets, properties and live objects by name", lua.returncode == 0 and
              "LUA_UNREAL_OK" in lua.stdout, lua.stdout + lua.stderr)
        # The AI Assistant's tools over MCP: classes by part of their name,
        # then a class's properties and live objects.
        import json
        server = subprocess.Popen([cli, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True)
        try:
            ids = [0]
            def rpc(method, params=None, notify=False):
                message = {"jsonrpc": "2.0", "method": method}
                if params is not None:
                    message["params"] = params
                if not notify:
                    ids[0] += 1
                    message["id"] = ids[0]
                server.stdin.write(json.dumps(message) + "\n")
                server.stdin.flush()
                return None if notify else json.loads(server.stdout.readline())
            def tool(name, **arguments):
                result = rpc("tools/call", {"name": name, "arguments": arguments})["result"]
                return result.get("isError", False), json.loads(result["content"][0]["text"])
            rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "unreal_gate", "version": "1"}})
            rpc("notifications/initialized", notify=True)
            tools = {t["name"] for t in rpc("tools/list")["result"]["tools"]}
            error, attached = tool("attach", target=str(game.pid))
            error1, classes = tool("unreal_classes", search="paw")
            error2, pawn = tool("unreal_class", **{"class": "Pawn"})
            error3, missing = tool("unreal_class", **{"class": "NoSuchClass"})
            check("the agent tools find classes, properties and live objects",
                  {"unreal_classes", "unreal_class"} <= tools and not error and not error1 and not error2 and error3 and
                  [c["name"] for c in classes["classes"]] == ["Pawn"] and
                  pawn["properties"][0]["name"] == "Health" and pawn["properties"][0]["offset"] == "0x2a0" and
                  len(pawn["live_objects"]) == 1, json.dumps([attached, classes, pawn, missing])[:600])
        finally:
            server.kill()
        no_class = run("--properties", "NoSuchClass")
        check("--properties of a missing class fails", no_class.returncode == 1 and "no class named" in no_class.stderr)
        auto = subprocess.run([cli, "unreal", str(game.pid), "--find", "K2_GetActorLocation"],
                              capture_output=True, text=True, timeout=60)
        check("GNames and GObjects found without addresses", auto.returncode == 0 and
              f"GNames 0x{names} (FNamePool), GObjects 0x{objects}" in auto.stdout and
              "engine ++UE5+Release-5.3" in auto.stdout and
              "Function /Script/Engine.Actor.K2_GetActorLocation" in auto.stdout, auto.stdout + auto.stderr)
        # All writable memory is searched only when asked (--all-memory): that
        # search crashed Remnant: From the Ashes under Proton.
        no_module = subprocess.run([cli, "unreal", str(game.pid), "--module", "no-such-module.so"],
                                   capture_output=True, text=True, timeout=120)
        check("an unknown --module does not search all memory unasked, and says how to",
              no_module.returncode == 1 and "--all-memory" in no_module.stderr, no_module.stdout + no_module.stderr)
        all_memory = subprocess.run([cli, "unreal", str(game.pid), "--module", "no-such-module.so", "--all-memory"],
                                    capture_output=True, text=True, timeout=120)
        check("with --all-memory an unknown --module searches all writable memory and still finds them",
              all_memory.returncode == 0 and f"GObjects 0x{objects}" in all_memory.stdout, all_memory.stdout + all_memory.stderr)
        missing = run("--find", "NoSuchObject")
        check("a name that is not there fails", missing.returncode == 1 and "no object named" in missing.stderr)
        one = subprocess.run([cli, "unreal", str(game.pid), "--names", "0x" + names, "--name", "0"],
                             capture_output=True, text=True, timeout=30)
        check("--name 0 is None", one.returncode == 0 and one.stdout.strip() == "0 None", one.stdout + one.stderr)
        wrong = subprocess.run([cli, "unreal", str(game.pid), "--names", "0x" + objects, "--objects", "0x" + names],
                               capture_output=True, text=True, timeout=30)
        check("swapped addresses fail with a hint", wrong.returncode == 1 and "check" in wrong.stderr,
              wrong.stdout + wrong.stderr)
    finally:
        game.kill()
        game.wait()

    # Newer UE 5 (Clair Obscur: Expedition 33): FField::Owner is one tagged
    # pointer and the property fields sit 8 bytes lower; the layout is told
    # from Actor's first property.
    slim = pathlib.Path(temp) / "unreal_fixture_slim"
    subprocess.run(["gcc", "-O1", "-DUNREAL_FIXTURE_SLIM", "-o", str(slim),
                    str(pathlib.Path(__file__).parent / "unreal_fixture.c")], check=True)
    game = subprocess.Popen([str(slim)], stdout=subprocess.PIPE, text=True)
    try:
        names, objects = game.stdout.readline().split()
        props = subprocess.run([cli, "unreal", str(game.pid), "--names", "0x" + names, "--objects", "0x" + objects,
                                "--properties", "Pawn"], capture_output=True, text=True, timeout=30)
        lines = [l for l in props.stdout.splitlines() if not l.startswith("layout ")]
        check("UE 5 with a tagged FField owner: properties and offsets", props.returncode == 0 and
              "layout UE 5 UStruct, FProperty (tagged FField owner)" in props.stdout and len(lines) == 4 and
              "0x02a0        FloatProperty      Pawn.Health  (4 bytes)" in lines[1] and "Pawn.Speed[3]  (12 bytes)" in lines[2] and
              "Actor.RootComponent" in lines[3], props.stdout + props.stderr)
        script = f'''
            assert(openProcess({game.pid}))
            assert(unrealOffset("Pawn", "Health") == 0x2a0, "found tables: Health offset")
            assert(unrealOffset("Pawn", "RootComponent") == 0x130, "found tables: inherited offset")
            local props = unrealProperties("Pawn")
            assert(#props == 3 and props[1].Name == "Health" and props[2].Count == 3, "found tables: properties")
            assert(unrealGlobals(0x{names}, 0x{objects}), "by hand")
            assert(unrealOffset("Pawn", "Speed") == 0x2a4, "tables by hand: Speed offset")
            print("LUA_UNREAL_SLIM_OK")
        '''
        lua = subprocess.run([cli, "lua", "-e", script], capture_output=True, text=True, timeout=120)
        check("Lua uses the layout found for the game (tagged FField owner)", lua.returncode == 0 and
              "LUA_UNREAL_SLIM_OK" in lua.stdout, lua.stdout + lua.stderr)
        auto = subprocess.run([cli, "unreal", str(game.pid), "--properties", "Pawn"], capture_output=True, text=True, timeout=60)
        check("UE 5 with a tagged FField owner, tables found without addresses", auto.returncode == 0 and
              "(tagged FField owner)" in auto.stdout and "Pawn.Health" in auto.stdout, auto.stdout + auto.stderr)
    finally:
        game.kill()
        game.wait()

print(f"UNREAL_GATE_RESULT={'PASSED' if not failed else 'FAILED'} failed={failed}")
sys.exit(1 if failed else 0)

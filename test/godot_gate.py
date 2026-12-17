#!/usr/bin/env python3
"""wolfce-cli godot against a process laid out like a Godot 4 game
(test/godot_fixture.cpp) and, when WOLFCE_GODOT names a Godot 4 binary
(WOLFCE_GODOT3 a Godot 3 one, such as the linux_server build), against the
real engine running test/godot_probe (test/godot3_probe): ObjectDB found without
addresses, classes from RTTI, node names, and a GDScript variable read and
then written through the address the reader gives."""
import json, os, pathlib, select, shutil, subprocess, sys, tempfile, time

build = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "build").resolve()
cli = str(build / "wolfce-cli")
here = pathlib.Path(__file__).parent
failed = 0


def check(name, ok, detail=""):
    global failed
    print(f"GODOT_GATE_CHECK {'OK' if ok else 'FAILED'}: {name}" + ("" if ok else f" ({detail})"))
    failed += 0 if ok else 1


def line_with(stream, prefix, seconds):
    end = time.time() + seconds
    while time.time() < end:
        ready, _, _ = select.select([stream], [], [], 0.2)
        if ready:
            line = stream.readline()
            if not line:
                return None
            if line.startswith(prefix):
                return line.strip()
    return None


GODOT4_CLASSES = {"Player": "CharacterBody3D", "World": "Node3D", "Badge": "Sprite2D"}
GODOT3_CLASSES = {"Player": "KinematicBody", "World": "Spatial", "Badge": "Sprite"}


def exercise(label, game, classes=GODOT4_CLASSES, dictionaries=False):
    ready = line_with(game.stdout, "READY", 60)
    check(f"{label}: the game started", ready is not None)
    if ready is None:
        return
    player_id = ready.split()[1]
    run = lambda *extra: subprocess.run([cli, "godot", str(game.pid)] + list(extra), capture_output=True, text=True, timeout=120)
    nodes = run("--find", '"')
    check(f"{label}: nodes listed with class and name", nodes.returncode == 0 and
          all(f'{cls} "{name}"' in nodes.stdout for name, cls in classes.items()), nodes.stdout + nodes.stderr)
    by_class = run("--find", "GDScript")
    check(f"{label}: --find by class", by_class.returncode == 0 and "GDScript" in by_class.stdout, by_class.stdout + by_class.stderr)
    for who in ("Player", player_id):
        members = run("--members", who)
        lines = members.stdout.splitlines()
        top = [l.split()[0] for l in lines[3:] if not l.startswith("   ")]
        health = [l for l in lines if l.split()[:2] == ["health", "int"]]
        check(f"{label}: --members {who} lists the script variables in order", members.returncode == 0 and
              top[:5] == ["health", "gold", "player_name", "inventory"] + (["stats"] if dictionaries else ["target"]) and
              health and health[0].endswith(" 4242") and any(l.strip().endswith('"Wolf"') for l in lines),
              members.stdout + members.stderr)
        items = [l.split() for l in lines if l.startswith("    [")]
        check(f"{label}: an Array's items and a Dictionary's values", members.returncode == 0 and
              ["[1]", "int"] == items[1][:2] and items[1][-1] == "10" and "size 3" in members.stdout and
              (not dictionaries or (['["dex"]', "int"] == items[4][:2] and items[4][-1] == "9")),
              members.stdout + members.stderr)
    if not health:
        return
    # The AI Assistant's tools over MCP.
    import json
    server = subprocess.Popen([cli, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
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

        rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "godot_gate", "version": "1"}})
        rpc("notifications/initialized", notify=True)
        tools = {t["name"] for t in rpc("tools/list")["result"]["tools"]}
        error, attached = tool("attach", target=str(game.pid))
        error1, nodes = tool("godot_nodes", search="play")
        error2, variables = tool("godot_variables", node="Player")
        error3, missing = tool("godot_variables", node="Nobody")
        check(f"{label}: the agent tools find nodes and variables", {"godot_nodes", "godot_variables"} <= tools and
              not error and not error1 and not error2 and error3 and [n["name"] for n in nodes["nodes"]] == ["Player"] and
              variables["variables"][0]["name"] == "health" and variables["variables"][0]["value"] == "4242" and
              variables["variables"][3]["elements"][1]["value"] == "10", json.dumps([attached, nodes, variables, missing])[:800])
        # An Object variable names the object it holds (the fixture's target = Badge).
        targets = [v for v in variables.get("variables", []) if v["name"] == "target"]
        check(f"{label}: the agent tools name the object an Object variable holds",
              not targets or (targets[0]["value"] == f'{classes["Badge"]} "Badge"' and targets[0].get("object", "").startswith("0x")),
              json.dumps(targets)[:400])
    finally:
        server.kill()
        server.wait()
    script = f'''
        assert(openProcess({game.pid}))
        local player = assert(godotFindNode("Player"), "node")
        local vars = assert(godotMembers("Player"))
        assert(#vars >= 4 and vars[4].Name == "inventory" and #vars[4].Elements == 3 and vars[4].Elements[3].Value == "15" and vars[1].Name == "health" and vars[1].Type == "int" and vars[1].Value == "4242" and
               vars[3].Value == '"Wolf"', "members")
        local at = assert(godotMemberAddress("Player", "health"), "member address")
        assert(at == vars[1].Address and readQword(at) == 4242, "read through the address")
        assert(godotMemberAddress({player_id}, "gold") == vars[2].Address, "by ObjectID")
        assert(godotMemberAddress("Player", "nothing") == nil and godotFindNode("Nobody") == nil, "missing")
        for _, v in ipairs(vars) do
            if v.Name == "target" then
                assert(v.Value == '{classes['Badge']} "Badge"' and v.Object and v.Object ~= 0, "object variable: " .. tostring(v.Value))
            end
        end
        local found = godotObjects("Badge")
        assert(#found == 1 and found[1].Class == "{classes['Badge']}" and found[1].Name == "Badge", "objects")
        local at2, count = godotRegister("Player", "player")
        assert(at2 == player and count == #vars + 1 and getAddress("player.health") == at and
               getAddress("player.gold") == vars[2].Address, "register")
        godotUnregister("player")
        assert(not pcall(getAddress, "player.health"), "unregister")
        assert(not pcall(godotRegister, "Player", "bad.name"), "symbol name")
        print("LUA_GODOT_OK")
    '''
    lua = subprocess.run([cli, "lua", "-e", script], capture_output=True, text=True, timeout=120)
    check(f"{label}: Lua finds nodes and script variables by name", lua.returncode == 0 and "LUA_GODOT_OK" in lua.stdout,
          lua.stdout + lua.stderr)
    address = health[0].split()[2]
    wrote = subprocess.run([cli, "write", str(game.pid), address, "9999", "--type", "i64"], capture_output=True, text=True, timeout=30)
    seen = line_with(game.stdout, "health", 20)
    check(f"{label}: writing health at its address changes it in the game", wrote.returncode == 0 and seen == "health 9999",
          f"{wrote.stdout}{wrote.stderr} game: {seen}")
    if dictionaries:   # a real engine: the GUI too, and the look of the player
        smoke = build / "gui_godot_smoke"
        gui = subprocess.run([str(smoke), "--pid", str(game.pid)], capture_output=True, text=True, timeout=300,
                             env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
        seen = line_with(game.stdout, "skin", 20)
        check(f"{label}: the Godot browser lists the player's variables and the Appearance Finder finds and changes skin_tone",
              gui.returncode == 0 and "GODOT_GUI OK" in gui.stdout and seen == "skin 0.75", gui.stdout + gui.stderr + f" game: {seen}")
        server = subprocess.Popen([cli, "mcp", "--allow-writes"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True)
        try:
            ids = [0]

            def call(name, **arguments):
                ids[0] += 1
                server.stdin.write(json.dumps({"jsonrpc": "2.0", "id": ids[0], "method": "tools/call" if name else "initialize",
                                               "params": {"name": name, "arguments": arguments} if name else
                                               {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "g", "version": "1"}}}) + "\n")
                server.stdin.flush()
                reply = json.loads(server.stdout.readline())
                if not name:
                    return False, {}
                return reply["result"].get("isError", False), json.loads(reply["result"]["content"][0]["text"])

            call(None)
            call("attach", target=str(game.pid))
            error, found = call("find_appearance")
            skin = next((f for f in found.get("fields", []) if f.get("field") == "skin_tone"), None) if not error else None
            set_error, _ = call("set_appearance", index=skin["index"], value="0.25") if skin else (True, None)
            seen = line_with(game.stdout, "skin", 20)
            check(f"{label}: find_appearance and set_appearance change skin_tone in the game",
                  skin is not None and not set_error and seen == "skin 0.25", json.dumps(found)[:600] + f" game: {seen}")
        finally:
            server.kill()
            server.wait()


with tempfile.TemporaryDirectory() as temp:
    fixture = pathlib.Path(temp) / "godot_fixture"
    subprocess.run(["g++", "-std=c++17", "-O1", "-o", str(fixture), str(here / "godot_fixture.cpp")], check=True)
    for flags, label in (([], "fixture"), (["--godot3"], "Godot 3 fixture"), (["--godot45"], "Godot 4.5 fixture"),
                         (["--godot48"], "Godot 4.8 fixture")):
        game = subprocess.Popen([str(fixture)] + flags, stdout=subprocess.PIPE, text=True)
        try:
            exercise(label, game)
        finally:
            game.kill()
            game.wait()

engines = [(os.environ.get("WOLFCE_GODOT"), "godot_probe", ["--headless"], GODOT4_CLASSES),
           (os.environ.get("WOLFCE_GODOT3"), "godot3_probe", [], GODOT3_CLASSES)]
for godot, probe, flags, classes in engines:
    if not godot:
        print(f"GODOT_GATE: {'WOLFCE_GODOT3' if '3' in probe else 'WOLFCE_GODOT'} not set, that engine is skipped")
        continue
    with tempfile.TemporaryDirectory() as temp:
        project = pathlib.Path(temp) / "probe"
        project.mkdir()
        for name in ("project.godot", "probe.gd"):
            (project / name).write_text((here / probe / name).read_text())
        # Godot 3 buffers its output when it is not a terminal.
        line_buffered = ["stdbuf", "-oL"] if shutil.which("stdbuf") else []
        game = subprocess.Popen(line_buffered + [godot] + flags + ["--path", str(project), "-s", "probe.gd"],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        try:
            exercise("Godot " + pathlib.Path(godot).name, game, classes, dictionaries=True)
        finally:
            game.kill()
            game.wait()

print("GODOT_GATE", "PASSED" if failed == 0 else f"FAILED ({failed})")
sys.exit(1 if failed else 0)

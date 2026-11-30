#!/usr/bin/env python3
"""wolfce-cli pointermap repair after a game update: the path read in version
1 of test/pointer_repair_fixture.c no longer leads to health in version 2,
whose global moved; repair finds the moved path, holding the value first."""
import pathlib, subprocess, sys, tempfile

build = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "build").resolve()
cli = str(build / "wolfce-cli")
source = str(pathlib.Path(__file__).parent / "pointer_repair_fixture.c")
failed = 0


def check(name, ok, detail=""):
    global failed
    print(f"POINTER_REPAIR_CHECK {'OK' if ok else 'FAILED'}: {name}" + ("" if ok else f" ({detail})"))
    failed += 0 if ok else 1


def start(binary):
    game = subprocess.Popen([binary], stdout=subprocess.PIPE, text=True)
    player = int(game.stdout.readline(), 16)
    game.decoy_offset = int(game.stdout.readline(), 16)
    return game, player


with tempfile.TemporaryDirectory() as temp:
    # The same name for both versions: the path names the module.
    v1, v2 = pathlib.Path(temp) / "v1", pathlib.Path(temp) / "v2"
    v1.mkdir(); v2.mkdir()
    subprocess.run(["gcc", "-O1", "-o", str(v1 / "game"), source], check=True)
    subprocess.run(["gcc", "-O1", "-DVERSION2", "-o", str(v2 / "game"), source], check=True)
    old_game, old_offset = start(str(v1 / "game"))
    old_decoy = old_game.decoy_offset
    old_game.kill(); old_game.wait()
    game, new_offset = start(str(v2 / "game"))
    try:
        check("the update moved the global", new_offset != old_offset, (hex(old_offset), hex(new_offset)))
        old = f"game+{old_offset:x}"
        repaired = subprocess.run([cli, "pointermap", "repair", str(game.pid), old, "20", "8", "--value", "4242",
                                   "--type", "i32"], capture_output=True, text=True, timeout=120)
        lines = [line.strip() for line in repaired.stdout.splitlines() if " -> 0x" in line]
        check("repair proposes the moved path first, holding the value",
              repaired.returncode == 0 and lines and f"[game+{new_offset:x}]" in lines[0] and "holds 4242" in lines[0],
              repaired.stdout + repaired.stderr)
        check("a candidate without the value is marked so", all("holds 4242" in line or "not 4242" in line for line in lines),
              repaired.stdout)
        narrow = subprocess.run([cli, "pointermap", "repair", str(game.pid), old, "20", "8", "--window", "0"],
                                capture_output=True, text=True, timeout=120)
        check("a zero window finds nothing and says what to try", narrow.returncode == 1 and "widen --window" in narrow.stderr,
              narrow.stdout + narrow.stderr)
        bad = subprocess.run([cli, "pointermap", "repair", str(game.pid), "game", "20"], capture_output=True, text=True, timeout=30)
        check("a base without an offset is refused", bad.returncode == 1 and "module+offset" in bad.stderr, bad.stderr)

        # Repair a Copy for a whole table: both records broke by the same shift.
        def record(rid, name, offset):
            return (f"<CheatEntry><ID>{rid}</ID><Description>\"{name}\"</Description><VariableType>4 Bytes</VariableType>"
                    f"<Address>game+{offset:X}</Address><Offsets><Offset>8</Offset><Offset>20</Offset></Offsets></CheatEntry>")
        table = pathlib.Path(temp) / "game.CT"
        table.write_text('<?xml version="1.0" encoding="utf-8"?>\n<CheatTable CheatEngineTableVersion="45"><CheatEntries>'
                         + record(1, "Health", old_offset) + record(2, "Other", old_decoy) + "</CheatEntries></CheatTable>\n")
        copy = pathlib.Path(temp) / "game (repaired).CT"
        whole = subprocess.run([cli, "table-game-check", str(game.pid), str(table), "--repair", str(copy)],
                               capture_output=True, text=True, timeout=180)
        text = copy.read_text() if copy.exists() else ""
        check("table-game-check --repair moves both records by the shift they share",
              f"<Address>game+{new_offset:X}</Address>" in text and f"<Address>game+{game.decoy_offset:X}</Address>" in text
              and "as for 2 record(s)" in whole.stdout, whole.stdout + whole.stderr + text[:300])
    finally:
        game.kill(); game.wait()

print(f"POINTER_REPAIR_RESULT={'PASSED' if not failed else 'FAILED'} failed={failed}")
sys.exit(1 if failed else 0)

#!/usr/bin/env python3
"""One table for two versions of a real program (core/script_versions).

Version 1 of a small game has the code a cheat's script looks for; version 2
(an "update") changed a field's offset inside that code. The table made for
version 1 breaks on version 2; `table-game-check --repair --keep-old` writes a
copy that finds its code there and keeps the earlier script. That one table
must then work on both: on version 2 nothing changes, on version 1
`table-versions --for` gives the cheat its earlier script back.

Usage: test/script_versions_gate.py [build]"""
import pathlib
import subprocess
import sys
import tempfile

build = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "build").resolve()
cli = str(build / "wolfce-cli")
failures = 0


def check(name, ok, detail=""):
    global failures
    print(f"SCRIPT_VERSIONS_CHECK {'OK' if ok else 'FAILED'}: {name}" + (f" ({detail})" if detail and not ok else ""))
    if not ok:
        failures += 1


# take_damage is written in assembly so its bytes are known: the update moves
# the field the second instruction changes from +0x10 to +0x18. The table's
# author left that byte open in the pattern, so the pattern fits both
# versions; what [DISABLE] writes back does not.
GAME = r"""
#include <stdio.h>
#include <unistd.h>
#include <sys/prctl.h>
struct Player { int shown; int pad[7]; };
__asm__(".text\n.globl take_damage\n.type take_damage,@function\ntake_damage:\n"
        "  movl (%%rdi), %%eax\n  subl %%esi, 0x%(field)x(%%rdi)\n  nop\n  nop\n  ret\n");
int take_damage(struct Player* player, int amount);
struct Player g_player = {100000, {0}};
int main(void) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY);   /* ptrace_scope 1: wolfce-cli may read it */
    puts("ready");
    fflush(stdout);
    for (;;) { take_damage(&g_player, 1); usleep(100000); }
}
"""
PATTERN = "8B 07 29 77 ?? 90 90 C3"
TABLE = f"""<?xml version="1.0" encoding="utf-8"?>
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <ID>1</ID>
      <Description>"No damage"</Description>
      <VariableType>Auto Assembler Script</VariableType>
      <AssemblerScript>[ENABLE]
aobscanmodule(hit,svgame,{PATTERN})
registersymbol(hit)
hit+2:
  db 90 90 90
[DISABLE]
hit+2:
  db 29 77 10
unregistersymbol(hit)
</AssemblerScript>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"""


def start(folder, field):
    source = folder / f"game-{field:x}.c"
    source.write_text(GAME % {"field": field})
    binary = folder / "svgame"
    if binary.exists():
        binary.unlink()
    subprocess.run(["cc", "-O1", "-fPIE", "-pie", "-o", str(binary), str(source)], check=True)
    game = subprocess.Popen([str(binary)], stdout=subprocess.PIPE, text=True)
    game.stdout.readline()
    return game


def run(*args):
    done = subprocess.run([cli, *map(str, args)], capture_output=True, text=True, timeout=120)
    return done.returncode, done.stdout + done.stderr


with tempfile.TemporaryDirectory(prefix="wolfce-script-versions-") as tmp:
    folder = pathlib.Path(tmp)
    table, repaired, back = folder / "game.CT", folder / "game (2.0).CT", folder / "game-on-1.CT"
    table.write_text(TABLE)
    game = start(folder, 0x10)
    try:
        code, out = run("table-game-check", game.pid, table)
        check("the table fits version 1", code == 0 and "1 found, 0 not found" in out and "Wrong restore" not in out, out[-300:])
    finally:
        game.kill()
        game.wait()

    game = start(folder, 0x18)   # the update
    try:
        code, out = run("table-game-check", game.pid, table)
        check("on version 2 the cheat would write back the old bytes when switched off",
              "Wrong restore: No damage" in out and "29 77 10" in out and "29 77 18" in out, out[-400:])
        code, out = run("table-game-check", game.pid, table, "--repair", repaired, "--keep-old", "1.0")
        check("the repaired copy is written and keeps the earlier script",
              repaired.exists() and "keeps the earlier script of 1 cheat" in out, out[-400:])
        text = repaired.read_text() if repaired.exists() else ""
        check("the copy holds both scripts: the repaired one as its own, the earlier one in Wolf CE's section",
              "WolfCEScriptVersions" in text and "db 29 77 18" in text and "db 29 77 10" in text, text[-500:])
        code, out = run("table-game-check", game.pid, repaired)
        check("the copy fits version 2", code == 0 and "1 found, 0 not found" in out and "Wrong restore" not in out, out[-300:])
        code, out = run("table-versions", repaired)
        check("the copy lists the two game versions of the cheat", code == 0 and "No damage" in out and "also: 1.0" in out, out[-300:])
        code, out = run("table-versions", repaired, "--for", game.pid, "--out", back)
        check("on version 2 no cheat changes its script", code == 0 and "0 cheat(s) take another" in out and not back.exists(), out[-300:])
    finally:
        game.kill()
        game.wait()

    game = start(folder, 0x10)   # the player goes back to version 1 (or runs the other store's build)
    try:
        code, out = run("table-game-check", game.pid, repaired)
        check("as saved, the copy's own script would write back the wrong bytes on version 1", "Wrong restore: No damage" in out, out[-300:])
        code, out = run("table-versions", repaired, "--for", game.pid, "--out", back)
        check("on version 1 the cheat takes its earlier script back",
              code == 0 and "1 cheat(s) take another" in out and "->  1.0" in out and back.exists(), out[-300:])
        code, out = run("table-game-check", game.pid, back)
        check("with it the table fits version 1 again", code == 0 and "1 found, 0 not found" in out and "Wrong restore" not in out, out[-300:])
        code, out = run("table-versions", back)
        check("and still keeps the script for version 2", code == 0 and "now: 1.0" in out and "also:" in out, out[-300:])
        code, out = run("table-versions", back, "--for", game.pid)
        check("a second look changes nothing", code == 0 and "0 cheat(s) take another" in out, out[-300:])
    finally:
        game.kill()
        game.wait()

print(f"SCRIPT_VERSIONS_GATE_RESULT={'PASSED' if not failures else 'FAILED'} failed={failures}")
sys.exit(1 if failures else 0)

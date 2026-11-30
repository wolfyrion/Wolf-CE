#!/usr/bin/env python3
"""Update-proof tables against real programs: version 1 of a small game keeps
its player behind a global pointer; `wolfce-cli table-update-proof` gives the
record on "updgame+<offset>" a symbol and a script. Version 2 (an "update")
moves both the code and the global. The script's Lua, run on version 2, must
find the new global, and the record's value must read through it.

Usage: test/update_proof_gate.py [build]"""
import pathlib
import re
import subprocess
import sys
import tempfile
import time

build = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "build").resolve()
cli = str(build / "wolfce-cli")
failures = 0


def check(name, ok, detail=""):
    global failures
    print(f"UPDATE_PROOF_CHECK {'OK' if ok else 'FAILED'}: {name}" + (f" ({detail})" if detail and not ok else ""))
    if not ok:
        failures += 1


GAME = r"""
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/prctl.h>
struct Player { long pad[2]; int health; };
%(extra_data)s
struct Player* g_player;
%(extra_code)s
__attribute__((noinline)) int tick(void) {
    struct Player* p = g_player;
    if (!p) return -1;
    return p->health;
}
int main(void) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY);   /* ptrace_scope 1: wolfce-cli may read it */
    g_player = calloc(1, sizeof(struct Player));
    g_player->health = %(health)d;
    printf("%%p %%p\n", (void*)&g_player, (void*)g_player);
    fflush(stdout);
    for (;;) { volatile int h = tick(); (void)h; usleep(100000); }
}
"""
V1 = {"extra_data": "", "extra_code": "", "health": 100}
V2 = {"extra_data": "long g_added[64] = {1};\nchar g_more[4096] = {2};",
      "extra_code": "__attribute__((noinline)) long added(long x) { return x * 7 + g_added[x & 63]; }",
      "health": 250}


def start(folder, version, name):
    source = folder / f"{name}.c"
    source.write_text(GAME % version)
    binary = folder / "updgame"
    subprocess.run(["cc", "-O1", "-fPIE", "-pie", "-o", str(binary), str(source)], check=True)
    game = subprocess.Popen([str(binary)], stdout=subprocess.PIPE, text=True)
    slot, player = game.stdout.readline().split()
    return game, binary, int(slot, 16), int(player, 16)


def module_base(pid, binary):
    for line in open(f"/proc/{pid}/maps"):
        fields = line.split()
        if len(fields) >= 6 and fields[5] == str(binary):
            return int(fields[0].split("-")[0], 16)
    raise RuntimeError("the game's module is not mapped")


with tempfile.TemporaryDirectory(prefix="wolfce-update-proof-") as tmp:
    folder = pathlib.Path(tmp)
    game, binary, slot, _ = start(folder, V1, "v1")
    try:
        offset = slot - module_base(game.pid, binary)
        table = folder / "game.CT"
        table.write_text(f"""<?xml version="1.0" encoding="utf-8"?>
<CheatTable CheatEngineTableVersion="45">
  <CheatEntries>
    <CheatEntry>
      <ID>1</ID>
      <Description>"Health"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>updgame+{offset:X}</Address>
      <Offsets>
        <Offset>10</Offset>
      </Offsets>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
""")
        copy = folder / "game (update-proof).CT"
        made = subprocess.run([cli, "table-update-proof", str(game.pid), str(table), str(copy)],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
        check("table-update-proof anchors the base and saves the copy", made.returncode == 0 and copy.exists(), made.stdout)
    finally:
        game.kill()
        game.wait()
    text = copy.read_text() if copy.exists() else ""
    symbol = f"wolf_updgame_{offset:X}"
    check("the record now uses the symbol", f"<Address>{symbol}</Address>" in text, text[:400])
    script = re.search(r"<AssemblerScript>(.*?)</AssemblerScript>", text, re.S)
    lua = ""
    if script:
        body = script.group(1).replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&amp;", "&")
        match = re.search(r"\[ENABLE\]\s*\{\$lua\}(.*?)\{\$asm\}", body, re.S)
        lua = match.group(1) if match else ""
    check("the copy has the base-finding script", bool(lua), text[:400])

    # The update: different code and data layout, so the global moved.
    game, binary, slot2, player2 = start(folder, V2, "v2")
    try:
        check("the update really moved the global", slot2 - module_base(game.pid, binary) != offset)
        runner = folder / "find.lua"
        runner.write_text(f"openProcess({game.pid})\n{lua}\n"
                          f"print(string.format('FOUND %x', getAddress('{symbol}')))\n"
                          f"print(string.format('HEALTH %d', readInteger(readPointer('{symbol}') + 0x10)))\n")
        found = subprocess.run([cli, "lua", str(runner)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
        address = re.search(r"FOUND ([0-9a-f]+)", found.stdout)
        health = re.search(r"HEALTH (\d+)", found.stdout)
        check("after the update the script finds the moved global", bool(address) and int(address.group(1), 16) == slot2,
              found.stdout)
        check("and the record's value reads through it", bool(health) and health.group(1) == "250", found.stdout)
    finally:
        game.kill()
        game.wait()

print(f"UPDATE_PROOF_RESULT={'PASSED' if failures == 0 else 'FAILED'} failed={failures}")
sys.exit(1 if failures else 0)

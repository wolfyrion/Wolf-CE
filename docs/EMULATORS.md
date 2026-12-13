# Console emulators

Wolf CE reads and changes a console game's values inside the emulator that
runs it. The value you want lives in the emulated console's RAM; Wolf CE finds
that RAM and lets you work with **console addresses**, the ones cheat codes,
emulator cheat files and guides use (an SNES value at `0x7E0F34`, an N64 value
at `0x80123450`).

## Your first cheat in an emulator

Infinite lives in a Super Nintendo game running in RetroArch, start to
finish. The steps are the same for every other console in the table below.

1. Start the game in RetroArch with the **snes9x** core and play until the
   lives counter is on screen. Say it shows 3.
2. In Wolf CE, **File > Open Process...** (Ctrl+O) and pick `retroarch`.
3. **Emulators > Find Console RAM...**. The window names the core and lists
   the SNES WRAM at console address `0x7E0000`. If it says the core does not
   answer (bsnes), see the note under the core table below.
4. Under the scan, type `3`, choose **Byte**, and press **First Scan**.
5. Lose a life in the game, type `2`, and press **Next Scan**. Repeat until
   only a few addresses are left (often one, such as `0x7E0DBE`).
6. Double-click the address. It goes to the table as `CONSOLE_RAM+0xDBE`,
   so the record keeps working after RetroArch restarts.
7. In the main window, set the record's value to `9` and tick its box to
   freeze it. The game keeps 9 lives.
8. **File > Save** (Ctrl+S) keeps the table. Next time, open RetroArch with the game,
   attach Wolf CE, and load the table: it finds the console RAM by itself.

From a cheat code instead: paste a Pro Action Replay code such as
`7E0DBE09` into **Cheat code** in the same window and press **Add Code**
(see [Cheat codes](#cheat-codes)). For an emulator other than RetroArch, see
[Standalone snes9x, DeSmuME, DOSBox and any other
emulator](#standalone-snes9x-desmume-dosbox-and-any-other-emulator): one
value you found places the whole console RAM.

## RetroArch

Wolf CE asks the loaded core itself where the console's RAM is, through the
libretro interface every core exports (`retro_get_memory_data` and
`retro_get_memory_size`), so the region is exact for any core. This calls two
small functions on one of RetroArch's threads, so it only happens when you ask:

```bash
wolfce-cli console-ram <pid>                       # where the console RAM is
wolfce-cli console-ram <pid> read 0x7E0004 u16     # a value by console address
wolfce-cli console-ram <pid> write 0x7E0004 99 u16
```

| Core | Console | Console RAM |
|---|---|---|
| snes9x, bsnes-hd, mesen-s | SNES | WRAM, `0x7E0000`, 128 KiB |
| mupen64plus_next, parallel_n64 | Nintendo 64 | RDRAM, `0x80000000`, 4 or 8 MiB |
| genesis_plus_gx, picodrive | Mega Drive | 68000 RAM, `0xFF0000`, 64 KiB |
| mgba, vba_next, gpsp | Game Boy Advance | EWRAM, `0x02000000` |
| gambatte, sameboy | Game Boy | WRAM, `0xC000` |
| melonds, desmume | Nintendo DS | main RAM, `0x02000000` |
| ppsspp | PSP | user RAM, `0x08000000` |
| dolphin | GameCube | MEM1, `0x80000000`, 24 MiB (also by `0xC0000000` and by its physical address from 0) |
| play | PlayStation 2 | main RAM, `0x00000000`, 32 MiB (its mirrors at `0x20000000` and `0x80000000` are the same bytes) |
| mednafen_psx, swanstation, pcsx_rearmed | PlayStation | RAM, `0x80000000` |
| flycast | GameCube, Wii (Action Replay) | decrypted Action Replay codes with `AR:` in front (Dolphin's `[ActionReplay]` section comes in that way): `04AAAAAA VVVVVVVV` (32-bit), `02AAAAAA NNNNVVVV` and `00AAAAAA NNNNNNVV` (16 and 8 bits, NN+1 values in a row); conditions of types `1`, `2`, `5` and `6` (equal, not equal, below, above) over one line, two lines or every line until `00000000 40000000` |
| Master System, Game Gear | Pro Action Replay `00AA-AAVV` (also `00AAAA:VV`), RAM `$C000`-`$DFFF` and its mirror |
| Dreamcast | RAM, `0x0C000000` |
| nestopia, fceumm, mesen | NES | RAM, `0x0000` |
| mednafen_pce_fast, mednafen_pce, mednafen_supergrafx, geargrafx | PC Engine | RAM, `0x1F0000` |
| smsplus, gearsystem; genesis_plus_gx and picodrive with a Master System or Game Gear game | Master System, Game Gear | RAM, `0xC000`, 8 KiB |
| mednafen_ngp, race | Neo Geo Pocket | RAM, `0x4000`, 12 KiB |
| mednafen_wswan | WonderSwan | RAM, `0x0000` |
| mednafen_vb | Virtual Boy | WRAM, `0x05000000`, 64 KiB |
| gearcoleco | ColecoVision | RAM, `0x6000`, 1 KiB |
| stella, stella2014 | Atari 2600 | RAM, `0x80`, 128 bytes |
| handy, mednafen_lynx | Atari Lynx | RAM, `0x0000`, 64 KiB |
| yabause, kronos | Sega Saturn | high work RAM, `0x06000000`, 1 MiB (also by its cache-through mirror at `0x26000000`); placed by a value, see below |
| picodrive with a 32X game | Sega 32X | SDRAM, `0x06000000`, 256 KiB (also by its cache-through mirror at `0x26000000`), then the Mega Drive's 68K RAM, see below |

Some cores keep the console's RAM in the PC's byte order word by word: N64
cores store RDRAM as 32-bit words (a byte at console address A is at offset
A XOR 3) and Mega Drive cores store 68000 RAM as 16-bit words (A XOR 1).
Wolf CE accounts for that: bytes, 16-bit and 32-bit values read and write by
console address as the console sees them.

bsnes (the accuracy core) only answers for save RAM through this interface;
Wolf CE says so instead of guessing. Use snes9x, or **Emulators > Console RAM
scan...** with a value you see on screen.

PicoDrive running a 32X game gives two RAMs: the SDRAM of the 32X's two
SH-2 processors (found through PicoDrive's own `Pico32xMem`), listed first,
and the Mega Drive's 68K RAM after it. Scans search both, and reading,
writing, freezing, the code view and find what writes take an address of
either. Table records, cheat codes and the agents' scan use the first, the
SDRAM; a value in the 68K RAM is read and written by its address
(`0xFF0000` up), and its table record is `CONSOLE_RAM_2+offset`. A 32X
game's cheat codes are the Mega Drive's (mostly for the 68K RAM), and each
write goes to the RAM that holds it.

Yabause (Sega Saturn) answers for no memory at all through the interface.
Its high work RAM is placed instead, as for a standalone emulator: one
value whose console address you know (from a cheat code or a guide) and
whose place in the emulator you found by a scan (**Find Console RAM...**,
or `wolfce-cli console-ram <pid> place "Sega Saturn" <console address>
<host address>`). Yabause runs a game without a BIOS file when its core
option "Force HLE BIOS" is on. Kronos stops without a BIOS file, so it is
not in the live check.

Checked on: snes9x, Mupen64Plus-Next, Genesis Plus GX (Mega Drive and Master System), Nestopia, mGBA,
Gambatte, Beetle PCE Fast, melonDS (direct boot, no BIOS needed), PPSSPP and
Flycast (a plain SH-4 program, booted by Flycast's own BIOS replacement), Yabause
(a Saturn CD image with its SH-2 program, booted by Yabause's own BIOS stand-in), PicoDrive (a 32X program, booted by PicoDrive's own BIOS stand-in) (`tools/check-emulators.sh`, below). The other rows of the table use the same
interface and are checked as their test programs are added.

### In the app

The window also scans: type the value the game shows, pick its type (1, 2 or
4 bytes, Float, Double or Text), press **First Scan**, change the value in
the game, then **Next Scan**; double-click a hit to add it to the table. Values
and text are compared in the console's byte order, so a big-endian N64 float
or a name in Mega Drive RAM is found as the game stores it. A float must match
exactly (scan for 100, not 99.99).


**Emulators > Find Console RAM...** does the same from the window: it lists
the console's RAM, and **Add to Table** takes a console address (hex, with or
without `0x` or `$`), a value type and a description. The record is written as
`CONSOLE_RAM+offset`, a symbol the window sets to the RAM's start, so after the
emulator restarts, the records find their values again by themselves: a
table that uses `CONSOLE_RAM` looks for the console RAM when it is loaded
with the emulator attached, or when you attach to the emulator. When the
emulator gives a second RAM (a 32X game's Mega Drive 68K RAM), a value
there is written as `CONSOLE_RAM_2+offset`. In Lua,
`getConsoleRam()` returns the region(s) (`address`, `size`,
`consoleAddress`, `console`, `core`) and registers `CONSOLE_RAM` (and
`CONSOLE_RAM_2` for a second RAM); after it,
`readConsoleRam(address, size)` and `writeConsoleRam(address, size, value)`
read and write by console address, as the console sees the value, and
`scanConsoleRam(value, size [, previous])` returns the console addresses
holding a value (pass an earlier result for a next scan); `size` is 1, 2, 4 or
8, or `"float"`, `"double"`, `"string"` or `"bytes"` (hex pairs, `"5A 12 FF"`).
`wolfce-cli console-ram <pid> scan <value> <u8|u16|u32|u64|f32|f64|string|bytes>`
does the first scan from the command line.
On the Mega Drive a 4-byte value spans two stored words; add it as two 2-byte
values.

### Pointers inside the console

A value that moves (each level, each new game) is usually reached through the
game's own pointers. With its console address in **Console address**, press
**Find Pointers**: the window lists pointer paths such as `[0x801234A0]+0x18`
(read the game's pointer at 0x801234A0, add 0x18), two levels deep with
offsets up to 0x1000. After the value moves, scan for it again, enter its new
address and press **Rescan Pointers** to keep only the paths that still lead
there; double-click one to add the value it leads to. Pointers are read the
way the console uses them: 32-bit addresses (N64 and PlayStation through
their mirrors), SNES near pointers into the WRAM bank, 16-bit pointers on the
NES, Game Boy and PC Engine, and DOS segment:offset far pointers.

```bash
wolfce-cli console-ram <pid> pointerscan 0x80123450 2 0x1000 > paths.txt
wolfce-cli console-ram <pid> rescan paths.txt 0x80127770    # after the value moved
wolfce-cli console-ram <pid> pointer "[0x801234A0]+0x18"     # where it leads now
```

```lua
getConsoleRam()
local paths = pointerScanConsoleRam(0x80123450, 2, 0x1000)
print(resolveConsolePointer(paths[1]))
```

### The console's own code

**Disassemble** in the window lists the code at the console address above in
the console's own CPU; from the command line and Lua, code can also be
assembled into console RAM:

| Console | CPU | Assemble |
|---|---|---|
| Nintendo 64 | MIPS, big-endian (64-bit instructions disassemble; assembly takes the 32-bit ones) | yes |
| PlayStation, PSP | MIPS | yes |
| Game Boy Advance, Nintendo DS | ARM and Thumb (`thumb`) | yes |
| DOS (DOSBox) | x86, 16-bit | yes |
| Mega Drive, Atari ST, Amiga | 68000 | no |
| Commodore 64 | 6510 (6502) | no |
| Dreamcast | SH-4 | no |
| Sega Saturn, Sega 32X | SH-2, big-endian | no |
| SNES | 65816 (8-bit accumulator and index) | no |
| NES, PC Engine | 6502, 65C02 | no |
| Game Boy | not supported (no disassembler for its CPU) | no |

```bash
wolfce-cli console-ram <pid> disasm 0x80000400 8
wolfce-cli console-ram <pid> asm 0x80000440 "addiu $t0, $t0, 1"
```

```lua
for _, i in ipairs(disassembleConsoleRam(0x80000400, 8)) do print(string.format("%X %s", i.address, i.text)) end
assembleConsoleRam(0x02000040, "mov r0, #1")
```

SH-4, 65816, 6502 and 65C02 need Capstone 5: the released packages have it
(built in, or Arch's own); a build of your own against Ubuntu's Capstone 4
disassembles the other CPUs only.

Code that runs from the cartridge (most SNES, NES, Mega Drive and GBA games)
is in ROM, not console RAM, so only code the game copies to RAM shows here.

### Find what writes

**Find What Writes** watches the console address above for three seconds with
a hardware watchpoint and lists the instructions that wrote it, most hits
first. They are the emulator's own instructions (its interpreter's store, or
code a JIT core generated), not the console's: no emulator here gives a
debugger its console CPU. The list still tells whether, how often and from how
many places the value is written. melonDS writes its RAM through a second,
shared mapping that a watchpoint does not see, and Wolf CE says so.

```bash
wolfce-cli console-ram <pid> watch 0x7E0F34 3 u16
```

```lua
for _, w in ipairs(findWhatWritesConsoleRam(0x7E0F34, 3, 2)) do print(w.hitCount, w.instruction) end
```

### Break and trace

**Break and Trace** finds the emulator's busiest writer of the console value
above (a second of watching), stops the emulator the next time that
instruction runs and single-steps 32 instructions, listing each with the
memory it touched; the emulator then runs on. Like Find What Writes it shows
the emulator's own code, which is where an interpreter or a JIT core turns
the game's store into a host store.

```bash
wolfce-cli console-ram <pid> trace 0x7E0F34 16 u16
```

```lua
local t = traceConsoleWriter(0x7E0F34, 16, 2)
for _, s in ipairs(t.steps) do print(string.format("%X %s %s", s.address, s.instruction, s.memory)) end
```

## Cheat codes

The same window takes cheat codes: type one in **Cheat code** and press **Add
Code**, or **Import Cheats (.cht)...** for a cheat file: RetroArch's
`.cht`, PCSX2's `.pnach`, PPSSPP's CWCheat file or a Dolphin game settings
file with a `[Gecko]` or `[ActionReplay]` section. Each code
becomes a table record at its console address that freezes the code's value
when you switch it on (codes marked enabled in the file are switched on).

| Console | Codes |
|---|---|
| SNES | Pro Action Replay `7E0DBE63`; banks `00`-`3F` and `80`-`BF` below `$2000` are WRAM |
| Nintendo 64 | GameShark `80XXXXXX 00VV` (8-bit), `81XXXXXX VVVV` (16-bit), also `A0`/`A1`/`88`/`89`; conditions `D0`-`D3`; repeat `50` |
| Mega Drive | Pro Action Replay `FFXXXX:VVVV` (16-bit) |
| Sega 32X | the Mega Drive's: Pro Action Replay `FFXXXX:VVVV` writes the 68K RAM; each code goes to the RAM that holds its address |
| Game Boy | GameShark `01VVLLHH` |
| Game Boy Advance | CodeBreaker, decrypted: `3AAAAAAA 00VV`, `8AAAAAAA VVVV`; conditions `7` and `A`; slide `4` |
| PlayStation | GameShark `30AAAAAA 00VV`, `80AAAAAA VVVV`; conditions `D0`-`D3`, `E0`-`E3`; repeat `50` |
| Nintendo DS | Action Replay `0XXXXXXX YYYYYYYY` (32-bit), `1XXXXXXX 0000YYYY` (16-bit), `2XXXXXXX 000000YY` (8-bit); conditions `3`-`6` (32 bits) and `7`-`A` (16 bits) until `D2000000 00000000`; the offset: `D3000000 YYYYYYYY` sets it, `DC000000 YYYYYYYY` adds to it, `D2` clears it |
| PSP | CWCheat `_L 0x0AAAAAAA 0x000000VV` (8-bit), `0x1...` (16-bit), `0x2...` (32-bit), from `0x08800000`; series `4` and `8` (two lines); condition `D` |
| PlayStation 2 | raw codes as PCSX2 reads them: `0AAAAAAA 000000VV`, `1AAAAAAA 0000VVVV`, `2AAAAAAA VVVVVVVV`; conditions `D` (one code) and `E` (several); also a `.pnach` line, `patch=1,EE,2AAAAAAA,extended,VVVVVVVV` or `...,word,...` |
| GameCube, Wii | Gecko `04AAAAAA VVVVVVVV` (32-bit), `02AAAAAA NNNNVVVV` and `00AAAAAA NNNN00VV` (16 and 8 bits, written NNNN+1 times), from `0x80000000` (`05`/`03`/`01`: `0x81000000`); conditions `20`-`2E` until `E0000000 80008000` |
| Dreamcast | CodeBreaker `00AAAAAA 000000VV`, `01AAAAAA 0000VVVV`, `02AAAAAA VVVVVVVV`; condition `0D` |
| Sega Saturn | Pro Action Replay `1AAAAAAA VVVV` (16-bit), `3AAAAAAA 00VV` (8-bit); condition `DAAAAAAA VVVV` (the next code while 16 bits there equal VVVV); the master code (`F`) is left out |
| Commodore 64 | BASIC `POKE 53280,0` (decimal, or hex after `$`), several joined with `:` |
| any | `ADDRESS:VALUE` in hex; the value's digits give its size |

Several codes can be joined with `+`. Game Genie codes patch the cartridge
ROM rather than RAM; they are refused with the reason, and an import lists
the ones it skipped.

A conditional GameShark code makes the code after it act only while a value
matches, usually a held button: on the Nintendo 64 `D0` and `D1` (equal, 8
and 16 bits) and `D2` and `D3` (not equal); on the PlayStation `D0`-`D3` (16
bits: equal, not equal, below, above) and `E0`-`E3` (the same for 8 bits).
`D033AFA1 0020+8033B21E 0063` reads "while the byte at 8033AFA1 is 20, write
63 to 8033B21E". A plain record cannot wait for a value, so such a cheat
becomes one script record: switched on, it looks 20 times a second and
writes while the condition holds; switched off, it stops. Like every table
script it is added switched off and asks before it first runs. The
condition applies to the one code after it, and one condition per code is
read.

A repeat code (`5000NNSS VVVV`, Nintendo 64 and PlayStation) writes the code
after it NN times, each time SS bytes further and with the value VVVV
higher: `50000302 0001+8033B21E 0010` writes 10, 11 and 12 to 8033B21E,
8033B220 and 8033B222. It becomes one record per address ("have all items"
cheats are made this way); one cheat holds at most 256 writes.

On the Game Boy Advance, CodeBreaker `7AAAAAAA VVVV` and `AAAAAAAA VVVV`
are the conditions (a 16-bit value is, or is not, VVVV), and the slide code
takes two lines: `4AAAAAAA VVVV` then `ZZZZXXXX IIII` writes XXXX 16-bit
values from AAAAAAA on, IIII bytes apart, starting at VVVV and ZZZZ higher
each time. A condition on the buttons word (`74000130 ...`) cannot work:
that word is a register of the console, not part of its RAM, and Wolf CE
says so when the code is added.

On the newer consoles a condition covers more than one code. An Action
Replay DS condition and a Gecko condition hold for every code after them
until the end code (`D2000000 00000000`, `E0000000 80008000`); a
PlayStation 2 `E` condition holds for the number of codes it names. One
condition per code is read: a condition inside another is refused. A
condition with a bit mask (it looks at some bits of a value only) is
refused too.

Code types that are not a write to a known address are refused with
their reason, and an import lists the cheats it skipped: pointer codes
(Action Replay `B`, CWCheat `6`, PlayStation 2 `6`, Gecko's
pointer-relative types), which read the address from the running game
(use a pointer record), codes that insert program code (Gecko `C0`,
`C2`), block patches (Action Replay `E`, Gecko `06`), joker codes that
wait for buttons, and master codes. Encrypted codes of any console are
not read, and GameCube Action Replay conditions on signed values, on some
bits of a value or on a float are refused. Without `AR:` in front a
GameCube code is read as Gecko: the two kinds share their form, and the
same words mean different writes.

A cheat file's cheats come in with their names; those the file marks as
on are switched on (`_C1` in a CWCheat file, the names under
`[Gecko_Enabled]` and `[ActionReplay_Enabled]`).

From the command line:
`wolfce-cli console-ram <pid> cheat "81100000 1122"` applies a code once (a
conditional one only if its condition holds at that moment, and it says so) and
`wolfce-cli console-ram <pid> cht <file>` lists a cheat file's writes with
their conditions (any of the four kinds of file).

## Mupen64Plus (standalone)

The standalone N64 emulator is asked the same way, through its core
library's debugger interface (`DebugMemGetPointer`): Find Console RAM...,
`wolfce-cli console-ram`, `getConsoleRam()` and cheat codes work as with
RetroArch. Checked with the same test program.

## Standalone snes9x, DeSmuME, DOSBox and any other emulator

Most standalone emulators have no interface to ask, but one value is enough
to place the whole console RAM: its host address, found by a scan of the
emulator (the main scan, or **Emulators > Console RAM scan...**), and its
console address, from the emulator's own memory viewer or debugger, or a cheat
code for that value. In **Emulators > Find Console RAM...**, pick the console
under **Other emulators**, enter both addresses and press **Place**; then the
window, cheat codes and table records work as with RetroArch. The same from
the command line and Lua:

```bash
wolfce-cli console-ram <pid> place SNES 0x7E0F34 0x55A0A441FA34 read 0x7E0F34 u8
```

```lua
placeConsoleRam("SNES", 0x7E0F34, 0x55A0A441FA34)   -- then as getConsoleRam()
```

Known consoles: NES, SNES, Nintendo 64, Game Boy, Game Boy Advance, Nintendo
DS, Mega Drive, PC Engine, PlayStation, PSP, Dreamcast, Sega Saturn, Sega 32X, Master System (also
Game Gear), Neo Geo Pocket, WonderSwan, Virtual Boy, ColecoVision, Atari
2600 (also standalone Stella), Atari Lynx, Commodore 64 (VICE: all 64 KiB), Atari ST (Hatari: the first MiB of ST RAM, kept
big-endian), Amiga (FS-UAE: the 512 KiB of chip RAM of an Amiga 500, kept big-endian) and "DOS PC" (DOSBox: the first MiB, by linear address). A mirror address an emulator shows (N64
`0xA0...`, Dreamcast `0x8C...`, Saturn and 32X `0x26...`, PSP `0x48...`) is taken as the RAM it mirrors.
Wolf CE checks that the whole range is mapped in the emulator. When the scan
finds the value more than once (DeSmuME keeps a second copy of the RAM that
the game never reads), place by one hit, change the value in the window and see
whether the game shows it; if not, place by the next hit. Checked on
standalone snes9x, DeSmuME, DOSBox, VICE (`x64sc`, a C64 program it starts
by itself), Hatari (an Atari ST program run without a TOS ROM), FS-UAE (an
Amiga 500 booting a disk with its built-in AROS ROM, no Kickstart file) and
Stella (an Atari 2600 cartridge) with the test programs below. The value
may also be found in the program's own code (the number a game stores is
in the instruction that stores it): place by each hit until the window
follows the game.

## Other emulators

**Emulators > Console RAM scan...** scans the emulator's large memory regions
for a value and shows hits relative to the region, with the console's byte
order (big-endian for GameCube, Wii, Wii U and PS3). It works with any
emulator (standalone snes9x, MAME, DOSBox, PPSSPP, DeSmuME, Dolphin and the
rest, which have no interface to ask); `wolfce-cli info <pid>` lists the regions it found
(`guest-ram:` lines) and the emulator it recognized.

## Online games

Emulated games are played offline. Wolf CE does not get around anti-cheat
in online games.

## How it is checked

`tools/check-emulators.sh` builds a throwaway Podman container with RetroArch,
its cores and standalone emulators (`test/emulators/Containerfile`; nothing is
installed on your system) and runs `test/console_ram_gate.py` there. The
programs it runs are written by `test/emulator_roms.py`: a few dozen bytes of
SNES, N64, Mega Drive, Master System, NES, GBA, Game Boy, PC Engine, DS, PSP, Dreamcast, Saturn (on a CD image), 32X, Commodore 64, Atari ST, Amiga (a boot block on a floppy image), Atari 2600 and DOS code each, made for this test (no game data and
no console maker's code). Each one stores the marker `0x5A5A1234` at the start
of the console's work RAM, counts at +4, and keeps copying +0 to +8. The gate
requires, per core: the RAM found by Wolf CE, the marker read by console
address, the counter moving, and a byte written at +0 copied by the console
program to +8. Twenty-two cores run this way: Snes9x and Mesen-S (SNES; bsnes
and bsnes-hd are the cases that must be refused), Mupen64Plus-Next and ParaLLEl N64,
Genesis Plus GX, PicoDrive and BlastEm (Mega Drive, and the Master System
on the first two), Nestopia and Mesen (NES), mGBA, Gambatte and SameBoy
(Game Boy), three Beetle PC Engine cores, melonDS and DeSmuME (DS),
PPSSPP, Flycast, Play! (PlayStation 2, which starts the test program
without a BIOS) and Dolphin as a core (GameCube, with Gecko codes; like
melonDS it writes its RAM through a second mapping, so "find what writes"
must say that it cannot see the writer). Cheat codes are applied to the running core where the
console has its own format: GameShark on the N64, CodeBreaker on the GBA
and the Dreamcast, Action Replay on the DS (with its offset codes), CWCheat
on the PSP, Pro Action Replay on the SNES and the Master System (also by
the RAM's mirror), each with a condition that holds and one that does
not where the format has conditions. The AI agents' tools (`console_ram`, `console_scan`, `console_write`,
`console_cheat`) run against every core through `wolfce-cli mcp`. The
Gecko codes and the agents' tools are also applied on Dolphin running its
test program (`tools/check-bios-emulators.sh`). The PlayStation 2 codes
(a `D` condition, 8, 16 and 32-bit writes and a `.pnach` line) are applied
on the Play! core; PCSX2 itself runs nothing without a BIOS, so there only
its RAM is found, written and read back.

## Emulators that need a BIOS or firmware

Wolf CE recognizes these standalone emulators by their program and finds the
console's RAM without running anything in them: from the pointer the
emulator keeps in a global it names in its symbol table, or from the shared
memory it maps the console's RAM from. `wolfce-cli console-ram`, Lua
`getConsoleRam()` and **Emulators > Find Console RAM...** work as for
RetroArch.

| Emulator | Console | Console RAM | How Wolf CE finds it | Checked |
|---|---|---|---|---|
| DuckStation | PlayStation | RAM, `0x80000000`, 2 MiB (8 MiB with the dev setting) | its `RAM` and `RAM_SIZE` | startup: found, written and read back |
| PCSX2 | PlayStation 2 | EE RAM, `0x00000000`, 32 MiB; IOP RAM, 2 MiB | its `EEmem` and `IOPmem` | startup: found, written and read back |
| RPCS3 | PlayStation 3 | user memory, `0x00000000` to `0x3FFFFFFF`, big-endian | its `vm::g_base_addr` | startup: found |
| Dolphin | GameCube / Wii | MEM1, `0x80000000`, 24 MiB, big-endian | its `dolphin-emu` shared memory | a test program: marker, counter and a written byte by console address |
| Cemu | Wii U | MEM2, `0x10000000`, big-endian | its `memory_base`, once a game runs | startup: recognized, no memory before a game |
| Eden, Citron, Sudachi (yuzu family) | Nintendo Switch | DRAM, `0x80000000` | its `HostMemory` shared memory | startup (Eden): found, written and read back |
| xemu | Xbox | | recognized only: use **Console RAM scan...** | startup: recognized |
| Azahar | Nintendo 3DS | FCRAM by physical address, `0x20000000`, 128 or 256 MiB | its FCRAM block, once a game runs | a test program: found by a scan for its marker, counter and a written byte |

No BIOS, firmware, keys or games are used in these checks:
`tools/check-bios-emulators.sh` downloads each emulator's official Linux
build into the build folder, unpacks it and starts it in a Podman container
(`test/bios_emulator_gate.py`); Dolphin runs `wolfce.dol`, a GameCube
program written byte by byte by `test/bios_emulator_programs.py`, which
Dolphin boots without the console's IPL, and Azahar runs `wolfce.3dsx`, a
3DS homebrew program made the same way, without the console's system files. Finding a value inside a real
game with these emulators still needs your own BIOS, firmware and game.

The 3DS addresses its memory through page tables, so a game's address
(the one 3DS cheat codes use) is not the FCRAM address; scan for the value
in FCRAM instead. xemu needs the Xbox's MCPX boot ROM and BIOS to start its
machine, so its RAM cannot be checked without them: use the scan there too.

A Switch game's own data moves with every start (the console places it
anywhere in DRAM), so Switch cheats are written relative to the game's
code rather than as fixed DRAM addresses; Wolf CE's scan still finds
values in DRAM.


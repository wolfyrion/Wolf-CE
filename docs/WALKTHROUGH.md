# A table for a new game, step by step

This is how the NieR:Automata table was made on 2026-11-28, on a game Wolf CE
had never seen (Steam, Proton), with the player in the game and one person at
a terminal. From the player's first numbers to a tested god mode and money
cheat it took about 15 minutes. Every step uses `wolfce-cli`; the same steps
exist in the GUI (Hunt a value, Find what writes, the Table editor).

Addresses below are the ones of that game build. They show what a result
looks like; your game's will differ.

## 1. Ask the player for two numbers that belong together

One number alone finds hundreds of places. Two that sit next to each other in
the game's data usually find one. The player read "HP 402 / 954" from the
status screen:

```bash
wolfce-cli scan <pid> --type grouped --value "i32:402@0;i32:954@4"
```

One result: `0x108c7698`. The same trick found nothing for money and
experience here, because this game keeps them far apart. That is normal: try
it, and go on to step 3 if it finds nothing.

## 2. Turn the address into something that survives a restart

The address is in the heap, so it moves. A pointer to the object usually sits
in the game's own data (the module). Dump the module's writable data and look
for values that point just below the address:

```bash
wolfce-cli modules <pid>          # the module's base and size
wolfce-cli read <pid> <base> <size> > module.hex
```

A value `0x108c6e40` at `NieRAutomata.exe+1020C88` pointed 0x858 bytes below
the HP: the player object. `wolfce-cli deref <pid> NieRAutomata.exe+1020C88 858`
checks the path. `wolfce-cli pointerscan` does the same search for you when
the path has more than one step.

## 3. Find a plain number by letting it change

Money was 1000. Keep the dump from step 2, let the player play until the
number is different (1710), dump again and keep the places that held 1000
before and hold something else now. In this game that left exactly one:
`NieRAutomata.exe+148C830`. Experience was found the same way. Two scans do
the same without files:

```bash
wolfce-cli scan <pid> --type i32 --value 1000
wolfce-cli scan <pid> --type i32 --value 1710 --previous <results folder of the first scan>
```

A value in the module needs no pointer path: `NieRAutomata.exe+148C830` is
the address to put in the table.

## 4. Find the code, not only the value

Freezing HP is a weak god mode (one big hit still kills). The code that
subtracts the damage is the better place. Watch the value while the player
takes a hit:

```bash
wolfce-cli watch <pid> 0x108c7698 --duration 45
```

On a Wine or Proton game this watches the main thread only, and here it
showed nothing although the HP went down. Then watch every thread (in the
GUI: "Every thread" in the prompt of Find what writes):

```bash
WOLFCE_WINE_WATCH_ALL_THREADS=1 wolfce-cli watch <pid> 0x108c7698 --duration 45
```

It reported one instruction, 216 times in 45 seconds:
`mov [rdi+858],r12d`. Something that writes every frame is a copy, not the
damage. The lines above it (`wolfce-cli disasm`) showed where the copy comes
from: `[rdi+10668]`, the player's real HP.

## 5. Read the code around it before changing anything

Searching the dumped module for the bytes of `sub [reg+10668],reg` found
three places that take damage off the real HP. Two of them are followed by a
jump that reads the result of the subtraction, so the replacement has to leave
a "not negative" result behind:

```
sub [rbx+10668],edi        29 BB 68 06 01 00
becomes
xor eax,eax ; nop          31 C0 0F 1F 40 00
```

Same length, no new memory, nothing to free: the safest kind of change. The
first version of this cheat changed a different function (one that looked
right and was never called for the player). The player's "HP still goes down"
showed that within a minute. Always have the change confirmed in the game.

## 6. See which code runs: the enemy's damage

For "one hit kills" there were four candidates that subtract from an enemy's
HP. `accessed` counts how often one instruction runs and on which addresses:

```bash
WOLFCE_WINE_WATCH_ALL_THREADS=1 wolfce-cli accessed <pid> 0x14066d578 --duration 20
```

One of the four ran 22 times on one address while the player fought, the
others never. That one became the cheat. Note: a game that pauses when its
window loses focus runs nothing while the player types an answer to you. Ask
them to play for two minutes without pausing.

## 7. Write the script so it can be found again

```
[ENABLE]
aobscanmodule(wolfKill,NieRAutomata.exe,75 0A ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 8B 87 58 08 00 00 8B 8F F8 BC 02 00)
registersymbol(wolfKill)
wolfKill+2:
  db 83 A7 58 08 00 00 00 0F 1F 00

[DISABLE]
wolfKill+2:
  db 85 DB 7E 06 29 9F 58 08 00 00
unregistersymbol(wolfKill)
```

The bytes the cheat changes are `??` in the pattern. With them in the
pattern, the script cannot find its place again while the cheat is on (after
Wolf CE was restarted, or when a second copy of the cheat is switched on).

Check the table before it touches the game, and against the running game:

```bash
wolfce-cli table-check table.CT
wolfce-cli table-game-check <pid> table.CT     # every pattern: found exactly once?
wolfce-cli table-convert table.CT Game.wce
```

A `.wce` in `~/.local/share/WolfCE/tables` that names the game's program is
offered on the Game page the next time the game runs.

## A shorter way since 2.1.8: start from the class names

Steps 1 and 2 searched for the player object by its numbers and then for a
pointer to it. A C++ game that keeps its class names gives both at once:

```bash
wolfce-cli pe-classes "path/to/eldenring.exe"        # the game need not run
wolfce-cli rtti <pid> --classes                      # the same on the running game
wolfce-cli rtti <pid> --objects CS::PlayerIns
```

The first two list the classes likely to hold the player's state first
(`CS::PlayerIns`, `CS::PlayerGameData` on Elden Ring). The third lists the
live objects of one class and, with `<-`, the places in the game's own
program that point to each, written like `eldenring.exe+3D5DF38` (an
example of the form, not a checked address): a base that stays the same
after a restart. `wolfce-cli rtti <pid> --value CS::PlayerIns 402` then
looks for the number from the status screen inside those objects and prints
each place as such a path. From there it is step 3 and on: find the value
inside the object (`wolfce-cli rtti <pid> <object> --fields 400` shows what
its first bytes point to, the Structure Dissector shows the rest), and read
the code that changes it. In the window it is Game Engines > C++ classes...
NieR:Automata, the game of this page, has 2,769 class names; whether one
of them is the player object of step 2 was not checked. Unity, Unreal and
Godot games have their own browsers instead.

## 8. What to leave alone

A list that looks like "the programs you own" was filled with all 17 pod
programs. The game's percentage went to 100, the menu still showed one: it
was the list the percentage is counted from. It was put back and nothing was
saved. With one example there is nothing to compare; wait until the player
gets a second one in the game, take a dump before and after, and read what
really changed. Do not guess inside someone's save.

Before any write: say what you will change, and tell the player not to save
until they have looked at the result.

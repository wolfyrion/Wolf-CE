# Trainers

A trainer is a set of cheats made for other people: pick the cheats, give it
a name, and Wolf CE writes one file. File > Export Trainer... makes one of
two kinds.

## Wolf CE trainers (.wce)

A `.wce` file with the cheats you picked, their groups, the table's Lua
script and symbols, and the presets that use only those cheats. Opening it
in Wolf CE (a double-click on the file, or `wolfce --trainer file.wce`)
shows only those cheats on the Game page, with their hotkeys, and attaches
to the game whenever it runs. Every kind of cheat works, because it runs in
Wolf CE: Auto Assembler scripts, Lua, pointers, freezes.

It is data, not a program, and it gets no more rights than any table:
Auto Assembler and Lua scripts ask before they run, Lua has no shell, no
native code and no file writes, and in trainer mode its Lua reads only files
in the trainer's own folder.

`wolfce-cli trainer-export table.CT out.wce [--key key.txt]` makes one in a
terminal.

## Program trainers

For people without Wolf CE: one program that runs in a terminal. It holds
the cheats a small program can do: values kept at an address, at
`module+offset` or behind a pointer path, and byte patches (an Auto
Assembler script made only of `aobscan`/`aobscanmodule`, labels and `db` or
`nop`). The export lists the cheats it leaves out and why (a script with
instructions needs Wolf CE's assembler; Lua needs Wolf CE).

A program trainer is not compiled per table. Every one is the same official
program, `wolfce-trainer-runner`, built once with Wolf CE, followed by the
cheats as data and a footer:

```
[runner][cheat data: JSON, "format": "wolfce-trainer"][footer: 128 bytes]
```

The runner only interprets the data: keep these bytes at this place, or
write these bytes where this pattern is and put the game's own bytes back
when the cheat goes off or the trainer ends. Nothing in the data runs. When
it starts, the runner shows who signed it and what it changes, and asks
before it touches the game. It finds the game by its program name (also
Wine's 15-character names), waits for it and attaches again after a
restart; `--launch <command>` starts the game as its child, which Yama
`ptrace_scope` 1 allows. Hotkeys work while the game has focus when the
keyboards can be read (`/dev/input`, the `input` group), and in its
terminal otherwise.

`wolfce-cli trainer-build table.CT out [--key key.txt]` makes one.

Each release has one runner, the same in the `.deb` and the AppImage, and
publishes its SHA-256 (`wolfce-trainer-runner-<version>.sha256`). It is built
on Ubuntu 22.04, so program trainers run on Ubuntu 22.04, Debian 12, SteamOS
and newer systems; it needs only libc (and loads libcrypto, when present, to
check signatures). A Wolf CE built from source has its own runner, so Check
a Trainer tells trainers made with another build apart from its own.

## Signing and checking

Anyone can write a program and call it a Wolf CE trainer, so a trainer can
be signed and checked:

- An author's signing key (Ed25519) is made the first time they sign and is
  kept in the desktop's keyring (`wolfce-cli trainer-key new key.txt` for the
  terminal). Its short name, the fingerprint, looks like `3F2A 91C0 5D17 E8B4`.
- A signed `.wce` carries the key and a signature over the table as Wolf CE
  writes it without the signature, so what is checked is exactly what runs.
  A changed cheat, or a file that was edited by hand, no longer matches.
- A signed program trainer's footer carries the key and a signature over
  the runner's SHA-256 and the cheat data.
- File > Check a Trainer... and `wolfce-cli trainer-verify file` read a
  trainer without running it and say:
  - for a program, whether its program part is this Wolf CE's runner, byte
    for byte. A trainer from another Wolf CE version has another runner: its
    SHA-256 is shown, to compare with the one published for that version.
  - whether it is signed, by which key, and whether anything changed since;
  - which game program it changes, and what each cheat does, in words.
- Wolf CE remembers which key each signer name came with. A trainer that
  calls itself by a known name but comes with another key gets a warning:
  that may be someone else.

What a signature proves: who made the file and that it is unchanged. It
does not prove the author is honest; scripts in a `.wce` still ask before
they run, and a program trainer still asks before it changes the game.

## The rule for users

Wolf CE trainers are `.wce` files you open in Wolf CE, or programs you check
with Wolf CE before you run them. Wolf CE never asks you to run a program
you downloaded unchecked.

# Upgrading to 2.0

Install 2.0 over 1.x the same way you installed 1.x: the `.deb` with
`sudo apt install ./wolfce_<version>_amd64.deb`, the Arch package with
`sudo pacman -U`, or a new AppImage or portable folder in place of the old
one. Nothing needs to be moved or converted.

## What carries over

Checked by installing 1.15.0, using it, then installing 2.0 over it:

- **Settings** in `~/.config/WolfCE/WolfCE.conf`: window layout, Memory
  Viewer, scan and network settings are read as they are.
- **Tables** in `~/.local/share/WolfCE/tables`: they load with every record
  and script.
- **Lua autorun scripts** in `~/.config/WolfCE/autorun`: they run at start as
  before.
- **Game profiles** you saved or imported (`~/.local/share/WolfCE/profiles`)
  keep their format (version 1).

The folders of the builds that were still called Cheat Engine are copied
once, on the first start, as in 1.x.

## What behaves differently

- **Lua value type numbers now match Cheat Engine's.** `vtAutoAssembler` (11)
  exists, and `vtPointer`, `vtCustom` and `vtGrouped` are 12, 13 and 14 as in
  CE (1.x used 13, 12 and 11). A memory record's `Type` reads
  `vtAutoAssembler` for a script record. Tables written for Cheat Engine now
  work as written. A script that compared `Type` with the old numbers, not
  with the `vt` names, needs the CE numbers.
- **`wolfce --help`** prints the options instead of opening the window.
- **Calling a Go function** (`executeCodeEx`, `wolfce-cli call`, Call
  Function Here...) is refused unless `WOLFCE_GO_CALLS=1` is set, because Go
  takes its arguments in other registers than C. 1.x passed C's registers
  without saying so.
- **Auto Assembler lines Keystone cannot finish** (such as a line that is
  only `+1` or `(`) are refused with an error at once (ARM: after two
  seconds) instead of freezing Wolf CE.
- **A table's Lua** may use only the pipes and sockets it opened itself.

## New in the files Wolf CE installs

- Every document in `docs/` is installed with the program, so Help can open
  the whole manual offline.
- `wolfce-cli` has new commands: `trace` and `break` for local processes,
  `gdb ... pointerscan`, `gdb ... asm` and `step`, and `python ... --set`.

## If something is missing

Run `wolfce-cli table-check <table>` on a table that no longer behaves, and
report what it says together with the table.

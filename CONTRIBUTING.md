# Contributing

Wolf CE is a native Linux memory scanner, debugger and trainer in C++20,
Qt 6 and CMake. It opens Cheat Engine tables and runs their Lua and Auto
Assembler scripts. It is for single-player games, reverse engineering and
learning.

## Three rules that are not up for discussion

1. **No Cheat Engine code.** Wolf CE is compatible with Cheat Engine's
   table files and script functions, but it is an independent program.
   Do not copy, port or translate any of Cheat Engine's source (its Pascal
   code, its Lua files, its forms), and do not add its artwork or
   documentation. Cheat Engine has its own licence, which does not allow
   what the MIT licence allows. Behaviour may be matched by reading its
   public documentation and by trying a table in both programs, never by
   reading its source into this one. If you have worked on Cheat Engine's
   source, say so in your pull request.
2. **No anti-cheat bypass and no detection evasion.** Not as a feature,
   not as an option, not as a "research" mode. Wolf CE warns when a game
   ships an anti-cheat and stays out of online play.
3. **Everything read from a file or from a game is untrusted.** Tables,
   trainers, ELF and PE files, DWARF, save files, cheat files and a game's
   memory can all be hostile: check every offset and count against a
   size, cap what you allocate, and add a fuzz harness for a new reader
   (`fuzz/README.md`). Table Lua and Auto Assembler scripts ask before
   they run; `shellExecute` and the functions that write local files stay
   off unless the user sets `WOLFCE_LUA_ALLOW_UNSAFE=1` outside the table.

## Build and run

```bash
sudo apt install build-essential cmake qt6-base-dev libcapstone-dev zlib1g-dev libdw-dev libssl-dev
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
build/wolfce            # the app
build/wolfce-cli --help # the command line
```

Lua 5.3 and TinyXML-2 are in `third_party/`; Capstone and Keystone are
fetched and built when your system has none (`THIRD_PARTY.md` lists all
of them with their licences).

Reading another process needs permission. Do not run the app as root.
Give the two programs the capability instead, as the packages do:

```bash
sudo setcap cap_sys_ptrace+ep build/wolfce cap_sys_ptrace+ep build/wolfce-cli
```

## Tests

- `build/cecore_test`: the main suite. A check prints a line that ends in
  `OK` or `FAILED`; any `FAILED` fails the run.
- `QT_QPA_PLATFORM=offscreen build/gui_lifecycle_smoke`: the broadest
  window test; the other `gui_*_smoke` programs cover single windows.
- Sanitizers: `cmake -B build-asan -DCECORE_SANITIZE=ON`, build
  `cecore_test` there and run it.
- Fuzzing: `tools/fuzz.sh` (`fuzz/README.md`).
- Checks against real programs are the `test/*_gate.py` scripts; the ones
  that need Wine, emulators or other machines run in containers
  (`docs/LOCAL_CI.md`).

A bug fix comes with a test that fails without it. A new feature comes
with a test and a line in `CHANGELOG.md` that says what a user can now
do. If something is only checked on made-up data and not on a real game,
say so in the docs; do not round it up.

## Where things are

```
core/       tables, Auto Assembler, trainers, agent tools, updates
platform/   reading and writing a process, ptrace, /proc
arch/       assembler (Keystone), disassembler (Capstone)
scanner/    memory scanner, pointer scanner
symbols/    ELF, PE and DWARF
debug/      breakpoints, tracing, find what writes
scripting/  the Lua engine and Cheat Engine's Lua functions
analysis/   game engines: Unity, Unreal, Godot, RE Engine, C++ classes
gui/        the Qt windows
test/       the suites and gates; fuzz/ the fuzz harnesses
```

A window only gathers input and calls a function in the Qt-free library,
so the same feature works from Lua and from `wolfce-cli` and can be
tested without a screen.

## Style

Match the code around you. Comments say why, in plain words. No em or en
dashes as punctuation in comments, docs or messages. The build is clean
with `-Wall -Wextra`; keep it so.

## Using AI tools

Much of Wolf CE is written with AI assistance and all of it is tested as
described above. You may use such tools too. You are responsible for
what you send: read it, run the tests, and do not paste in code whose
origin you cannot state. Rule 1 applies to what a tool produces as much
as to what you type.

## Security

Report a vulnerability privately, as `SECURITY.md` says.

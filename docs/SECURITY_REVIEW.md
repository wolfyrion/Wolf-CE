# Security review for 2.0 (2026-11-24)

A review of the surfaces where something outside Wolf CE's user can reach in,
or where a table or an agent could do more than it was allowed: the Lua
sandbox, the MCP server and its `--allow-writes` gate, `wolfce-cli ceserver`,
the GUI's single-instance socket, and the process ownership check. What
`SECURITY.md` promises was checked against the code and by running it.

## Lua sandbox (tables' scripts, without `WOLFCE_LUA_ALLOW_UNSAFE`)

37 escape attempts were run in `wolfce-cli lua`: the shell (`os.execute`,
`io.popen`, `shellExecute`), the interpreter internals (`package`, `require`,
`debug`, `dofile`, `loadfile`, `string.dump`, binary chunks through `load`),
file writes and changes (`io.open` for writing or appending, `io.output`,
`writeToFile`, `deleteFile`, `renameFile`, `copyFile`, `createDirectory`,
`saveTable`, `createFileStream` for writing), code in Wolf CE itself
(`write*Local`, `executeCodeLocal(Ex)`, `autoAssemble` into itself,
`openProcess` of Wolf CE's own process, `loadModuleLocal`, `compile` into
itself, `setCustomTCCParameters`, `injectLibrary` into itself) and the network
(listening on every interface, connecting to another machine, `getInternet`
off this PC). All were refused.

**Found and fixed:** the pipe and socket functions under `createPipe`,
`connectToPipe`, `createServerSocket` and `connectToTCPServer`
(`wolfcePipeSend`, `wolfcePipeRecv`, `wolfcePipeClose`, `wolfcePipeAccept`,
`wolfceTcpAccept`) took a file descriptor number from the script and used it
as it was. A table could send to and read from any of Wolf CE's own sockets
(its D-Bus session bus connection, through which the user's services can be
driven, the display connection, a ceserver connection), accept connections
meant for Wolf CE, or close its files. They now act only on the pipes and
sockets the script opened itself (`scripting/lua_tier4.cpp`), and
`test_lua_pipes` checks that another number is refused and left open.

## MCP server (`wolfce-cli mcp`)

It talks only over the stdio of the client that started it. Every tool that
changes the game checks `--allow-writes`: `write`, `set_frozen` (freezing),
`set_appearance`, `aa_enable`, `aa_disable`, `java_set`, `java_freeze` and
the Java helper, `find_accessed_addresses` (a breakpoint in the game's code),
and `find_appearance` on a Mono game (a helper in the game). Turning writes
off ends every freeze. Scripts are dry-run and may not load libraries,
include files, start threads or compile code.

**Found and fixed:** `save_table` could replace any existing `.CT`, `.json`
or `.wce` file with `overwrite: true` even without `--allow-writes` (a
settings `.json` of another program, for example). Replacing a file now needs
the opt-in; a new file can still be saved (`core/agent_tools.cpp`,
`docs/MCP.md`, a check in `cecore_test`). The in-app AI Assistant already
asks before every save.

## `wolfce-cli ceserver`

It listens on 127.0.0.1 only and drops a connection whose owner (from the
kernel's socket table) is another user. Lengths from the client are capped
(64 MB transfers, 64 KiB discards, 256 open handles), and every process it
opens goes through the same ownership check as the rest of Wolf CE. The new
find-what-writes and trace over ceserver (#196) use the server's debugger on
handles it already opened. No change needed.

## Process ownership

`LinuxProcessHandle::stillOwned` checks on every access that the process
belongs to the caller's user and group (by `/proc/<pid>` or, for a process
that made itself non-dumpable, its real, effective, saved and filesystem
ids), so the `cap_sys_ptrace` the `.deb` grants never reaches another user's
processes, through the GUI, the CLI, Lua, MCP or ceserver alike. No change
needed.

## GUI single-instance socket

A local socket only the same user can connect to (`UserAccessOption`); it
passes a second start's arguments to the running window. Anything that can
connect already runs as that user. No change needed.

## Notes, not fixed

- A Lua table's own localhost TCP server (`createServerSocket`) accepts
  connections from other users' programs on the same computer, as Cheat
  Engine's does; the table chose to listen. Its pipes check the peer's user.
- The ceserver protocol has no fuzz harness of its own; its lengths are
  capped as above.

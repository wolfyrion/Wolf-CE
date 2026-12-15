# Scripting the reverse-engineering toolkit

Everything the GUI does is a thin wrapper over a cecore function, so the same
work is fully scriptable from Lua, in the GUI's **Lua console** or headless via
`wolfce-cli lua <script.lua>` / `wolfce-cli lua -e "<code>"`. This guide covers the
static analysis and IL2CPP APIs added on top of the classic CE memory/scan/AA
bindings. Runnable versions of every snippet here live in [`../examples/`](../examples).

All of these functions operate on the **currently open process** (`openProcess`)
unless a file path is given, and they return `nil, "message"` on failure rather
than raising, so guard the result:

```lua
local layout = getIl2CppClassLayout("Player")
if not layout then print("no IL2CPP here"); return end
```

---

## Typed memory access

### CEServer targets

CE's `connectToCEServer(host, port)` is there too: after it, `openProcess(pid)`
opens processes through that server, and `connectToCEServer()` goes back to
local processes.

`connectToCeserver(host, port, pid [, timeoutMs])` opens a remote target and returns
its PID or `nil, error`. The optional positive millisecond transport budget defaults
to 5000. For a slow connection, choose a larger budget:

```lua
local pid, err = connectToCeserver("127.0.0.1", 52736, 1234, 15000)
assert(pid, err)
```

The budget covers one complete command, including its header and payload, instead
of restarting for each arriving byte. Debug-event waits additionally allow their
requested wait duration. A failed connection preserves the previously opened
process. Port, PID and timeout values are checked before any network request.
The same function works in the GUI Lua console and in `wolfce-cli lua` scripts.
System hostname resolution can still outlive this socket budget.

### GDB / QEMU targets

Connect to a stopped stub using an endpoint instead of a local process ID:

```lua
local ok, err = connectToGdb("127.0.0.1", 1234, {
  byteOrder = "little",
  pointerWidth = 8,
  timeoutMs = 2000,
  regions = {{base=0x40000000, size=0x1000}}
})
assert(ok, err)
print(getTargetInfo().program.architecture, getTargetInfo().transport)
local original = assert(readGdbRegister("v0"))
assert(#original == 16)
assert(writeGdbRegister("v0", original))
assert(disconnectProcess())
```

The example range and `v0` register apply to an ARM64 QEMU `virt` CPU. Use the
actual target's addresses, data format and register names. All options are
optional: omitted ranges use the stub's memory map, and omitted data order or
pointer width retain XML-derived metadata (possibly unknown). `byteOrder` accepts
`little`, `big`, or `unknown`; `pointerWidth` accepts 4 or 8; `timeoutMs` is a
socket transaction timeout from 1 to 60000 milliseconds. System DNS resolution
uses the system resolver and can take longer. Regions are scan/map declarations,
not an access-control boundary for explicit reads or writes.

`stepGdb([count])` single-steps the stopped CPU `count` times (1 to 1000) and
returns its `pc` as a number, or `nil, error`; `assemble(text, address)` uses
the guest CPU's instruction set, so its bytes can be written into guest RAM
with `writeBytes`. From the command line, `wolfce-cli gdb HOST PORT` also takes
`asm ADDRESS "instruction"` (assembled, written, read back and decoded),
`write ADDRESS HEX --verify` (the bytes read back) and `step [COUNT]`.

`connectToGdb` returns `true` or `nil, error`; a failed connection preserves the
existing target. `getGdbRegisterInfo()` returns an array of `{name,bits,number,type}`
from the stub's XML. Register reads return binary strings of the described width;
writes require that exact width. Unavailable registers return `nil, error`, never
invented zeros. `disconnectProcess` returns `true` or `nil, error`, clears the Lua
target and rejects stale accesses. A successful detach normally resumes the stub.

When the stub reports individual-register packets as unsupported, the shared
client uses its XML layout to read or edit the whole register bank. Wire fields
follow increasing register numbers, including sparse or out-of-order XML.
Each edit rereads the bank and preserves its other known bytes. Missing trailing
registers remain unavailable. Whole-bank writes are rejected when they cannot
preserve an unrelated unavailable field or exceed the negotiated packet size;
errors and malformed individual replies never trigger a fallback write.

The GUI's File connection action points the shared console at its GDB target.
Calling `connectToGdb` inside Lua selects the Lua engine's target; it does not
retarget the main GUI. Raw bytes and supported guest disassembly remain available
when data byte order is unknown. Typed access needs known data order and pointer
width. Numeric, pointer and Unicode scans follow the program's data format; raw byte
scans remain available when that format is unknown. This transport does not yet implement logical guest
process selection, MMU translation, native allocation/injection, or a full
`DebugSession`.
Host-only `pause`/`unpause` return `false` for remote or exited targets;
`getProcessDir` returns an empty string, and `branchMap` returns `nil, error`.
Remote identifiers cannot select a frontend-host process or perf sampler.

### Memory scans and captured values

`createMemScan()` uses the selected program's data byte order and pointer width,
including big-endian data and four-byte pointers on a 64-bit CPU. Its methods are
`firstScan(scanType, valueType, value[, start, stop, alignment, stringEncoding, format])`
and `nextScan` with the same arguments. Bounds default to the frontend's full
address range. `stop` is the inclusive last byte; the complete value must fit
inside either scan's range. Narrowed next-scan bounds exclude old rows before
reading target memory.
The optional `format` table accepts `byteOrder="auto"|"little"|"big"` and
`pointerWidth=4|8`. This permits known encoded data independently of the CPU ABI.
Custom formulas using the pointer value type also use that chosen width.
Unknown formats require an explicit choice for numeric or pointer scans;
raw byte patterns retain their normal behavior. Invalid values/options return
`false, error` and preserve the previous successful result.

```lua
local scan = createMemScan()
local format = {byteOrder="big", pointerWidth=4}
assert(scan:firstScan(0, 2, "0x12345678", 0x1000, 0x1003, 1, nil, format))
for i=0,scan:getFoundCount()-1 do
  print(string.format("0x%x",scan:getAddress(i)),scan:getValue(i))
end
assert(scan:nextScan(7, 2, "0", 0x1000, 0x1003, 1, nil, format))
print(scan:getValue(0),scan:getValue(0,true))
```

Here scan type `0` is exact, `7` is changed, and value type `2` is a four-byte
integer (`13` selects pointers). Result indexes start at zero.
`getValue(index[, first[, valueType]])` decodes saved sample bytes without rereading the
process; `first=true` returns the original first-scan sample. It returns a string,
or `nil` for an absent row; decoding/backing-file errors return `nil, error`.
Grouped, custom, binary and all-type samples display their raw hexadecimal bytes.
All scans (`valueType=10`) retain the numeric types that matched at each address.
Subsequent All scans compare those types numerically and remove failing candidates;
they cannot introduce a type that failed an earlier scan. Short readable fields
remain valid when adjacent bytes become unreadable. Displayed hex bytes cover
only the widest surviving candidate, excluding saved-record padding.
`getValueTypes(index)` returns an array of surviving type codes: `0` byte,
`1` two-byte integer, `2` four-byte integer, `3` eight-byte integer, `4` float,
and `5` double. Pass one of those codes as the third `getValue` argument to decode
that candidate, for example `scan:getValue(0, false, 4)`. A next scan can also
select a concrete surviving numeric type, producing ordinary typed results.
All values use one strict parser across GUI, CLI and Lua. Decimal and scientific
notation, a comma decimal separator, signs and `0x` hexadecimal values are
accepted. Fractional integer boundaries remain exact, including values near
64-bit limits; invalid tokens return an error instead of scanning a truncated
prefix or zero. GUI rounding precision includes the exponent. `inf`, `-inf` and
`nan` describe floating values; NaN never compares equal and creates no integer
candidate. Numeric input outside the parser's double range is rejected.
Float and Double scans use the same strict floating parser and retain scientific
notation's decimal precision across GUI, CLI and Lua. The optional format fields
`rounding="exact"|"rounded"|"truncated"|"extreme"` and `tolerance` apply to
Float, Double and All scans. Exact compares at the stored type's precision;
Rounded uses half a decimal place from the original input; Truncated compares
integer parts; Extreme compares absolute differences with the supplied tolerance.
Rounded, Truncated and Extreme retain the original search value rather than
narrowing it to a float first. Tolerance must be finite and nonnegative;
zero selects the automatic tolerance. Invalid options preserve the last result.

For any ordinary numeric Between scan, including integer, pointer, Float,
Double and All, put the upper value in `format.value2`:

```lua
assert(scan:firstScan(1, 10, "1.5", start, stop, 1, nil, {value2="2.5"}))
assert(scan:firstScan(0, 4, "1e-1", start, stop, 1, nil, {rounding="rounded"}))
assert(scan:nextScan(0, 4, "0.1", start, stop, 1, nil,
                    {rounding="extreme", tolerance=0.05}))
```

Here scan type `1` is Between. Both bounds are required and can be reversed.
Comparisons that do not use a search value ignore the value text.
Worker allocation/backend failures return `false, error` after worker cleanup.
The previous successful scan remains available, so the same scan object can retry
once the failure is resolved. Failed operations attempt to remove their partial
result files without hiding the original error if cleanup itself fails.
Percentage comparisons use their percentage thresholds independently of ordinary
All search bounds. CLI `--percent` and `--percent2` require finite numeric values;
`--percent2` requires `--percent`.
Legacy All snapshots without candidate metadata require a fresh All first scan;
their original matching types cannot be recovered from raw bytes alone.
Keep explicit format options on subsequent scans of manually encoded data.
Automatic next scans reject byte-order or pointer-width changes from the captured
format; changing an ordinary typed result's record width requires a fresh first scan.
GUI scan format controls use the same backend options. Results added to the
address list retain their captured encoding for the record's live value, edits
and freezing, including Lua reads of that GUI memory record's value. Table
formats persist `dataByteOrder` (`little`/`big`, absent means Auto) and
`pointerWidth` (`4`/`8`, absent or zero means Auto); XML tables use the
`LinuxDataByteOrder` and `LinuxPointerWidth` extension tags. These describe value
bytes; pointer-chain address expressions continue to use the selected target's ABI.

### Program data format

Target-aware reads and writes use the selected program's pointer width and byte
order. This can differ from its Unix loader under WoW64. An explicit
`{bigEndian=false}` or `{bigEndian=true}` overrides detection.

```lua
local target = getTargetInfo()
print(target.program.architecture, target.program.pointerWidth, target.program.byteOrder)
print(target.host.abi, target.transport)
local features = getTargetCapabilities()
print(features["hardware watchpoint"].state, features["hardware watchpoint"].reason)
```

Capability states describe backend availability. Permissions and changing memory
mappings are checked when an operation runs. See the [compatibility matrix](COMPATIBILITY.md).

When the backend refuses an operation for the attached target (unsupported
architecture or transport, another debugger already tracing it, pending
recovery), the call reports that capability reason instead of failing silently:
`allocateMemory`, `fullAccess`, `createSimpleHook`, `findWhatWrites`,
`findWhatAccesses` and `breakAndTrace` return `nil, reason`, and
`debug_setBreakpoint` returns its bookkeeping id plus the reason as a second
value. At an ARM stop, `debugger_onBreakpoint` also sees `X0`..`X30` (ARM64) or
`R0`..`R12` (ARM32), `SP`, `PC` and `PSTATE` (read-only); `BPAddress` is the
portable breakpoint address. CE scripts that ignore extra results keep working unchanged.

Symbols of the attached process resolve as soon as `openProcess` returns
(`getAddress('UpdateHealth')`, `injectLibrary`); `reinitializeSymbolhandler()`
is only needed after the target loads new modules. `executeCode` and
`injectLibrary` borrow a thread that is running user code: when every thread
of the program is blocked in a system call they return `nil` and say so, and
a static program that lacks `pthread_detach` or a dynamic loader is refused
with that reason.

`getTargetInfo().pendingRecovery` reports pending native syscall/call restoration,
private-frame cleanup or active Lua debugger-session recovery.
`retryPendingOperations()` retries those owners and returns `true` after recovery, or
`nil, error`. Native allocation/protection/free share one ptrace owner thread and
retry automatically; a failed caller or a new handle does not discard its recovery
record. Shutdown waits for verified restoration before that owner exits.

An interrupted native call retains its code, stack and owner until it actually
returns and restoration succeeds. `resumePendingCallSignal(deliver)` explicitly
continues a call stopped on a genuine signal, delivering it when `deliver` is
`true`, or suppressing it when `false`. It returns `true` on completed recovery,
or `nil, error` while recovery remains pending. Suppressing a synchronous fault
can fault again at the same instruction; it does not turn that fault into a return.

`debug_removeBreakpoint(id)` returns `nil, error` if cleanup fails and retains its
bookkeeping for retry. A previously removed session breakpoint can be removed
again after automatic recovery. When the process executes a replacement program,
the event pump clears its old breakpoint list, calls `debugger_onProcessExecuted()`
if defined, and resumes the replacement. Events from an older memory image cannot
apply their register edits to the new program.
An ordinary signal that interrupts stepping stays stopped while breakpoint code
is restored. The pump calls `debugger_onSignalReceived()` if defined and exposes
its number as `DebugSignal`, then resumes with the original signal delivery.
If the selected task exits while stepping and another thread survives, the pump
calls `debugger_onThreadExiting()` if defined. `DebugExitingThread` identifies the
departing task; the register globals describe the real selected survivor. The
pump does not apply register-global edits from this notification, then resumes
the remaining group. Failed exit-stop detach retains recovery on its original
owner until retry succeeds.

`readValue(address, type[, options])` returns a text value, or `nil, error`.
`writeValue(address, type, value[, options])` returns `true, bytesWritten`, or
`false, error`. Both accept numeric addresses and GUI address expressions.
Text preserves every bit of unsigned 64-bit integers; use decimal or hex strings
when a value exceeds Lua's integer range.

```lua
assert(openProcess("game"))
local slot = "[game+0x120]+0x8"
local ok, bytes = writeValue(slot, "u64", "18446744073709551615", {
  bigEndian = true,
  codec = "xor:0x25"
})
assert(ok, bytes)
local value, err = readValue(slot, "u64", {bigEndian=true, codec="xor:0x25"})
assert(value, err)
print(value)
assert(writeValue(0x123400, "unicode", "世界 😀", {terminate=true}))
```

Types include `byte`/`i8`/`u8`, `i16`/`u16`, `i32`/`u32`, `i64`/`u64`,
`pointer`, `float`, `double`, `string`/`utf8`, `unicode`/`utf16`, and `aob`.
Options are `hex`, `signed`, `bigEndian`, `codec`, `encoding`, `size`, and
`terminate`. The default string read size is 64 bytes; array reads use `size`
as their exact byte count. The pointer width follows the target. `terminate`
is false by default. `unicode` follows `bigEndian`; `string` uses `encoding`
(default UTF-8). Write values may be strings or numbers. Byte arrays contain
concrete hex bytes separated by whitespace or commas.

### Classic CE memory and table functions

These follow Cheat Engine's own Lua API:

- `readByte`, `readSmallInteger`, `readInteger`, `readQword`, `readPointer`,
  `readFloat`, `readDouble`, `readString`, `readBytes` and the matching
  `write*` functions take a number or an address expression such as
  `"game+1234"` or `"[[base]+10]"`. An expression that does not resolve reads
  as `nil` and writes as `false`.
- `readByte`, `readSmallInteger` and `readInteger` are unsigned unless the
  second argument is `true`. `readShortInteger`/`writeShortInteger` are CE's
  one-byte aliases of `readByte`/`writeByte`.
- `readString(address, maxLength, widechar)` decodes UTF-16 when `widechar`
  is true. `maxLength` counts bytes in both forms.
- `AOBScan` and `AOBScanModule` return `nil` when nothing matches.
- Methods of address lists, memory records, streams and string lists work
  with `:` and `.`: `getAddressList().getMemoryRecordByDescription("x")`.
- `mr.OnActivate` and `mr.OnDeactivate` are separate handlers, called as
  `handler(memoryrecord, before, currentstate)` after the record changed
  (`before` is `false`; handlers cannot yet cancel a change).
- `openProcess` refuses Cheat Engine's own process: a table could otherwise
  rewrite Cheat Engine's memory and lift the default-deny rules. Those rules
  read `CECORE_LUA_ALLOW_UNSAFE` once, when the Lua engine starts.

Breakpoint conditions and custom scan formulas run in small separate Lua
states with an instruction budget and a 16 MiB memory cap. They have no
`pcall`, `xpcall`, `setmetatable` or string pattern functions
(`find`, `match`, `gmatch`, `gsub`), and `string.rep` results are capped at
1 MiB. Once the budget runs out, every further instruction fails.

Auto Assembler supports nested `{$if expression}`, `{$else}`, and `{$endif}`
blocks. Conditions use Lua truthiness, including truthy zero and empty strings.
Inactive branches do not evaluate their conditions or execute embedded
`{$lua}`/`{$ccode}` blocks. Active Lua blocks run in source order, so later
conditions can use variables defined by earlier blocks. The CLI runs these
scripts through `wolfce-cli autoasm <target> <file.aa>`.

`{$luacode name=register ...}` ... `{$asm}` runs Lua each time the game
reaches that place, with the named registers as Lua variables; what the Lua
leaves in them goes back into the registers (x86 and x86-64 general
registers, 32-bit halves too):

```
newmem:
{$luacode vBase=rcx}
if readInteger(vBase) < 100 then writeInteger(vBase, 9999) end
{$asm}
  mov eax,[rcx]
```

Cheat Engine injects its Lua client into the game for this. Wolf CE puts a
short stub there instead: the game's thread stores the registers beside the
stub and waits while Wolf CE runs the Lua (in the GUI, and in Lua's own
`autoAssemble`). If nobody answers within 200 ms (measured with the CPU's
time stamp counter), the game goes on with the registers as they were, and
that place stops waiting altogether until Wolf CE looks again: a busy Wolf
CE loses no request, and a Wolf CE that was closed with the cheat on (or
whose Lua is busy with a long call) costs the game one pause of 200 ms, not
one per pass. Each reach of the place costs a round trip to Wolf CE, so a
place the game reaches every frame slows it.

Module expressions in Auto Assembler use the selected process's current module
snapshot for each execution, including after `exec`. Removed modules no longer
resolve merely because the same assembler previously saw them. Explicitly
registered symbols take precedence over module names and retain their cleanup
ownership; unregistering them exposes the current module again. Syntax-only
checking has no process snapshot and preserves explicit symbols.

`generateCodeInjectionScript(address)`, `generateAOBInjectionScript(address)`
and `generateFullInjectionScript(address)` return CE's injection templates for
an address or expression (stolen instructions relocated into a code cave,
original bytes captured for `[DISABLE]`); CE appends them to a `TStrings`,
here they are returned as text.

From Lua, `autoAssemble(script)` returns `true` plus a disable-info object
(or `false, error`), and `autoAssemble(script, disableInfo)` undoes that
activation, as in Cheat Engine.

Function and variable names from the target's symbol tables (ELF `.symtab`,
`.dynsym`, separate debug files) also resolve in name references:
`alloc(newmem,256,UpdateHealth)` places the cave near the function,
`define(hook,UpdateHealth)` then `hook:` patches it, and `[UpdateHealth+5]` or
`UpdateHealth+0:` work as expressions. A plain undeclared `UpdateHealth:` line
patches the function wherever it appears, as long as the function lives in the
game or in a library other than the C runtime and the loader (libc, ld-linux,
libm, libpthread, libdl, librt, libresolv), so a script can patch several
functions in a row or hook several sites around one shared cave. Mangled C++
names (`_ZN6Player12UpdateHealthEi:`) work the same way. The main executable's
symbol wins over a library's. A name the script uses bare in an instruction or
data line (`jmp exit`, `dq health`) stays a local label, and so does a name that only the C runtime or
the loader defines, so a data label such as `index:`, `time:` or `exit:` in a
code cave never lands on a libc function; to patch libc, write
`define(hook,time)` and `hook:`. Such a name is refused instead when, as a
label, it would have no address (`exit:` at the top of a section) or when it is
the alloc's near address. In `[DISABLE]` the name is the address `[ENABLE]`
hooked. A syntax check has no target: it parses an undeclared name as a label
unless it is an alloc's near address, and lists the names that the target
decides when the script is enabled.

Instruction operands follow Cheat Engine's number rules: hex by default,
including letter-first hex (`mov al,FF`, `[rax+C8]`), `#` for decimal
(`mov eax,#1000`) and `$` as an explicit hex prefix.

The Auto Assembler's injection templates use the live disassembler selection.
Code, AOB, Full, and Pointer injection prompt with its module offset already
filled in. Addresses, quoted module offsets, and symbol expressions are accepted.
Selected instruction ranges are preserved; shorter selections expand to whole
instructions covering the five-byte hook. Generated scripts contain editable
original instructions, a byte assertion, exact disable bytes, and a disassembly
snapshot. Relative branches and RIP-relative operands are relocated into the cave.
AOB templates require a verified unique signature. Pointer templates capture a
chosen target-sized register into the registered `pPlayerBase` symbol.

`reassemble(address)` emits the source instruction at the current assembly
address. ARM64 uses its original bytes to preserve ADR/ADRP addresses, live
literal addresses and relative branch targets; following labels account for
expanded instructions. A source whose output size changes after label sizing
fails with rollback; same-size updates remain usable. An unreadable/invalid
source or a relocation requiring
unapproved register clobbers/indirect branches fails with rollback of earlier
writes. Native ARM64 executable-page writes use the shared kernel cache adapter,
as do `nopInstruction` and its `writeBytes` undo. NOP encoding follows the actual
instruction ISA: x86 uses `90`, ARM64 uses `1F 20 03 D5` on aligned four-byte
instructions. Other transports/ISAs need their own code-cache adapter. The caller
still coordinates execution and mapping lifetime for edits spanning multiple
instructions; native ARM64 hook templates remain pending.

Auto Assembler `nop` emits one instruction for the selected code architecture;
`nop 3` emits three complete NOP instructions (three bytes on x86, twelve on
ARM64). Forward-label sizing uses that same encoding. Misaligned ARM instructions,
negative/trailing counts, overflowing ranges and buffers above 256 MiB fail
before mutation. `loadbinary` uses the same destination-aware patch path.

---

## Mono dissection

`monoDissect([timeoutMs])` returns a fresh `{ready, error, images}` view from the
target's Mono runtime, including field types, offsets and static flags. Repeated
calls reuse the resident agent and enumerate currently loaded assemblies.
Request, runtime and injection errors appear in `error` with `ready=false`;
missing targets or agents return `nil` and a message. The default timeout is
10 seconds. `findMonoFunction(namespace, class, method[, parameterCount])`
returns the runtime's native JIT address for that exact method, or `nil` when
unavailable. Negative parameter count `-1` accepts any overload. Long CLR names
are preserved rather than truncated to a fixed 255-byte field.
`findMonoInstances(namespace, class[, limit])` returns a list of the class's live
objects and its vtable address: every Mono object starts with its class's
vtable, so the pointer-aligned words in private writable memory holding it are
the objects (at most `limit`, default 10000; another reference to the vtable,
such as the runtime's own class data, is a possible false positive). It returns
`nil` and a message when the class is not found or cannot have objects of its
own (an interface, an abstract or static class, a generic definition). Verified
on plain Mono; a Unity player that keeps objects in another domain is not
covered yet. The Mono Dissector's class menu offers the same as
"Find instances".

Initial injection requires the native loader/call backend and ptrace permission.
Native Mono `.exe` assemblies retain their Unix pointer and execution ABI.
The agent uses a separate connection for each request and finishes its runtime
thread before replying. Host access follows the target's PID and mount namespaces;
an agent exposed by a bind mount is resolved only after file identity matches.
Other filesystem layouts require the agent to be accessible inside the target.
The installed agent is located beside the loaded engine library, including
custom library directories. Metadata beyond the 64 MiB response cap returns a
clear error; subsequent method lookups can still succeed.
Privately loaded Mono libraries are supported without changing their symbol
visibility. Requests borrow the runtime library only while its API is in use.
After runtime cleanup or library unload, dissection reports an unavailable
runtime and method lookup returns no address. Invalidated process handles are
rejected before dispatching a request.
Returned raw object/code addresses still need runtime lifetime coordination for
GC movement, domain unloading and JIT replacement.

## IL2CPP (Unity) dissection

Unity's IL2CPP backend compiles C# to native code and strips the managed
metadata into a `global-metadata.dat` file next to the `GameAssembly` module.
cecore parses both, entirely offline (no runtime hooks, works on Proton/Wine
targets), to recover class layouts, field offsets, value types, and method code
addresses. Metadata versions **27-31** are supported.

| Function | Returns |
|---|---|
| `getIl2CppMetadataPath()` | path to the located `global-metadata.dat`, or `nil` |
| `getIl2CppClasses([path])` | offline metadata view: `{version, decoded, classes = { {image, namespace, name, fullName, fields = {"name",…}} }}` (names only, no offsets) |
| `getIl2CppClassLayout(filter)` | full layout for classes whose `fullName` matches the substring: fields (offsets/types) **and** methods (rva) |
| `getIl2CppObjectLayout(class)` | one class's **complete** instance layout: own fields **plus every inherited field** (walking the base chain), each tagged with `declaringType` |
| `getIl2CppMethods(class)` | `{ {name, rva, address}, ... }` for one class |
| `findIl2CppMethod(class, method)` | the live code address of one method, or `nil` |
| `getIl2CppStructure(class)` | the class as a dissector `StructureDefinition` |

`getIl2CppClassLayout` is the workhorse: one call resolves an entire class (or
every class matching a substring) against the binary in a single pass. Each class
also carries `parent` (its base class's full name, e.g. `UnityEngine.Component`).

```lua
for _, c in ipairs(getIl2CppClassLayout("UnityEngine.Vector3")) do
  print(c.fullName)                                  -- "UnityEngine.Vector3"
  for _, f in ipairs(c.fields) do
    print(string.format("  +0x%X %s", f.offset, f.name))   -- +0x0 x, +0x4 y, +0x8 z
  end
  for _, m in ipairs(c.methods) do
    print(string.format("  method rva=0x%X %s", m.rva, m.name))
  end
end
```

Field entries carry `name`, `offset` (byte offset inside the object),
`static`, `const`, and `typeName`, the resolved managed type (`System.Single`,
`UnityEngine.Vector3`, `System.String`, `List\`1<System.String>`,
`Dictionary\`2<System.String, System.TimeZoneInfo>`, `MyClass[]`, …), read offline
from the binary's `Il2CppType` table with generic arguments spelled out. Method
entries carry `name` and `rva` (offset inside the GameAssembly module); add the
module base for a live address, or use `findIl2CppMethod` which does that for
you:

```lua
local addr = findIl2CppMethod("Player", "TakeDamage")   -- 0x7f... live address
```

`getIl2CppClassLayout` lists a class's **own** fields. To overlay a live object
you usually want its **full** layout, including inherited fields, from
`getIl2CppObjectLayout`:

```lua
local o = getIl2CppObjectLayout("Enemy")     -- Enemy : Character : Entity
for _, f in ipairs(o.fields) do              -- own + inherited, sorted by offset
  local from = f.declaringType ~= o.class and ("  (from " .. f.declaringType .. ")") or ""
  print(string.format("  +0x%X %s %s%s", f.offset, f.typeName, f.name, from))
end
```

See [`examples/il2cpp_dump.lua`](../examples/il2cpp_dump.lua) and
[`examples/il2cpp_hook.lua`](../examples/il2cpp_hook.lua). The CLI mirrors this
offline (no attach needed), straight from a `global-metadata.dat`:

```sh
wolfce-cli il2cpp <global-metadata.dat> --class Player --fields   # offsets + managed types
wolfce-cli il2cpp <global-metadata.dat> --object Player           # full inherited object layout
```

### Turning a class into a dissectable structure

`getIl2CppStructure` returns the class as a `StructureDefinition` (the same type
the GUI's Structure Dissector uses), so you can overlay it on a live object
address, walk instance fields with their resolved value types, and read them.
Statics and constants are dropped (they are not part of the instance).

---

## Native structs from DWARF

The native analog for C/C++ targets built with debug info (`-g`): recover struct
layouts from DWARF and lay them over live memory.

| Function | Returns |
|---|---|
| `listDwarfStructs([elfPath])` | `{ "GameState", "Entity", ... }` |
| `getDwarfStructure(name[, elfPath])` | `{name, size, fields = { {name, offset, size, type, typeName} } }` |

`typeName` is a short cecore value-type name (`int32`, `float`, `pointer`, …)
resolved through typedef/const/pointer/array chains, so you can pick the right
`read*` for each field. See [`examples/native_struct.lua`](../examples/native_struct.lua).

---

## PE modules (Wine / Proton)

Windows games under Proton map real PE modules (`GameAssembly.dll`,
`UnityPlayer.dll`, …). cecore parses their export and import tables so you can
resolve a function by name to a live address (an ideal hook target), or find
which IAT slot a module uses to reach an imported API.

| Function | Returns |
|---|---|
| `getModuleExports(nameOrPath)` | `{ {name, ordinal, rva, address, forward?}, ... }` |
| `getModuleImports(nameOrPath)` | `{ {dll, name, ordinal, iatRva, iatAddress}, ... }` |

`address` is the live VA (module base + rva); `iatAddress` is the live address
of the import's IAT slot. Exported symbols are also folded into the normal
symbol resolver, so `getAddress("GameAssembly.dll+il2cpp_domain_get")`-style
lookups work too.

```lua
for _, e in ipairs(getModuleExports("GameAssembly.dll")) do
  if e.name == "il2cpp_runtime_invoke" then print(string.format("0x%X", e.address)) end
end
```

---

## Reverse engineering

Static helpers that read and disassemble the target without running its code.

| Function | Returns |
|---|---|
| `createSignature(address[, maxBytes])` | `pattern, unique`: an AOB signature, wildcarded and grown until unique within its module (search it with `AOBScanModule`; not checked process-wide) |
| `findReferences(address)` | `{ {address, target, type, text}, ... }`: static xrefs (calls, jumps, lea/mov rip-rel) |
| `enumerateFunctions([module])` | `{ {address, references}, ... }`: candidate function entry points |
| `buildCallGraph([module])` | `{ {caller, callee, callSite}, ... }`: static call edges |
| `findReferencedStrings([module])` | `{ {address, target, text}, ... }`: string literals the code points at (find code by its UI text) |
| `findStatics([module])` | `{ {address, references}, ... }`: global addresses the code touches, hottest first |
| `findCodeCaves([module[, minSize]])` | `{ {address, size}, ... }`: padding runs usable to host injected code |
| `findAssemblyPattern(asm[, module])` | `{ {address, text}, ... }`: every place the assembled instruction's bytes occur (instruction-level AOB) |
| `disassembleRange(address, count)` | `{ {address, size, text, ripTarget?}, ... }` |

```lua
-- A relocatable signature for a scan hit, so it survives ASLR / a restart.
local sig, unique = createSignature(0x7f1234560000)
print(sig, unique and "unique" or "NOT unique")

-- What calls this function?
for _, r in ipairs(findReferences(funcAddr)) do
  print(string.format("%s @0x%X  %s", r.type, r.address, r.text))
end
```

See [`examples/reverse_engineer.lua`](../examples/reverse_engineer.lua). The same
toolkit is on the CLI without writing Lua:

```sh
wolfce-cli analyze <pid> strings              # referenced string literals
wolfce-cli analyze <pid> statics              # hot global addresses
wolfce-cli analyze <pid> functions            # function entry points
wolfce-cli analyze <pid> xrefs 0x<addr>       # what references an address
wolfce-cli analyze <pid> asm "call rax"       # every match of an assembled instruction
wolfce-cli analyze <pid> caves 64 --module GameAssembly.dll
```

---

## Running target code

`executeCode(address[, timeoutMs])` runs a function on a fresh native pthread in
the target and waits (default 5000 ms) for it to finish. Its entry point must be
executable and use the target's native pthread entry ABI: SysV AMD64, i386 cdecl,
or AAPCS64. It receives a null argument. Returning normally or calling
`pthread_exit` ends the worker.
Successful completion returns `true`; errors return `nil, error`.
Timeout values must be integers between 0 and `INT_MAX` milliseconds.
At the deadline a timeout error is returned. The detached thread can still run.
The owner tracks its actual Linux thread ID and retains its entry mapping until
kernel exit. Auto-assembler workers also retain their script allocations, saved
patches and page protections. Disabling or rolling back such a script reports
that the thread is still running and preserves cleanup information for retry.
Keep additional caller-owned data alive until the thread exits; the owner cannot
infer arbitrary addresses referenced by a function.
Pair this API with the auto-assembler to allocate and populate a stub, then call it.

`injectLibrary(path)` loads a native shared library through the same call owner.
It resolves target loader symbols itself when no external resolver is installed.
Both operations currently need an eligible native user-mode thread; a wholly
syscall-parked process is rejected without changing its original wait.

```lua
-- (after an AA [ENABLE] block allocated `mycode` as a ret-terminated stub)
local ok, err = executeCode(getAddress("mycode"), 3000)
```

`createRemoteThread(address[, parameter])` calls `address(parameter)` on one
of the game's threads and returns an object whose `Result` is the 32-bit
return value (the call has finished when it returns, so `waitForThread()`
returns at once). `allocateSharedMemory(name[, size])` maps a named block
(`/dev/shm/wolfce-<name>`, 4096 bytes unless given) into the game through its
own `open` and `mmap` and returns its address there;
`allocateSharedMemoryLocal(name)` maps the same block into Wolf CE, so code
injected into the game and a table script can share data:

```lua
local there = allocateSharedMemory("mytrainer", 4096)
local here = allocateSharedMemoryLocal("mytrainer")
writeInteger(there, 1)          -- the game sees it at `there`
print(readIntegerLocal(here))   -- 1
```

**Go programs** (experimental, Go 1.17 and later on x86-64). A Go function takes its arguments in other
registers than C (RAX, RBX, RCX, RDI, RSI, R8 to R10) and expects the
running goroutine in R14, so Wolf CE refuses to call one unless
`WOLFCE_GO_CALLS=1` is set in its environment. With it, `executeCodeEx(0,
nil, address, ...)`, `wolfce-cli call` and Memory Viewer > Tools > Call
Function Here... run the function on one of the program's threads that is
in Go code, with up to eight integer arguments in Go's registers. Keep to
simple functions: one that blocks (a channel, a lock, I/O), starts a
goroutine or grows the heap can be moved to another thread by Go's
scheduler and leave the call unfinished or crash the game. `executeCode`,
which starts a new thread, is refused for a Go function (it has no
goroutine). Checked on a Go 1.27 program by `test/frontend_target_gate.py`.

On Windows games under Wine and Proton, `executeCode` and `executeCodeEx`
run the call on a small Windows thread Wolf CE starts in the game: 64-bit
games and 32-bit games, both in Wine's WoW64 mode and in the 32-bit Linux
process Proton and Wine use for a 32-bit game when that mode is off
(Bayonetta under Proton):

```lua
local n = executeCodeEx(0, 5000, getAddress("kernel32.lstrlenA"), "wolf")   -- 4
```

### C code in the game

`compile(text)` builds C code into a shared library with the system's C
compiler (CC, cc, gcc, clang or tcc) and loads it into a native Linux game;
the result maps each symbol to its address there, or is `nil` and the
compiler's messages. `compileFiles({paths})` takes files instead, and
`addCIncludePath` adds include folders:

```lua
local s = assert(compile("int bonus = 100;\nint addBonus(int x) { return x + bonus; }"))
print(executeCodeEx(0, nil, s.addBonus, 5))   -- 105
writeInteger(s.bonus, 1000)
```

## Data, sockets and the write log

`createSQLite3Connection`, `createSQLTransaction` and `createSQLQuery` are
CE's SQL objects over the system's libsqlite3. Without
`WOLFCE_LUA_ALLOW_UNSAFE=1` a database file opens read-only (an in-memory one
stays writable):

```lua
local db = createSQLite3Connection()
db.DatabaseName = ":memory:"
db:executeDirect("create table hits(name text, value integer)")
local q = createSQLQuery()
q.SQLConnection = db
q.SQL = "insert into hits values (:name, :value)"
q:paramByName("name").AsString = "health"
q:paramByName("value").Value = 100
q:execSQL()
q.SQL = "select name, value from hits"
q:open()
while not q.EOF do print(q.Fields[0].AsString, q.FieldValues["value"]) q:next() end
```

`createPipe`/`connectToPipe` (local sockets) and
`createServerSocket(port, true)`/`connectToTCPServer(host, port)` (TCP)
share the same read and write methods (`readDword`, `writeString`, ...).
Without the opt-in, TCP stays on this PC.

`getWriteLog()` keeps every write a script makes while `status` is on, with
the bytes it replaced:

```lua
local log = getWriteLog()
log.status = true
writeInteger(addr, 999)
for _, e in ipairs(log.getLog()) do print(string.format("%X", e.address), e.original[1], e.new[1]) end
```

## .NET games

`getDotNetDataCollector()` is CE's collector: on a .NET (CoreCLR) game such
as Stardew Valley it reads through the game's own `libmscordaccore.so` in
`wolfce-dotnet-helper`; on Mono and IL2CPP games through the Mono functions.

```lua
local dc = getDotNetDataCollector()
local module
for _, m in ipairs(dc:enumModuleList(dc:enumDomains()[1].DomainHandle)) do
  if m.Name == "Stardew Valley" then module = m.ModuleHandle end
end
for _, t in ipairs(dc:enumTypeDefs(module)) do
  if t.Name == "StardewValley.Game1" then
    for _, f in ipairs(dc:getTypeDefData(module, t.TypeDefToken).Fields) do
      if f.Name == "_player" then print("the player is at", readQword(f.Address)) end
    end
  end
end
```

`getAddressData(address)` names an object's class and fields, and
`enumAllObjectsOfType(module, token)` lists the live objects of a class.

## Engines other than Unity

Each has its own page; the Lua functions in short:

- Unity: `unityClasses`, `unityPlayerClasses`, `unityFields`,
  `unityInstances`, `unityRegister` ([UNITY.md](UNITY.md)).
- C++ games without a reflection system (FromSoftware, REDengine 3,
  Creation Engine, id Tech, Decima): `getRTTIClasses(text, limit)` gives a
  list of `{Name, VTable, Bases}` and the number of all classes;
  `getRTTIObjects(class, limit)` the addresses of a class's live objects;
  `getRTTIStaticPointers(object)` where the game's program keeps a pointer
  to one, as `{Address, Module, Offset}`;
  `getRTTIClassName(address)` the class of one object
  ([USER_GUIDE.md](USER_GUIDE.md#class-names-from-rtti)).
- Ren'Py and Python: `pythonModules`, `pythonVariables`, `pythonSetValue` ([RENPY.md](RENPY.md)).
- LÖVE, Defold and other LuaJIT games: `luajitVariables`, `luajitSetValue` ([LUAJIT.md](LUAJIT.md)).
- RPG Maker: `rpgmakerSave`, `rpgmakerSaveValue` (MV, MZ, XP, VX, VX Ace
  saves), `rpgmakerGameNames`, `rpgmakerArchive`, and in a running MV or MZ
  game `rpgmakerFindValue`, `rpgmakerWriteValue` ([RPGMAKER.md](RPGMAKER.md)).
- GameMaker: `gamemakerData`, `gamemakerFindValue` ([GAMEMAKER.md](GAMEMAKER.md)).
- Java: `javaClasses`, `javaCommand`, `javaFields`, `javaObjects`,
  `javaSetField`, `javaFreeze`, `javaUnfreeze` ([JAVA.md](JAVA.md)).
- RE Engine: `reEngineTypeDatabases`, `reEngineTypes`, `reEngineFields` ([RE_ENGINE.md](RE_ENGINE.md)).
- C++ games: `getRTTIClasses`, `getRTTIObjects`, `getRTTIStaticPointers`
  ([USER_GUIDE.md](USER_GUIDE.md)).
- Forms that paint themselves: `OnPaint` and the Canvas, the mouse events
  (`OnMouseDown(sender, button, x, y)`, `OnMouseUp`, `OnMouseMove(sender,
  x, y)`, `OnMouseEnter`, `OnMouseLeave`, `OnMouseWheel(sender, delta, x,
  y)`), the window's own (`OnResize`, `OnShow`, `OnHide`, `OnActivate`,
  `OnDeactivate`) and Cheat Engine's named numbers (`clRed`, `bsNone`,
  `mbLeft`, `poScreenCenter`, `crHandPoint`...). An example:
  `examples/painted_trainer.lua` ([LUA_COMPAT.md](LUA_COMPAT.md)).

---

## Where the boundary is

These are **static** and **read/exec** primitives: metadata parsing, table
resolution, disassembly, signatures, and thread-based code execution. Live
hooking, stepping, and breakpoints are the debugger API (`debug_*`,
`createSimpleHook`) documented alongside the classic CE bindings. Nothing here
does anti-cheat evasion, and it will not (out of scope, see the project README).

The standalone CLI assembler accepts `--origin <address>` to encode branches and
memory references at their intended execution address. For example,
`wolfce-cli asm "call 0x401100" --origin 0x401000` emits a call from `0x401000`.
X64 numeric memory destinations and explicit `[rel 0xADDRESS]` operands are
verified against the emitted instruction, including multiline blocks with labels.

## Debugging scripts (the core of Lua Studio)

`ce::LuaDebugger` (`scripting/lua_debugger.hpp`) debugs the Lua of an
engine: breakpoints by source and line (a chunk name such as `=Lua Engine`,
a file's path, or the end of one, `main.lua`), stepping into, over and out,
and pausing at the next line. When a script stops, a handler gets the call
stack, innermost first, with each frame's source, line, function name,
locals and upvalues as text (values are shown without running the script's
code: no `__tostring`), and answers Continue, Step Into, Step Over, Step Out
or Stop. Stop raises "stopped in the Lua debugger" in the script. While
stopped, `evaluate(expression, frame)` reads an expression with that
frame's locals and upvalues in scope. The hook is set only while a
breakpoint or a step is pending. Coroutines started after the debugger is
armed stop too; ones running before it do not.

Table > Lua Studio... is the window over it: an editor whose line numbers
set breakpoints with a click, Run (F5, Continue while stopped), Step Into
(F11; before a run, stop at the first line), Step Over (F10), Step Out
(Shift+F11) and Stop (Shift+F5), the call stack, the selected frame's
locals and upvalues, and an expression box evaluated in that frame. Its
script runs in the table's engine as the chunk "Lua Studio", with `print`
going to the window's output while it runs. A stopped script waits in the
window while the rest of Wolf CE keeps working.

The picker at the left of its toolbar shows your own script (the one Run
runs) or one the table has run: "Table Lua Script" and each record's Lua
("Record 12: God Mode", with " #2" for a record's second `{$lua}` block),
named when they run. Breakpoints set in the table's scripts stay armed
while the window is open, so a cheat that runs that code stops there and
Lua Studio shows the script at that line; the table's scripts are edited in
their own windows.

**Condition...** puts a condition on the breakpoint of the cursor's line (a
Lua expression read in the stopped frame, such as `hp < 10`): it stops only
when the condition is true, and one that fails to evaluate stops with its
error in the output. Expressions typed in the box below the variables are
evaluated once and kept in the **Watch** list, read again at every stop in
the selected frame (Delete removes one). The table's Lua script can be
edited right there: **Save to Table** keeps it with the table, as its own
window does; a record's `{$lua}` block stays read-only (it lives in the
record's Auto Assembler script).

Profile counts and times every Lua call of the engine (your script and the
table's) until it is pressed again, then lists the functions by their own
time, with their calls and time including what they call. Times after a
script stopped by an error are approximate (an error skips the returns).

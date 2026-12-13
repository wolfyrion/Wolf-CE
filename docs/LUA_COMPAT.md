# Lua compatibility with Cheat Engine 7.7.1

Final numbers for 2.0, measured again on 2026-11-24 (evening) with
`tools/lua_compat_audit.py` against `celua.txt`
from the official Cheat Engine 7.7.1 Linux build, and against the Lua scripts
that ship with it (`autorun/`, `Extensions/` with AITools, ControllerMode and
UETools, and `lua/`). Rerun after Lua work:

```bash
tools/lua_compat_audit.py --celua /path/to/celua.txt --build build --scripts /path/to/ce/autorun /path/to/ce/Extensions
tools/lua_compat_audit.py --celua /path/to/celua.txt --build build --classes --class-report classes.md --scripts /path/to/tables
```

## Named numbers and events (2026-11-30)

Cheat Engine gives scripts some 540 named numbers (`clRed`, `bsNone`,
`mbLeft`, `poScreenCenter`, `crHandPoint`, `fmOpenRead`...). Wolf CE had
about 200 of them; the other 334 are in since the build after 2.1.14
(`scripting/lua_constants.cpp`). The scan options (`so...`) and the
message dialog buttons (`mbYes`, `mbAbort`, `mbYesToAll`...) are numbered
Wolf CE's own way, all of them defined, so a script that uses the names
works; one that passes Cheat Engine's raw numbers for them does not.

Forms and controls call `OnMouseDown(sender, button, x, y)`,
`OnMouseUp`, `OnMouseMove(sender, x, y)`, `OnMouseEnter`,
`OnMouseLeave`, `OnMouseWheel(sender, delta, x, y)`, `OnResize`,
`OnShow`, `OnHide`, `OnActivate`, `OnDeactivate` and, on any control,
`OnDblClick` (Cheat Engine's own scripts set it on list boxes and labels;
list and tree views had it already). A popup menu calls `OnPopup` just
before it shows, and a list box `OnSelectionChange`. With `OnPaint` and
the Canvas this is what a trainer that paints its own window uses;
`examples/painted_trainer.lua` is one, and `gui_luaconsole_smoke` runs
it, clicks it and drags it. The examples are installed with Wolf CE, in
`share/doc/wolfce/examples` under the folder it is installed to.

## The process-open hooks and MainForm (2026-11-30)

`onOpenProcess(processid)` and `MainForm.OnProcessOpened(processid,
processhandle, caption)` are called when a process is opened, by the
window or by `openProcess` (the handle is the process id here). A hook
that opens a process itself is not called again from inside. The global
`MainForm` is the main window, as `getMainForm()` returns it.

## Checking one table

`wolfce-cli table-check FILE.CT` (or Table > Check Table Compatibility... in the
GUI) reports what in a given table would not work in this build, without
running it.

## Result

| | Count |
|---|---|
| Global functions in `celua.txt` | 586 |
| Present in this build (CLI or GUI) | 495 (84.5%) |
| Windows-only, answering "not available on Linux" | 91 |
| Missing | 0 |

Added on 2026-12-02 (the last 8): `createRegion`, `registerBinUtil`
(kept and listed by `getRegisteredBinUtils`; Wolf CE uses its own
assembler), `getCEServerInterface` (connected and path; the file requests
of CE's own server are not in Wolf CE's protocol and return nil and why),
`getCodeFilter` (an empty list), `getHotkeyHandlerThread` (its `state`
pauses hotkeys as in CE: 1 only the records', 2 all but the records', 3
none), `resetLuaState` (the globals a table added since start are removed
and the replaced ones come back), and in the GUI `createDiagram` (blocks
and links drawn on a PaintBox; no dragging yet) and
`createVirtualStringTree` (over a TreeView, text from `OnGetText`). The
other 8 of the 16 the audit used to list are not globals: `ModuleLoader`
and `HotkeyHandlerThread` are class headings in `celua.txt`, and
`structChange`, `addColumn`, `addGroup`, `OnStatusbarUpdate`, `focus` and
`addColumns` are members of the structure form, its columns and groups,
which Wolf CE has (`createStructureForm`); the audit counts them as members
now.

Added on 2026-11-23 (twenty-seventh batch, 2): `getWriteLog()` (one log
for every Lua state, off until `status` is set; the writes of the
write*/writeBytes functions with the bytes they replaced, at most `logsize`
entries, CE's default 250) and `setSpecialScanOptionsOverride({MEM_PRIVATE=,
MEM_IMAGE=, MEM_MAPPED=})` for later scans. `openLuaServer` answers as
Windows-only.

Added on 2026-11-23 (twenty-sixth batch, 6): `compile(text or {texts}[,
address[, targetself]])` and `compileFiles({files}, ...)` build the C code
into a shared library with the system's compiler (CC, cc, gcc, clang or tcc,
started without a shell; `-m32` for a 32-bit game) and load it into the game
as Inject Library does; the result maps each symbol to its address there, or
is nil and the compiler's messages. A fixed address is refused (the loader
places the library), so is a Wine game (it cannot load a Linux library), and
targetself (into Wolf CE) needs the opt-in. `addCIncludePath`,
`removeCIncludePath`, `compileTCCLib` (nothing to build: the system compiler
has its runtime) and `setCustomTCCParameters` (options only with the opt-in).

Added on 2026-11-23 (twenty-fifth batch, 13): `getDotNetDataCollector()`
and its methods (`enumDomains`, `enumModuleList`, `enumTypeDefs`,
`getTypeDefMethods`, `getTypeDefParent`, `getTypeDefData`,
`getMethodParameters`, `getAddressData`, `enumAllObjectsOfType`,
`enumAllObjects`, also as globals) over the Mono and IL2CPP functions: a
ModuleHandle is a Mono image, a TypeDefToken a class handle, and NativeCode
stays 0 until `mono_compile_method` (compiling would change the game).
`getMethodParameters` returns an empty list and `enumAllObjects` refuses
(walking every object is not supported). `injectDotNetDLL` (Mono games:
the assembly is loaded into the root domain, a Unix path goes through Z:
under Wine) and `reinitializeDotNetSymbolhandler`;
`dotNetExecuteClassMethod` answers as Windows-only (it runs .NET inside CE).
On .NET (CoreCLR) games the same collector reads the game through its own
`libmscordaccore.so` in `wolfce-dotnet-helper` (TypeDefToken is then the
metadata token, as in CE, and NativeCode the method's current code); .NET
Framework games under Wine are not read yet.

Added on 2026-11-23 (twenty-fourth batch, 11): the SQL objects
(`createSQLite3Connection`, `createSQLTransaction`, `createSQLQuery`,
`setSQLiteLibraryName`) over the system's libsqlite3, loaded on first use
(read-only database files without the opt-in, ATTACH off);
`generateAPIHookScript`; `registerAssembler` and `unregisterAssembler`;
`executeCode_ptrace`, `executeCodeExThread` and `executeMethodThread` (Wolf
CE picks the thread that runs the call; the given one must be the game's);
`loadModuleLocal` (opt-in only). `setAPIPointer`, `onAPIPointerChange`,
`createODBCConnection` and `signTable` answer as Windows-only.

Added on 2026-11-23 (twenty-third batch, 2): `debug_breakThread(tid)`
stops the attached game (all of it, as at a breakpoint) and reports the stop
on that thread to `debugger_onBreakpoint`; `debug_getXMMPointer(n)` returns
the address in Wolf CE's memory of a copy of the stopped thread's XMMn (0-15,
0-7 for 32-bit games). Writing that copy does not change the register.

Added on 2026-11-23 (twenty-second batch, 2): `createServerSocket(port[,
localhostOnly])` and `connectToTCPServer(host, port[, timeoutMs])`, CE's
TCP sockets with the pipe objects' methods; the server's `Port` is the port
it got (0 picks a free one). Without `WOLFCE_LUA_ALLOW_UNSAFE=1` a server
listens on localhost only and a client reaches loopback addresses only.

Added on 2026-11-23 (twenty-first batch, 2): `createPipe(name)` and
`connectToPipe(name[, timeout])`, CE's named pipes as local Unix sockets in
the abstract namespace (`wolfce-pipe-<name>`, this user's processes only):
`acceptConnection([split])`, the read and write methods for bytes, words,
dwords, qwords, floats, doubles, strings and wide strings, `Connected`,
`Timeout`, `OnError` and `destroy`.

Added on 2026-11-23 (twentieth batch, 5): `createRemoteThread(address[,
parameter])` (the call runs on one of the game's threads and has finished
when it returns; `Result` is its 32-bit return value),
`allocateSharedMemory(name[, size])` and `allocateSharedMemoryLocal`
(a named block in `/dev/shm`, mapped into the game through its own `open`
and `mmap`, refused when the game's container has another `/dev/shm`),
`reinitializeSelfSymbolhandler()` and `getCEServerPath()`.

Added on 2026-11-22 (nineteenth batch, 1): `getDissectCode` (CE's code
dissector over Wolf CE's code analysis: `dissect(module)` or
`dissect(base, size)`, `getReferences(address)` as {[from] = jtCall,
jtUnconditional, jtConditional or jtMemory}, `getReferencedStrings`,
`getReferencedFunctions`, `addReference`, `deleteReference`, `clear`,
`saveToFile` and `loadFromFile`), over the new `dissectCodeReferences`.

Added on 2026-11-22 (eighteenth batch, 2): `connectToCEServer(host,
port)` (checks that the server answers; then `openProcess(pid)` opens
processes through it, until `connectToCEServer()` with no host; process
names are not looked up on the server) and `createTableFile(name, path)`
(a blank file, or what the file at path holds, read under the table's file
rules; the file is kept when the table is saved). Table files from
`findTableFile` and `createTableFile` now have `delete`, `getData` and
`saveToFile`.

Added on 2026-11-22 (seventeenth batch, 4): `createHotkeyEx` (the down
function once per press, without repeats, and the up function once
isKeyPressed sees the keys let go, checked every 50 ms), `getWindow`
(GW_HWNDFIRST, GW_HWNDLAST, GW_HWNDNEXT and GW_HWNDPREV over the window
manager's list of X11 top-level windows; 0 for the others),
`createMarkDownViewer` (Lines shown as Markdown; links open in the browser
only when clicked) and `createCECustomButton` (a button that keeps CE's
custom button settings; ButtonColor is its Color, the others are kept, and
the animator timer calls OnPaint).

Of the 70 still missing, about 20 are methods of CE objects that the audit
reads as globals (`addColumn`, `addGroup`, `focus`, `structChange` and
`getSelectedStructElement` of the structure form, which Wolf CE has now;
`enumDomains`, `enumModuleList`, `getTypeDefData` and the other
DotNetDataCollector methods, which it does not).

Added on 2026-11-22 (sixteenth batch, 7, and 5 Windows-only answers):
`debug_setBreakpointForThread` (execute breakpoints: hits from other
threads continue without calling Lua), `debug_addThreadToNoBreakList` and
`debug_removeThreadFromNoBreakList`, `debug_getCurrentDebuggerInterface`
(nil, or 1 while the Lua debugger is attached), `debugProcess`,
`createProcess` (starts a program, not as Wolf CE's child, and opens it;
it runs a program, so only with unsafe Lua allowed) and `loadModule` (a
library by its path, as injectDLL). `debug_setBreakpoint` now takes CE's
arguments, (address, size, trigger, method, function), (address, size,
trigger, function) and (address, function), and the trigger constants
are CE's (`bptExecute` 0, `bptAccess` 1, `bptWrite` 2, with `bpmInt3` and
`bpmDebugRegister`): before, the second argument was the trigger and
bptAccess was 3, so a table's `debug_setBreakpoint(a, 4, bptWrite)` set
an access watchpoint of one byte. A breakpoint's own function runs instead
of `debugger_onBreakpoint`. Windows-only: `duplicateHandle`,
`closeRemoteHandle`, `createSection`, `mapViewOfSection` and
`unMapViewOfSection`.

Added on 2026-11-22 (fifteenth batch, 8, and 9 Windows-only answers):
`createAutoAssemblerForm` (Assemblescreen with the script, TabCount and
TabScript, where tab 0 is the editor and the others are kept as text, and
an Execute button that runs autoAssemble), `createLuaEngine` and
`getLuaEngine` (mScript, mOutput, cbShowOnPrint, and Execute, which prints
into mOutput; the first one created is the main one), all three real
windows in the window's Lua and the same objects without a window in
wolfce-cli; `createStructureForm` (MainStruct, columns with Address and
AddressText, groups, addColumn, addGroup, focus; `enumStructureForms`
lists them; Wolf CE's own Dissect window does not show them),
`setAssemblerMode` (0 for 32-bit, 1 for 64-bit x86 in assemble()),
`registerEXETrainerFeature` and `unregisterEXETrainerFeature` (kept, not
called: Wolf CE trainers are data for its own runner) and
`getCEPatreonSessionID` (nil). `getStructure` also takes a name. A memo's
or editor's `Lines` in the window's Lua is now a Strings object, as CE's
(Lines.Text, Lines.add, Lines[0], Count) instead of a plain table.
Windows-only, answering "not available on Linux": `activateProtection`,
`compileCS`, `searchPDBWhileLoading`, `hookWndProc`, `unhookWndProc`,
`sendMessage` and the last branch record functions
(`debug_getLastBranchRecord`, `debug_getMaxLastBranchRecord`,
`debug_setLastBranchRecording`).

Added on 2026-11-22 (fourteenth batch, 11): `createClass` and
`createComponentClass` (an object by its class name: "TStringList" calls
createStringList, "TButton" with an owner calls createButton),
`getMethodProperty` and `setMethodProperty` (event properties such as
OnClick), `getPropertyList` (the common published properties the object
has, as a StringList; StringLists now have `destroy`),
`unregisterLuaFunctionHighlight` (accepted and does nothing, as
registerLuaFunctionHighlight: the editors do not highlight Lua function
names), `getCurrentMemscan` (one scan object shared by the engine's
scripts; the Hunt a value page keeps its own), `registerProcessListCallback`
and `registerModuleListCallback` (getProcessList, getProcesslist and
enumModules for the opened process use the newest callback that returns a
table; Wolf CE's own process window does not ask them), and
`registerSpeedhackCallbacks` / `unregisterSpeedhackCallbacks` (a callback
that handles the activation or the speed wins over Wolf CE's speedhack).

Added on 2026-11-22 (thirteenth batch, 3): `createPaintBox` (a control
with a Canvas, OnPaint when it needs painting, and Repaint), `createColorBox`
(the standard colors with swatches; Selected as a TColor, a new one added as
Custom) and `createImageList` (Add, getBitmap, Delete, Clear, Count).

Added on 2026-11-21 (twelfth batch, 6): `registerAutoAssemblerPrologue`
and `unregisterAutoAssemblerPrologue` (a function that gets each section
about to be assembled as a StringList whose changes count, and whether it
is a syntax check; with `postAOB` it runs after the rest of preprocessing),
`registerAutoAssemblerTemplate` and `unregisterAutoAssemblerTemplate`
(listed in the script editor's Templates menu, with the shortcut; the
function changes the editor's script through the StringList, and `sender`
is nil), and `getStructureElementsFromName` and `createStructureFromName`
over the game's DWARF debug info (CE reads PDBs). Closing a Lua state now
also removes the Auto Assembler commands, prologues and templates it
registered, which would otherwise call into the closed state.

Added on 2026-11-21 (eleventh batch, 5): `addSnapshotAsComment` (CE's
`// ORIGINAL CODE - INJECTION POINT` block, the instructions before and
after an address, appended to a script's lines), and four calls that do
nothing here, so the trainers that make them run: `supportCheatEngine` and
`fuckCheatEngine` (Wolf CE shows no banner), `setGlobalKeyPollInterval`
(hotkeys are desktop events, not polled) and
`encodeFunctionCompatibilityMode` (encodeFunction writes one format).

Added on 2026-11-20 (tenth batch, 4): `encodeFunction` and
`encodeFunctionEx` (a function, or a script compiled as one, as text: its
Lua bytecode, raw deflate with the size in front, CE's Base85, the form of
a table's embedded files), `decodeFunction` (that text, or Base85 of a zlib
stream, back into a function; Lua does not check bytecode, so it needs
unsafe Lua) and `getPixel` (the screen's colour as 0x00BBGGRR, over X11).

Added on 2026-11-20 (ninth batch, 2): `getCurrentThreadObject` and
`createThreadNewState` (the script runs as `function(t)` in a new Lua state
with CE's functions but none of this state's; its return value, a basic
value, is the thread object's `Result`, an error its `LastError`). Thread
functions now get their thread object as CE passes it
(`createThread(function(t) t.Name = ... end)`), and thread objects have
`freeOnTerminate`, `FreeOnTerminate`, `synchronize` and `queue`.

Threads (`createThread`) run as coroutines on the main thread (since
2026-11-21): `sleep(ms)` in a thread's function pauses it while the GUI and
other threads run, and it resumes when the time is up, so
`while not t.Terminated do ... sleep(100) end` works as in CE without
holding the window. `terminate()` sets `Terminated`; `waitfor()`,
`checkSynchronize()` and `sleep` outside a thread run the threads that are
due. Every native function stays on the one thread it was written for, so
`synchronize` and `queue` simply run their function. A thread that works
for a long time without sleeping holds everything until it sleeps or ends
(CE's threads would run beside it); `sleep` inside a callback or in a
script's own coroutine waits instead of pausing the thread. `enableLuaDebug`, like
`disableLuaDebug`, does nothing: Wolf CE has no Lua debug hook to turn off.

Added on 2026-11-20 (eighth batch, 5): `keyDown`, `keyUp`, `doKeyPress`
(a `VK_` code, or one character), `setMousePos` and `mouse_event` (Windows'
`MOUSEEVENTF_` flags, defined as globals: moves, absolute moves in 0..65535
screen units, buttons, wheel), through the X11 XTEST extension with libX11
and libXtst loaded at run time (`core/x11_input`). They reach X11 windows,
such as Wine and Proton games; in a Wayland session the compositor may ask
once before allowing it, or refuse.

Added on 2026-11-20 (seventh batch, 3): `openFileAsProcess` (a file's
bytes become the opened process, at address 0 unless a start address is
given, so reads, writes and scans work on a save file), `getOpenedFileSize`
and `saveOpenedFile` (a file write: only with unsafe Lua allowed). The file
keeps its size; at most 1 GiB is opened (`core/file_process`).

Added on 2026-11-20 (sixth batch, 6): `findWindow`, `getWindowCaption`,
`getWindowClassName`, `getWindowProcessID`, `getForegroundWindow` and
`getWindowlist` (as `t[pid][window] = caption`, or `pid in hex-caption`
lines in a Strings object), over the X11 display through libxcb loaded at
run time (`core/x11_windows`). Wine and Proton games are X11 windows, also
in a Wayland session, so trainers can find and check the game's window;
native Wayland windows are not seen, and without a display these answer
nil.

Added on 2026-11-20 (fifth batch, 3): `getXBox360ControllerState` and
`getControllerState` (buttons, D-pad, triggers 0..255 and thumbsticks
-32768..32767 with up positive, read from the controller's evdev device;
`PacketNumber` grows when the state changes; the Steam Deck's paddles and
MISC1 read false for now) and `setXBox360ControllerVibration` (the rumble
motors, through evdev force feedback; an effect lasts at most about 65
seconds unless set again).

Added on 2026-11-20 (fourth batch, 11): `createImage` (CE's TImage, with
`Picture`, `Stretch`, `Proportional`, `Center`, `Transparent` and
`loadImageFromFile`), `createPicture` (`loadFromFile`, `loadFromStream`,
`saveToStream`, `assign`; its `PNG`, `Bitmap`, `Jpeg`, `Icon` and `Graphic`
share its image), `createPNG`, `createJpeg`, `createIcon` (the Bitmap with
that format; Bitmaps also gained `loadFromStream`, `saveToStream`, `Width`
and `Height` as settable sizes, and `.` calls), `createCalendar` (`Date`,
`DateTime`, `getDateLocalFormat`) and `createSynEdit` (a code editor with
line numbers; its `mode` is kept, the text is not colored yet) in the GUI;
`autoGuess` and `onAutoGuess`, `getHandleList` (the open file descriptors
from `/proc`) and `setGlobalDelayBetweenHotkeyActivation` (with each
hotkey's `DelayBetweenActivate`) everywhere. Saving a picture to a file is
a file write, so like the Bitmap's it needs unsafe Lua. With
`getRTTIClassName` from the RTTI branch: 368 (62.0%).

Added on 2026-11-20 (third batch, 35): `createSelectDirectoryDialog`,
`createColorDialog`, `createFindDialog`, `createFont`,
`registerFormRemoveNotification`, `registerActiveFormChangeNotification`,
`registerActiveControlChangeNotification` and their unregister functions,
`hideAllCEWindows`, `unhideMainCEwindow`, `getFreezeTimer`,
`getUpdateTimer`, `createMemoryView`, `getApplication`, `closeCE`,
`loadFontFromStream`, `unloadLoadedFont`, `setProgressState`,
`setProgressValue` (GUI); `getNextAllocNumber`, `createRipRelativeScanner`,
`getFunctionRange`, `isJumpDestination`, `getModulePreference`,
`setModulePreference`, `symbolHandlerAddModule`, `loadNewSymbols`,
`detachIfPossible`, `debug_removeBreakpointByID`, `speak`, `speakEnglish`,
`runCommand` and `loadLuaScriptsFromPath` (`scripting/lua_tier4.cpp`). The
last two run programs or files, so like `dofile` they work only with unsafe
Lua allowed. `getRTTIClassName` comes with the RTTI branch (357, 60.1%).

Added on 2026-11-20 (second batch): `inheritsFromObject`,
`inheritsFromComponent`, `inheritsFromControl` and `inheritsFromWinControl`
(in the GUI a form and a button are WinControls, a label only a Control, a
timer and a menu item only Components; outside the GUI only
`inheritsFromObject` can be true).

Added on 2026-11-20: the synchronization objects `createCriticalSection`,
`createEvent`, `createSemaphore` and
`createMultiReadExclusiveWriteSynchronizer` with `wrSignaled` and the other
wait results (Lua threads here run one after another, so a wait that only
another thread could end times out or fails instead of hanging;
`scripting/lua_sync.cpp`), `createStringStream` with `DataString` (and a
settable `Position` on every stream), `setPointerSize`, `gc_setPassive` and
`gc_setActive`, `getUserRegistryEnvironmentVariable` and
`setUserRegistryEnvironmentVariable` (kept in `~/.config/WolfCE/user-environment`,
not exported anywhere), and in the GUI `getWorkAreaWidth`,
`getWorkAreaHeight`, `getSystemMetrics` for the screen sizes, and real
`getScreenWidth` and `getScreenHeight` (the CLI keeps 1920 by 1080).

Added on 2026-11-19: `byteTableToExtended` and `extendedToByteTable` (the
x87's 80-bit values, converted by hand so ARM builds agree; checked against
the x87 format on 500 values), `textToShortCut`, `shortCutToText` and
`convertKeyComboToString` (Lazarus shortcut integers and CE's key names),
`invertColor`, `integerToUserData`, `cpuid`, `UTF8ToAnsi` (Windows-1252),
`targetIsRosetta`, and `symbolsDoneLoading`, `waitforsymbols` and
`waitForSections`, which have nothing to wait for here.

Added on 2026-11-18: `createTrackBar`, `createProgressBar`,
`createToggleBox`, `createRadioGroup`, `createTreeView` (nodes with Text,
Data, Expanded, Count, Parent, Level, delete, expand...), `createSplitter`
, `createThreadSuspended` and
`executeMethod`. Thread methods now also work with a dot
(`thread.resume()`), as in CE. Then, for the user's own tables (the only
missing functions they call): `createFoundList` with CE's long
`memscan.firstScan`/`nextScan` form, dot calls, `waitTillDone`, `destroy`
and the `rt*`/`fsm*` constants (SoM Uruk Editor); `getForegroundProcess`
(the X11 or XWayland active window's pid) and `createPageControl` with
`addTab` (Grimrock); `executeCodeLocal` and `executeCodeLocalEx`,
default-deny like `shellExecute`. A splitter now resizes the controls on
both sides when dragged, and a control's `Name` can be set from Lua.

Added before that: `registerAutoAssemblerCommand`,
`unregisterAutoAssemblerCommand`, `registerSymbolLookupCallback`,
`unregisterSymbolLookupCallback`, `registerAddressLookupCallback`,
`unregisterAddressLookupCallback`, `enumRegisteredSymbols`,
`deleteAllRegisteredSymbols`, `getMemoryProtection`, `setMemoryProtection`,
`inSystemModule`, `enumSectionsOfModule`, `injectDLL`, `errorOnLookupFailure`,
`executeCodeEx` (Wine/Proton and native), `findTableFile`,
`getAutoAttachList`, the table and settings options, comments and headers,
`getTimeStamp`, `speedhack_getSpeed`, `isPaused`, `getOpenedProcessHandle`,
`getGlobalVariable`, `setGlobalVariable` and the `VK_*` constants. CE's Mono
functions (`LaunchMonoDataCollector`, `mono_*`, from its `monoscript.lua`)
are not in `celua.txt`; see [Unity games](UNITY.md).

Class members (methods and properties) are counted separately, below.

Missing, by kind:

| Kind | Missing | Plan |
|---|---|---|
| `dbk_*` and `dbvm_*` (Windows kernel driver, DBVM hypervisor) | 58 | Not planned: no Linux equivalent |
| `create*` (forms, controls, dialogs, objects) | 70 | Tier 2 |
| `debug_*` | 16 | Tier 3 |
| `register*` and callbacks | 44 | Tiers 2 and 3 |
| Other | 247 | Mixed, see tiers |

## Checking a folder of tables

`wolfce-cli table-corpus <folder> [--json out.json] [--min-score N]` checks
every table in a folder (subfolders too) the way Table > Check Table
Compatibility does, runs nothing, scores each table (the share of its Auto
Assembler sections that pass the syntax check, every instruction assembled
with stand-in addresses, and of its Lua chunks that compile and find their
functions and symbols), and lists the missing functions by the number of
tables that call them: the order to add them in. Point it at your own tables
folder. CI runs it on `test/tables` with `--min-score 100`.

## Missing functions that real scripts call most

From the 7.7.1 scripts (number of scripts that call it):
`translate` (27), `createMenuItem` (17), `getTranslationFolder` (10),
`loadPOFile` (10), `createFormFromFile` (10), `getScreenDPI` (9),
`getMemoryViewForm` (8), `createPopupMenu` (6), `getSettingsForm` (6),
`userDataToInteger` (6), `createSaveDialog` (5), `targetIsX86` (5),
`writeToClipboard` (4), `createStructure` (4), `getAutorunPath` (4),
`createRef` (4).

The Bloodborne bbport 1.09 v2.1 table now finds every global function it
calls (`processMessages` was the last one), and all 501 of its Lua chunks
compile.

## Tiers

1. **Small and widely used (done 2026-11-17):** `translate`, `translateID`,
   `getTranslationFolder`, `loadPOFile`, `getScreenDPI`, `userDataToInteger`,
   `targetIsX86`, `targetIsArm`, `getSystemArchitecture`, `getABI`,
   `getCheatEngineProcessID`, `writeToClipboard`, `readFromClipboard`,
   `beep`, `getAutorunPath`, `getCurrentScriptPath`, `dirExists`,
   `getDirectoryList`, `getTempFolder`,
   `getCheatEngineFileVersion`, `getFileVersion`, `md5file`,
   `createRef`/`getRef`/`destroyRef`, `showSelectionList`, `darkMode`,
   `getProcesslist`, `getThreadlist`, `isConnectedToCEServer`.
2. **GUI scripting (done 2026-11-17; LFM text forms; since 2026-12-04 also the binary forms a table keeps in <Forms>, `core/table_forms`):** `createMenuItem`, `createPopupMenu`, `createMainMenu`,
   `getMemoryViewForm`, `getSettingsForm`, `getForm`, `getFormCount`,
   `createSaveDialog`, `createOpenDialog`, `createListBox`, `createComboBox`,
   `createFormFromFile` (needs an LFM form reader),
   `registerFormAddNotification`.
3. **Analysis and extension points (done 2026-11-17 in Lua over the native bindings, `scripting/lua_tier3.cpp`; the structure dissector does not call the registered dissect hooks):** structures (`createStructure`,
   `getStructure`, `registerStructureDissectOverride2`, ...),
   `createDisassembler`, `createAutoAssemblerForm`,
   `registerAutoAssemblerCommand`, `registerSymbolLookupCallback`, `debug_*`.

Windows-only features (`dbk_*`, `dbvm_*`, Ultimap, .NET injection, D3D
hooks) stay out of scope. Default-deny rules for unsafe functions
(`shellExecute`, `write*Local`, file writes) stay as they are.

## Class members

`--classes` reads the 123 classes of `celua.txt` ("Form Class", "MemoryRecord
Class", ...) with their properties and methods, and in the GUI creates one
object of every class it can (a hidden form, a button, a memory record, a
timer, a stringlist...). A method counts when the object returns a function
for it, a property when it reads as something other than nil, and an
`On...` event when a function set on it reads back or the Lua bindings
handle that name. A property that is supported but nil on a new object
(`Parent` of a parentless control, `PopupMenu`) counts as missing, so the
numbers are a lower bound; the audit also reports such members by name
when the Lua bindings handle that name. Each member is counted once, at the class that
declares it (`Caption` at Control, not at Button).

| | Count |
|---|---|
| Classes in `celua.txt` with members | 123 |
| Their own properties and methods | 1412 |
| Present (measured 2026-12-07) | 1285 (91%) |
| Also handled but nil on a new object (named in the bindings) | 38; 1323 (93%) with them |
| Classes this build cannot create (counted as missing) | 18 |

Every member of the classes this build creates is now present or named
in the bindings. The 18 are mostly Windows or Lazarus pieces with no counterpart here
(D3D hooks, ODBC, the kernel tracer, Ultimap) and objects only CE's own
code makes (a disassembler line for a render hook, a header section).

Added on 2026-12-04 (classes the audit now measures):

- The memory view: a table's `openProcess(pid)` in the window now attaches
  the window too (the address list, the memory view, the scans), not only
  the Lua engine, so `getMemoryViewForm()` has a process to show. Memoryview
  gained `DisassemblerView`, `HexadecimalView`, the marked addresses
  (`addMarkedAddress`, `removeMarkedAddress`, `clearMarkedAddresses`,
  `isMarkedAddress`; framed in the hex dump) and
  `disassembleSelectedFunction` (from the start of the symbol the selected
  instruction is in, else from that instruction, to its first return, one
  "address - bytes - opcode" line each). Disassemblerview gained
  `SelectedAddress`, `SelectedAddress2`, `SelectionSize`, `TopAddress`,
  `ShowJumplines`, `HideFocusRect` (kept; the view draws no focus frame),
  `SpaceAboveLines`, `SpaceBelowLines` and `OnSelectionChange`; Hexadecimal
  gained `Address`, `BytesPerLine`, `HasSelection`, `SelectionStart`,
  `SelectionStop`, `DisplayType` (dtByte, dtWord, dtDword, dtQword,
  dtSingle, dtDouble; the decimal kinds show their width in hex),
  `OnAddressChange` and `OnByteSelect`.
- The disassembler's `OnExtraLineRender` and `Osb` (added 2026-12-07):
  `function(sender, address, aboveInstruction, selected)` is called twice
  for each line in view and returns a picture (a Bitmap or Picture) and,
  optionally, its x and y in its strip; without them the picture is
  centred. The line moves down to make room, and clicks, the selection and
  the jump lines follow. The sender stands for CE's DisassemblerviewLine: a
  table with the line's `Address`, `Selected` and `Owner` (the view). A
  hook that raises an error is reported once and dropped. `Osb` is a
  Bitmap of the view as it is drawn now (a copy; drawing on it does not
  change the view).
- The hex view's `OnValueRender` and `OnCharacterRender` (added
  2026-12-05): `function(sender, address, text)` returns the text a value
  or a character shows (a non-string answer keeps it). They run for every
  value painted, so keep them short; a hook that raises an error is
  reported once and dropped.
- OrderedList, as the hex view's `History`: the Memory Viewer's back
  history (`Count`, `push`, `pop`, `peek`; nil from `pop` and `peek` when
  it is empty). Wolf CE keeps one back history per window, so the hex and
  disassembler panes share it.

- The audit also makes an SQL Field (a query with a row) and Param, a pipe
  and its server, a server socket, a remote executor, CECustomButton,
  TableFile, and a VirtualStringTree's Header and columns (11 more classes).
  What they lacked was added: the Header (`Columns.add`, a column's `Text`,
  `Width`, `Options`, `Visible` and `Index`, `AutoResize`, `MainColumn`;
  kept, the tree shows one column), a pipe's `readIntoStream` and
  `writeFromStream`, CECustomButton's face colours (clDefault until set)
  and TableFile `DoNotSave` (true takes the file out of the table's next
  save, false puts its bytes back).
- The audit makes objects of 17 more classes: the SQL objects (SQLQuery,
  SQLTransaction and the dataset classes they are built on), SynEdit, the
  MarkDown viewer, VirtualStringTree, the CE server interface, a diagram's
  blocks and links, and Graphic and RasterImage (a bitmap's bases).
- A bitmap's `Canvas` (and `getCanvas`) draws on the bitmap itself;
  `PixelFormat` (Wolf CE keeps every bitmap as 32-bit; setting a format
  clears the image, as in CE) and `TransparentColor`.
- SynEdit: `Undo`, `Redo`, `ClearUndo`, `MarkTextAsSaved`, `CopyToClipboard`,
  `CutToClipboard`, `PasteFromClipboard`, `SelectAll`, `ClearSelection`,
  `CanUndo`, `CanRedo`, `CanPaste`, `SelEnd`, `ReadOnly`, `CharWidth`,
  `LineHeight` and `Gutter` (its width).
- DiagramBlock: `getLinks`, `overlapsWith`, `intersectsWithLine`, `Owner`,
  `BackgroundColor` (the diagram's until set) and the plain properties
  (`Name`, `Tag`, `TextColor`, `ShowHeader`, `AutoSize`...). DiagramLink:
  `OriginBlock`, `DestinationBlock` and their descriptors, the bend points
  (`Points`, `PointCount`, `addPoint`, `getPointIndexAt`, `removeAllPoints`,
  `reset`), `hasLinkToBlock`, `updateSide`, `LineColor`, `ArrowStyles`.
- VirtualStringTree: `getFirstChild`, `getNextSibling`, `getNodeParent`,
  `getNodeLevel`, `enumChildren`, `enumSelectedNodes`, `enumCheckedNodes`,
  `nodeChecked`, `deleteNode`, `deleteSelectedNodes`, and node data
  (`getNodeData`, `setNodeData`, `...AsInteger`; Wolf CE keeps an integer
  per node, so `getNodeDataPointer` returns nil and why).
- SQLQuery and the dataset classes: `findFirst`, `findLast`, `findNext`,
  `findPrior`, `Found`, `lookup`, `StatementType`, `CanModify` (false: rows
  change through SQL, so `insert`, `append`, `post` and `clearFields` say to
  run an INSERT or UPDATE), and the plain properties (`Filter` and
  `Filtered` are kept, not applied: narrow the rows with WHERE).
- The SQLite connection: `BeforeConnect`, `AfterConnect`,
  `BeforeDisconnect` and `AfterDisconnect` run in that order; `UserName`,
  `Password`, `HostName` and `CharSet` are kept (SQLite asks for none of
  them); a connection's and a transaction's `Params` are string lists; a
  query's `Params:AddParam(param)` adds a parameter by its `Name` and `Value`.
- The audit also counts as named a property that a Lua getter answers
  (`SQLConnection`, `Database`, `Transaction`: nil until set) and an event
  the Lua code fires by name.

Added on 2026-12-04 (class members):

- CEForm `saveCurrentStateAsDesign()`: the form's current state becomes
  its entry in the table's `<Forms>`, saved with the table; the stored
  design's fonts, colours, handlers and the controls Wolf CE does not model
  stay. Returns true, or nil and the reason.
- Object `fieldAddress`, `methodAddress` and `methodName` return nil and
  why (Wolf CE's controls are Qt objects, with no Pascal addresses); the CE
  server interface's `getFile`, `getFilePart`, `putFile` and
  `getLoadModuleError` likewise (not part of Wolf CE's server protocol);
  MemScan `Customtype` is kept as set and refuses what is not a custom type.
- Form `saveToFile(path)` and `saveToStream(stream)`: the form as Lazarus
  form text, which `createFormFromFile` and `createFormFromStream` read
  back (a file write asks like the other file writes); `printToRasterImage(bitmap)`.
- Diagram `saveToStream`, `loadFromStream` (at most 16 MiB), `loadText` and
  `getObjectAt(x, y)`.
- ComboBox `getExtraWidth` (the width the box adds to its text), ListColumns
  `setColumn(index, column)`, the find dialog's `OnHelp` (it shows a Help
  button) and `OnFind` read back, and the disassembler's
  `syntaxhighlighting` (false: the text carries no highlighting codes).

Added on 2026-11-24 (fifth batch):

- `createExecuteCodeExStub`, `createExecuteMethodStub` and
  `createRemoteExecutor` (CE's RemoteExecutor): a call prepared once and run
  with `executor.executeStub(stub, {parameters}, timeout)` through
  `executeCodeEx` or `executeMethod`, which borrow one of the game's threads,
  so no executor thread is left in the game. A `{type=5, size=n,
  isOutputOnly=, isInputOnly=}` parameter is a buffer allocated in the game
  for the call; its bytes come back as the second result.
- `getSelectedStructElement()`: nil and an empty path (the structure
  dissector does not share its selection with Lua).
- Fixed: `getAddress` and `getAddressSafe` given a number returned it read
  as hex text (`getAddress(4096)` was `0x4096`); a number now comes back as
  it is, as in CE.

Added on 2026-11-24 (fourth batch):

- `HorzScrollBar` and `VertScrollBar` (CE's ControlScrollBar: `Position`,
  `Range`, `Page`, `Increment`, `Visible`, `Smooth`, `Tracking`): a scrolling
  control (memo, list, tree) answers with its own scroll bar, others keep the
  values.
- Thread `Priority` (checked against `tpIdle` ... `tpTimeCritical`, kept: Lua
  threads share the main thread) and `Result` (the function's first return
  value as text).
- `createFormFromStream(stream)`: an LFM form from a memory or file stream.

Added on 2026-11-24 (third batch of class members):

- `ComponentByName[name]` on every control, the child with that `Name`.
- ListView columns as CE's Collection: `Columns.getCount()`, `Columns.Columns`,
  and a column's `DisplayName` (its caption) and `ID`.
- FoundList `getCount()` and `getValue(i)`.
- MemoryRecord `NumericalValue`: the value as a number (nil when it does not
  read as one), and set from a number.

Added on 2026-11-24 (second batch of class members):

- ListView `Columns.delete(i)` (the column and its text in every row; later
  columns move left) and `getItemAt(x, y)` (it was read as a getter).
- A form's `DefaultControl` and `CancelControl`: Enter and Escape press them.
- `MemScan.FoundList`: a scan's found list, made on first use (also for
  `getCurrentMemscan()`).
- Open and save dialogs' `Options` (`[ofAllowMultiSelect,...]`):
  `ofAllowMultiSelect` picks several files, `ofOverwritePrompt` asks before a
  save replaces a file.

Added on 2026-11-24 (class members the 7.7.1 scripts and real tables use most):

- `AddressList` answers the members of a control from the cheat table view:
  `AddressList.PopupMenu` takes menu items, which appear at the end of the
  cheat table's context menu (`local pm=AddressList.PopupMenu` then
  `pm.Items.add(mi)`, as CE's own extensions do), and `Canvas`, `Width`,
  `Font` and the others read as on any control.
- `Canvas` of every control (forms, labels, edits...), not only paint boxes:
  `getTextWidth(s)` and `getTextHeight(s)` (also `GetTextWidth`) measure text
  in the control's font, the most used canvas calls in tables; `Font`,
  `Brush`, `Pen`, `Width` and `Height` read, and drawing calls (`textOut`,
  `rect`, `fillRect`...) are accepted and draw nothing there (a paint box
  draws).

Added on 2026-11-24, after 1.12.0:

- `getSettings(path, nilInsteadOfEmpty)`: CE's Settings object, kept in
  `~/.config/WolfCE/lua-settings.txt` (`Value[name]`, `s[name]`, `Path`,
  `getValueList()`, binary values as byte tables).
- `getInternet(name)`: `getURL`, `postURL`, `Header`, `ReceiveTimeout`, over
  the system's curl; localhost only unless unsafe Lua is allowed (SECURITY.md).
- `createSymbolList`, `getMainSymbolList`, `enumRegisteredSymbolLists`: CE's
  SymbolList (lookups by name and by address inside a symbol, `register()`).
- MemScan saved scans: `saveCurrentResults`, `getSavedResultList`,
  `getSavedResultHandler`, and `CompareToSavedScan` with `SavedScanName`.
- GenericHotkey `onHotkey`, `setOnHotkey`, `getOnHotkey`, `setKeys`; memory
  record `OffsetText[]` and `AddressString`.

Added on 2026-11-18, for the user's own tables:

- `createStringlist()` returns CE's Stringlist object (`add`, `insert`,
  `delete`, `remove`, `indexOf`, `Text`, `Count`, `sl[i]`, `String[]`,
  `Data[]`, `Sorted`, `Duplicates`, `CaseSensitive`, `addText`,
  `loadFromFile`, `saveToFile`); it used to return a number. The older
  `stringlist_*` functions take the object too.
- Every control and timer answers CE's `getX()` / `setX(v)` accessors for
  the properties it has (`timer.setInterval(10)`, `button.getCaption()`),
  and `Tag`, `Owner`, `ClassName`, `Control[i]`, `ControlCount`,
  `Component[i]`, `ComponentCount`, `findComponentByName`, `setFocus`,
  `focused`, `canFocus`, `bringToFront`, `sendToBack`, `refresh`,
  `repaint`, `isForegroundWindow` and `doClick`. `OnClick`, `OnChange`,
  `OnClose` and `OnTimer` read back the function that was set.
- `ModalResult` on buttons and forms: a button with a result closes its form
  with it. `showModal` makes the form modal and returns when it closes, with
  that result (`mrCancel` when it was just closed); timers and the form's
  handlers keep running meanwhile.
- Memory records take `OnDestroy` (run when the record is deleted from Lua)
  and keep `OnActivationFailure`, `OnValueChanged`, `OnValueChangedByUser`
  and `OnGetDisplayValue` without calling them yet. Setting an unknown
  record event no longer stops the script.
- CE's main window parts (`getMainForm().Splitter1`, `Panel4`, `Panel5`,
  `Foundlist3`, `btnNewScan` and others) answer as invisible stand-ins that
  take and keep settings, so "compact view" and theme scripts run to the end
  without changing Wolf CE's window. Forms take `registerCloseCallback(f)`
  (returns a token) and `unregisterCloseCallback(token or f)`.
- `AddressList` keeps its colour properties (`CheckboxColor` and the
  others) and `AddressList.Control[0]` takes `BackgroundColor`; they are
  stored but do not change Wolf CE's table view.

Added on 2026-11-24, from CE's class list:

- Memory records: `Index`, `Parent`, `Child[i]`, `VarType`, `ShowAsSigned`,
  `NumericalValue`, `IsReadable`, `IsAddressGroupHeader`, `HotkeyCount`,
  `AllowIncrease`/`AllowDecrease`, a `DropDownList` Stringlist, and kept
  `Options`, `Async`, `Collapsed`, `CustomTypeName` and the other DropDown
  settings; `beginEdit`, `endEdit` and `reinterpret` are accepted.
- `AddressList`: `getMemoryRecordsWithDescription`, `SelectedRecord`,
  `getSelectedRecord`/`setSelectedRecord`, `SelCount`, `MemoryRecord[i]`,
  `LoadedTableVersion` and the `OnValueChange`-style events (kept, not
  called by the table view). The selection is the script's own: Wolf CE's
  table view does not share its selection with Lua. `doValueChange` and the
  other `do*Change` methods (CE's edit dialogs) do nothing.
- Edits and memos: `SelStart`, `SelLength`, `SelText`, `CaretPos`,
  `selectAll`, `clearSelection`, the clipboard methods, `PasswordChar`,
  `Alignment`; memos also `append`, `WordWrap`, `WantTabs`, `WantReturns`
  and `Scrollbars`.
- Every control: `OnKeyDown`, `OnKeyPress`, `OnKeyUp` (CE's rules: return
  the key to keep it, nothing to drop it, another key to replace it),
  `OnEnter`, `OnExit`, `OnChangeBounds`, `RGBColor`, `clientToScreen`,
  `screenToClient`, `getSize`/`setSize`, `getControlAtPos`,
  `getControlIndex`/`setControlIndex`, `performTab`, `Handle` (an opaque
  number), and `==` between two references to one control.
- Check boxes: `State` (grayed is 2) and `AllowGrayed`. List boxes:
  `MultiSelect`, `selectAll`, `clearSelection`. Combo boxes: `DroppedDown`.
- Forms: `OnCloseQuery` (return false to keep the form open), `AllowDropFiles`
  with `OnDropFiles(sender, files)`, `DefaultControl`, `CancelControl`
  (Escape clicks it), `AlphaBlend`/`AlphaBlendValue`, `BorderStyle`
  (bsNone hides the frame), `saveFormPosition`/`loadFormPosition` (kept in
  Wolf CE's settings under the form's Name) and `dragNow`.
- Tree views: `Selected`, `fullExpand`, `fullCollapse`, `beginUpdate`,
  `endUpdate`, `saveToFile` and `loadFromFile` (a node a line, a tab for each
  level).
- Fonts: `Height`, `Style` (`"[fsBold,fsItalic]"` or its bits), `Pitch`,
  `assign` and the `getName()`/`setSize(v)` accessors; `CharSet`,
  `Orientation` and `Quality` are kept.
- Menu items: `OnClick` reads back, `MenuIndex`, `Parent`, `Menu`,
  `ImageIndex`, `FontColor`, `ImageList`, a numeric `Shortcut` (CE's
  TShortCut) and the `getCaption()`-style accessors.
- Custom types: `registerCustomTypeLua(name, size, bytesToValue,
  valueToBytes, isFloat, isString)` returns CE's CustomType object (`name`,
  `CustomTypeType`, `scriptUsesFloat`, `scriptUsesString`, `InternalOnly`,
  `script`), whose `byteTableToValue(bytes, address)` calls the function as
  CE does, with each byte as a number and then the address, and whose
  `valueToByteTable(value, address)` gives a byte table. Wolf CE's own
  `customTypeToValue` still passes the bytes as one string.
- Memory record hotkeys from Lua: `mr.createHotkey(keys, action, value,
  description)` (a generic hotkey whose press does the action: toggle,
  activate, deactivate, set, increase or decrease the value), `getHotkey(i)`,
  `getHotkeyByID(id)`, `Hotkey[i]`, `HotkeyCount`; each hotkey has `Keys`,
  `action`, `value`, `ID`, `Active`, `Description`, `HotkeyString`,
  `OnHotkey`, `OnPostHotkey`, `doHotkey` and `destroy`.
- Smaller members: progress bars' `Step`, `stepIt`, `stepBy`,
  `setPosition2`; radio groups' `Columns` and `getRows`; page controls'
  `Page[i]`, `ShowTabs`, `tabRect`; tree items' `insert`, `insertBehind`,
  `getCount`, `getFirstVisibleNode`, `getLastVisibleNode`; list items' and
  columns' `setX()` setters and `displayRect`; structures' `clone` and
  `getElementByOffsetExact`; forms' `registerFirstShowCallback`,
  `registerCreateCallback` and their `unregister` forms.
- Tree nodes: `add(text)`, `getNext`/`getPrev` (tree order),
  `getPrevSibling`, `getLastChild`, `getDisplayRect`, `MultiSelected`,
  `ImageIndex`/`SelectedIndex`/`StateIndex` (kept) and the `getText()`-style
  accessors.
- Structure elements: `getValue(address)` reads at the address and
  `getValueFromBase(base)` adds the element's offset (both read at the
  offset before); `setValue`, `setValueFromBase`, strings, byte arrays and
  bit fields (`BitStart`, `BitSize`), `getChildStruct`/`setChildStruct`,
  `getChildStructStart`/`setChildStructStart`, `CustomTypeName`,
  `ChildClassName`, `BackgroundColor`.
- Streams: `read(count)` returns a byte table, as Cheat Engine's (it was a
  string; `byteTableToString` turns it into one), and `readByte`,
  `readWord`, `readDword`, `readQword` (little endian) with their `write`
  forms, `readString`/`writeString`, `readWideString`/`writeWideString`
  (UTF-16), `readAnsiString`/`writeAnsiString` (a dword length first) and
  `copyFrom(stream, count)` (0: the whole stream).
- List views (`createListView`) are Cheat Engine's TListView: `Columns`
  (`add`, `Count`, `[i]` with `Caption`, `Width`, `Visible`), `Items` (`add`,
  `insert`, `delete`, `clear`, `Count`, `[i]`, `Item[i]`) of items with
  `Caption`, `SubItems` (the next columns' text: `add`, `[i]`, `Text`),
  `Selected`, `Checked`, `Data`, `Index`, `delete`; `ViewStyle` (vsReport
  shows the column headers), `RowSelect`, `MultiSelect`, `Checkboxes`,
  `ItemIndex`, `Selected`, `TopItem`, `getItemAt`, `beginUpdate`/`endUpdate`,
  and `OnSelectItem(sender, item, selected)`, `OnClick`, `OnDblClick`. The
  owner-drawn events and image lists are kept, not drawn.
- Canvas (a PaintBox's `Canvas`, `createCanvas()`): Cheat Engine's TCanvas
  members, called with `.` or `:`: `Pen`, `Brush` and `Font` objects (`Color`,
  `Width`, `Style`, `Name`, `Size`, their `getX()`/`setX()`), `moveTo`,
  `lineTo`, `line`, `rectangle`, `fillRect`, `roundRect` and `ellipse` by
  corners (x1, y1, x2, y2), `textOut`, `textRect`, `getTextWidth`,
  `getTextHeight`, `getPixel`, `setPixel`, `floodFill`, `gradientFill`,
  `drawFocusRect`, `draw` and `stretchDraw` (pictures and bitmaps),
  `copyRect`, `getClipRect`, `getPenPosition`, `Width` and `Height`.
  `fillRect` and `ellipse` used to take a width and height; Wolf CE's own
  `rect(x, y, w, h)`, `setPenColor` and the other first names stay.
- Memory scans (`createMemScan`): `OnScanDone(scan)` runs after each
  `firstScan` and `nextScan` (a scan here is over before they return, so the
  handler runs then, and an error in it is reported without failing the
  scan); `OnlyOneResult`, `Result` and `getOnlyResult()`; `newScan`,
  `terminateScan`, `getProgress`, `Percentage`; `FoundList` and
  `getAttachedFoundlist()` (set by `createFoundList`); the scan settings
  (`VarType`, `ScanWritable` and the others) are kept and read back, with a
  new scan's defaults; `scan()` runs the scan they describe (`ScanOption`,
  `VarType`, `Scanvalue1`/`Scanvalue2`, `Startaddress`/`Stopaddress`, the
  protection and alignment settings): a first scan, then next scans until
  `newScan()`; `Results`, `LastScanType` and `LastScanValue` follow it.
- Kept so a table reads back what it set, with no effect on how Wolf CE
  draws: panel `BevelInner`, `BevelOuter`, `BevelWidth`, `FullRepaint`;
  `DoubleBuffered`, `DesignTimePPI`, `DoNotSaveInTable`. `setShape`,
  `setLayeredAttributes`, `fixDPI` and the align methods are accepted and do
  nothing on Linux.

By class (own members, present):

| Class | Members | Present |
|---|---:|---:|
| Addresslist | 35 | 24 |
| Application | 8 | 7 |
| Brush | 3 | 3 |
| Button | 3 | 3 |
| Calendar | 2 | 2 |
| Canvas | 34 | 34 |
| CECustomButton | 18 | not created |
| CEForm | 6 | 3 |
| CEServerInterface | 15 | not created |
| CheatComponent | 15 | not created |
| CheckBox | 9 | 8 |
| Collection | 5 | 3 |
| CollectionItem | 8 | 6 |
| ComboBox | 11 | 8 |
| Component | 14 | 13 |
| Control | 55 | 54 |
| CustomBufDataset | 14 | not created |
| CustomConnection | 8 | 4 |
| CustomControl | 3 | 1 |
| CustomSQLQuery | 8 | not created |
| CustomType | 9 | 9 |
| D3DHOOK | 14 | not created |
| D3DHook_FontMap | 2 | not created |
| D3DHook_RenderObject | 8 | not created |
| D3DHook_Sprite | 3 | not created |
| D3Dhook_TextContainer | 2 | not created |
| D3DHook_Texture | 3 | not created |
| Database | 5 | 4 |
| Dataset | 45 | not created |
| DBDataset | 2 | not created |
| DBTransaction | 3 | not created |
| Diagram | 27 | not created |
| DiagramBlock | 26 | not created |
| DiagramLink | 18 | not created |
| Disassembler | 7 | 6 |
| Disassemblerview | 11 | not created |
| DisassemblerviewLine | 4 | not created |
| DissectCode | 9 | 9 |
| Edit | 29 | 29 |
| Field | 5 | not created |
| Fields | 7 | not created |
| FileDialog | 6 | 4 |
| FindDialog | 4 | 3 |
| Font | 16 | 16 |
| Form | 37 | 34 |
| FoundList | 8 | 6 |
| GenericHotkey | 5 | 5 |
| Graphic | 9 | not created |
| GraphicControl | 2 | 0 |
| Header | 5 | not created |
| HeaderSection | 8 | not created |
| HeaderSections | 3 | not created |
| Hexadecimal | 9 | not created |
| Image | 12 | 10 |
| ImageList | 10 | 5 |
| Internet | 5 | 5 |
| ListBox | 12 | 10 |
| ListColumn | 16 | 16 |
| ListColumns | 4 | 2 |
| ListItem | 18 | 18 |
| ListItems | 6 | 6 |
| Listview | 27 | 20 |
| LuaPipe | 32 | not created |
| LuaPipeServer | 3 | not created |
| LuaServerSocket | 1 | not created |
| MarkDownViewer | 1 | not created |
| Memo | 15 | 15 |
| MemoryRecord | 70 | 68 |
| MemoryRecordHotkey | 12 | 12 |
| MemoryStream | 6 | 4 |
| Memoryview | 7 | not created |
| MemScan | 50 | 47 |
| Menu | 2 | 1 |
| MenuItem | 24 | 21 |
| Object | 6 | 3 |
| ODBCConnection | 3 | not created |
| OpenDialog | 1 | 0 |
| OrderedList | 4 | not created |
| Pagecontrol | 7 | 6 |
| Panel | 15 | 15 |
| Param | 4 | not created |
| Params | 2 | not created |
| Pen | 6 | 6 |
| Picture | 4 | 4 |
| PopupMenu | 1 | 1 |
| ProgressBar | 13 | 13 |
| RadioGroup | 12 | 12 |
| RasterImage | 9 | not created |
| RemoteExecutor | 1 | not created |
| RemoteThread | 2 | not created |
| RIPRelativeScanner | 2 | not created |
| ScrollingWinControl | 2 | 0 |
| Settings | 5 | 4 |
| SQLConnection | 10 | 4 |
| SQLite3Connection | 3 | 3 |
| SQLQuery | 15 | not created |
| SQLTransaction | 10 | not created |
| Stream | 19 | 19 |
| Stringlist | 9 | 9 |
| Strings | 24 | 24 |
| structure | 18 | 18 |
| StructureElement | 32 | 30 |
| SymbolList | 13 | 13 |
| SynEdit | 20 | not created |
| TableFile | 6 | not created |
| TabSheet | 1 | 1 |
| TfrmAutoInject | 5 | not created |
| TfrmCodeFilter | 1 | not created |
| TfrmLuaEngine | 2 | 2 |
| TFrmTracer | 4 | not created |
| TfrmUltimap2 | 2 | not created |
| Thread | 12 | 10 |
| Timer | 9 | 9 |
| TrackBar | 12 | 12 |
| TreeNode | 23 | 22 |
| TreeNodes | 10 | 10 |
| Treeview | 11 | 8 |
| VirtualStringTree | 43 | not created |
| VirtualTreeColumn | 4 | not created |
| VirtualTreeColunmns | 1 | not created |
| WinControl | 26 | 26 |
| WriteLog | 3 | 3 |
| xmplayer | 7 | not created |

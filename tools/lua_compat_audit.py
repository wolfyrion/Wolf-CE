#!/usr/bin/env python3
"""Compare the Lua API of this build with Cheat Engine 7.7.1's.

Usage:
  tools/lua_compat_audit.py --celua celua.txt --build build [--scripts DIR ...]
                            [--classes] [--class-report FILE.md]

celua.txt is the API reference that ships with Cheat Engine. The globals of
this build are read at runtime from `wolfce-cli lua` and from the GUI (through an
autorun script in a private config folder, so the user's settings are not
touched). --scripts lists folders of Cheat Engine Lua scripts (autorun,
Extensions, tables) to report which missing functions each one calls.

--classes also measures class members: celua.txt's "X class" sections list
each class's properties and methods. The GUI creates one object of every
class it can (a form, a button, a memory record, a timer, ...) and looks up
each member on it: a method counts when it is a function, a property when it
reads as something other than nil, and an On... event when a function set on
it reads back. A supported property that is nil on a new object (Parent,
PopupMenu, ...) is therefore counted as missing; the report says so.
Script files are read as text only, never run.
"""
import argparse
import collections
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

# Globals, with "!" before the Windows-only stubs (ce_unavailable_on_linux),
# which exist only to answer "not available" and are counted apart.
DUMP = ('local stub={} for _,n in ipairs(rawget(_G,"ce_unavailable_on_linux") or {}) do stub[n]=true end '
        'local t={} for k,v in pairs(_G) do t[#t+1]=(stub[k] and "!" or "")..k end table.sort(t) '
        'io.write(table.concat(t,"\\n"))')


# Lines of celua.txt that look like global functions but are not: class
# headings ("ModuleLoader(Inheritance: -)") and methods or properties of a
# class written at the start of a line in its section. Each is checked as a
# member of its class instead (the structure form's objects in lua_tier3).
CLASS_MEMBERS_AT_LINE_START = {
    "OnStatusbarUpdate": "structure form", "structChange": "structure form", "addColumn": "structure form",
    "addGroup": "structure form", "focus": "structColumn", "addColumns": "structGroup",
}


def ce_functions(celua):
    names = set()
    for line in pathlib.Path(celua).read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"^([A-Za-z_]\w*)\s*\((?!\s*Inherit)", line)
        if m and m.group(1) not in CLASS_MEMBERS_AT_LINE_START:
            names.add(m.group(1))
    return names


def cli_globals(build):
    out = subprocess.run([os.path.join(build, "wolfce-cli"), "lua", "-e", DUMP],
                         capture_output=True, text=True, timeout=60).stdout
    return set(out.split())


def gui_globals(build):
    with tempfile.TemporaryDirectory() as tmp:
        result = os.path.join(tmp, "globals.txt")
        script = DUMP.replace("io.write(", f'local f=io.open("{result}","w") f:write(') + " f:close()"
        for sub in ("WolfCE", "cecore", "cecore/Cheat Engine", "Cheat Engine"):
            d = pathlib.Path(tmp, "xdg", sub, "autorun")
            d.mkdir(parents=True, exist_ok=True)
            (d / "dump.lua").write_text(script)
        env = dict(os.environ, XDG_CONFIG_HOME=os.path.join(tmp, "xdg"), XDG_DATA_HOME=os.path.join(tmp, "data"),
                   WOLFCE_LUA_ALLOW_UNSAFE="1", QT_QPA_PLATFORM="offscreen")
        try:
            subprocess.run([os.path.join(build, "wolfce")], env=env, timeout=15,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            pass
        return set(pathlib.Path(result).read_text().split()) if os.path.exists(result) else set()


# ── Classes ──

CLASS_HEAD = re.compile(r"^([A-Za-z_]\w*) ?[Cc]lass\s*(?=:|\(|$)(.*)$")
MEMBER = re.compile(r"^ {1,3}([A-Za-z_]\w*)\s*(\[[^\]]*\])?\s*([:(])")

# One Lua expression per class that makes (or finds) an object of it in the
# GUI. F is a hidden form, LV a list view, TV a tree view, MV the memory view.
MAKERS = {
    "Form": "F", "CEForm": "getMainForm()", "Application": "getApplication()",
    "Button": "createButton(F)", "Label": "createLabel(F)", "Edit": "createEdit(F)",
    "Memo": "createMemo(F)", "CheckBox": "createCheckBox(F)", "ToggleBox": "createToggleBox(F)",
    "GroupBox": "createGroupBox(F)", "RadioGroup": "createRadioGroup(F)", "ListBox": "createListBox(F)",
    "ComboBox": "createComboBox(F)", "ProgressBar": "createProgressBar(F)", "TrackBar": "createTrackBar(F)",
    "Listview": "LV", "Treeview": "TV", "Panel": "createPanel(F)", "Image": "createImage(F)",
    "Splitter": "createSplitter(F)", "PaintBox": "createPaintBox(F)", "Pagecontrol": "PC",
    "TabSheet": "PC.addTab()||PC:addTab()||PC:addTab('x')", "Calendar": "createCalendar(F)", "ColorBox": "createColorBox(F)",
    "MainMenu": "createMainMenu(F)", "PopupMenu": "createPopupMenu(F)", "MenuItem": "createMenuItem(F)",
    "Strings": "createMemo(F).Lines", "Stringlist": "createStringlist()",
    "ListItems": "LV.Items", "ListItem": "LV.Items.add()||LV.Items:add()||LV.Items:add('x')", "ListColumns": "LV.Columns",
    "ListColumn": "LV.Columns.add()||LV.Columns:add()", "TreeNodes": "TV.Items", "TreeNode": "TV.Items.add('x')||TV.Items:add('x')",
    "Timer": "createTimer(nil, false)", "Canvas": "createPaintBox(F).Canvas", "Font": "F.Font", "Pen": "createPaintBox(F).Canvas.Pen",
    "Brush": "createPaintBox(F).Canvas.Brush", "Bitmap": "createBitmap(8, 8)", "Picture": "createPicture()",
    "PortableNetworkGraphic": "createPNG()", "JpegImage": "createJpeg()", "Icon": "createIcon()",
    "ImageList": "createImageList(F)", "Region": "createRegion()",
    "OpenDialog": "createOpenDialog(F)", "SaveDialog": "createSaveDialog(F)",
    "SelectDirectoryDialog": "createSelectDirectoryDialog(F)", "FindDialog": "createFindDialog(F)",
    "ColorDialog": "createColorDialog(F)", "MemoryStream": "createMemoryStream()",
    "StringStream": "createStringStream('')", "Addresslist": "getAddressList()",
    "MemoryRecord": "getAddressList().createMemoryRecord()", "MemScan": "createMemScan()",
    "WriteLog": "getWriteLog()", "SQLite3Connection": "createSQLite3Connection()",
    "MemoryRecordHotkey": "getAddressList().createMemoryRecord().createHotkey({0x70}, 0)",
    "TableFile": "createTableFile('wolfce-audit-probe.txt')",
    "CustomType": "registerCustomTypeLua('WolfAuditType', 4, function() return 0 end, function() return {0, 0, 0, 0} end)",
    "FoundList": "createFoundList(createMemScan())", "Memoryview": "MV",
    "Disassemblerview": "MV.DisassemblerView", "Hexadecimal": "MV.HexadecimalView",
    "OrderedList": "MV.HexadecimalView.History",
    "Thread": "createThreadSuspended(function() end)", "CriticalSection": "createCriticalSection()",
    "Event": "createEvent()", "Semaphore": "createSemaphore(1)",
    "MultiReadExclusiveWriteSynchronizer": "createMultiReadExclusiveWriteSynchronizer()",
    "Settings": "getSettings()", "SymbolList": "createSymbolList()", "Disassembler": "createDisassembler()",
    "TfrmLuaEngine": "getLuaEngine()", "Internet": "getInternet()", "structure": "createStructure('audit')",
    "StructureElement": "createStructure('audit').addElement()||createStructure('audit'):addElement()", "GenericHotkey": "createHotkey(function() end, 0x70)",
    "DissectCode": "getDissectCode()", "Diagram": "createDiagram(F)", "xmplayer": "xmplayer",
    "CommonDialog": "createOpenDialog(F)",
    "FileDialog": "createOpenDialog(F)",
    # Made from other objects: a diagram's blocks and links, the image
    # classes a bitmap is built on, the SQL objects and what they hold.
    "DiagramBlock": "createDiagram(F).createBlock()",
    "DiagramLink": "(function() local d = createDiagram(F) return d.addConnection(d.createBlock(), d.createBlock()) end)()",
    "Graphic": "createBitmap(8, 8)", "RasterImage": "createBitmap(8, 8)",
    "SynEdit": "createSynEdit(F)", "MarkDownViewer": "createMarkDownViewer(F)",
    "VirtualStringTree": "createVirtualStringTree(F)", "CEServerInterface": "getCEServerInterface()",
    "SQLQuery": "createSQLQuery()", "CustomSQLQuery": "createSQLQuery()", "CustomBufDataset": "createSQLQuery()",
    "DBDataset": "createSQLQuery()", "Dataset": "createSQLQuery()",
    "Fields": "createSQLQuery().Fields", "Params": "createSQLQuery().Params",
    "SQLTransaction": "createSQLTransaction()", "DBTransaction": "createSQLTransaction()",
    # Made from a query with a row, a pipe, a socket and the other creators.
    "Field": "(function() local c = createSQLite3Connection() c.DatabaseName = ':memory:' local q = createSQLQuery() "
             "q.SQLConnection = c q.SQL = 'select 1 as a' q:open() return q.Fields[0] end)()",
    "Param": "(function() local q = createSQLQuery() q.SQL = 'select :a' return q:paramByName('a') end)()",
    "LuaPipe": "createPipe('wolfce-audit-pipe')", "LuaPipeServer": "createPipe('wolfce-audit-pipe2')",
    "LuaServerSocket": "createServerSocket(0, true)", "RemoteExecutor": "createRemoteExecutor()",
    "CECustomButton": "createCECustomButton(F)",
    "Header": "createVirtualStringTree(F).Header",
    "VirtualTreeColunmns": "createVirtualStringTree(F).Header.Columns",
    "VirtualTreeColumn": "createVirtualStringTree(F).Header.Columns.add('x')",
}

PROBE = r"""
local R = {}
F = createForm(false)
pcall(function() LV = createListView(F) end)
pcall(function() TV = createTreeView(F) end)
pcall(function() PC = createPageControl(F) end)
-- The memory view needs an open process: a sleep the audit started
-- (Wolf CE does not open itself from Lua).
pcall(function() if AUDIT_TARGET_PID then openProcess(AUDIT_TARGET_PID) end end)
pcall(function() MV = getMemoryViewForm() end)
local function probe(cls, expr, members)
  local obj
  for alt in (expr .. "||"):gmatch("(.-)||") do
    local ok, made = pcall(function() return load("return " .. alt)() end)
    if ok and made ~= nil and type(made) ~= "number" then obj = made break end
  end
  if obj == nil then R[#R + 1] = cls .. "\t-" return end
  for _, m in ipairs(members) do
    local kind, name = m:sub(1, 1), m:sub(2)
    local got, v = pcall(function() return obj[name] end)
    local present = false
    if got then
      if kind == "m" then
        present = type(v) == "function"
      elseif v ~= nil then
        present = true
      elseif name:match("^On") then
        local f = function() end
        if pcall(function() obj[name] = f end) then
          local again, w = pcall(function() return obj[name] end)
          present = again and w == f
          pcall(function() obj[name] = nil end)
        end
      end
    end
    R[#R + 1] = cls .. "\t" .. kind .. "\t" .. name .. "\t" .. (present and "1" or "0")
  end
end
"""


def ce_classes(celua):
    """{class: {"parents": [...], "members": {name: "p" or "m"}}} from celua.txt."""
    classes, current, section = {}, None, None
    for line in pathlib.Path(celua).read_text(encoding="utf-8", errors="replace").splitlines():
        head = CLASS_HEAD.match(line)
        if head and not line.startswith(" "):
            name, rest = head.group(1), head.group(2)
            chain = re.search(r"\(\s*(?:Inheritance|Inheritence)?\s*:?\s*([\w\- >]+)\)", rest)
            parents = [p.strip() for p in chain.group(1).split("->")] if chain else []
            parents = [p for p in parents if p and p.lower() != name.lower()]
            current = classes.setdefault(name, {"parents": parents, "members": {}})
            section = None
            continue
        if current is None:
            continue
        word = line.strip().rstrip(":").lower()
        if word in ("properties", "methods"):
            section = word
            continue
        if not line.strip() or section is None:
            continue
        if not line.startswith(" "):
            current, section = None, None   # back in the global function list
            continue
        m = MEMBER.match(line)
        if not m:
            continue
        if section == "properties" and m.group(3) == ":":
            current["members"].setdefault(m.group(1), "p")
        elif section == "methods" and m.group(3) == "(":
            current["members"].setdefault(m.group(1), "m")
    return {k: v for k, v in classes.items() if v["members"]}


def all_members(classes, name, seen=None):
    """A class's members with those it inherits."""
    seen = seen or set()
    if name in seen:
        return {}
    seen.add(name)
    by_lower = {k.lower(): k for k in classes}
    out = {}
    for parent in classes.get(name, {}).get("parents", []):
        if parent.lower() in by_lower:
            out.update(all_members(classes, by_lower[parent.lower()], seen))
    out.update(classes[name]["members"])
    return out


def gui_class_probe(build, classes):
    """Run the probe in the GUI; returns {class: None (cannot create) or {member: bool}}."""
    # A process for the memory view to show, ended after the probe. It lets
    # any process read it (PR_SET_PTRACER_ANY), as wolfce is not its parent
    # and Yama's ptrace_scope 1 would refuse.
    target = subprocess.Popen([sys.executable, "-c",
                               "import ctypes, time\n"
                               "ctypes.CDLL(None).prctl(0x59616d61, ctypes.c_ulong(-1 & 0xffffffffffffffff), 0, 0, 0)\n"
                               "time.sleep(60)"])
    lua = [f"AUDIT_TARGET_PID = {target.pid}", PROBE]
    for name in sorted(classes):
        if name not in MAKERS:
            continue
        members = all_members(classes, name)
        listed = ",".join(f'"{kind}{member}"' for member, kind in sorted(members.items()))
        lua.append(f'probe("{name}", {json.dumps(MAKERS[name])}, {{{listed}}})')
    with tempfile.TemporaryDirectory() as tmp:
        result = os.path.join(tmp, "classes.txt")
        lua.append(f'local f = io.open("{result}", "w") f:write(table.concat(R, "\\n")) f:close()')
        d = pathlib.Path(tmp, "xdg", "WolfCE", "autorun")
        d.mkdir(parents=True)
        (d / "classes.lua").write_text("\n".join(lua))
        env = dict(os.environ, XDG_CONFIG_HOME=os.path.join(tmp, "xdg"), XDG_DATA_HOME=os.path.join(tmp, "data"),
                   WOLFCE_LUA_ALLOW_UNSAFE="1", QT_QPA_PLATFORM="offscreen")
        try:
            subprocess.run([os.path.join(build, "wolfce")], env=env, timeout=25,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            pass
        text = pathlib.Path(result).read_text() if os.path.exists(result) else ""
    target.kill()
    target.wait()
    found = {}
    for row in text.splitlines():
        parts = row.split("\t")
        if len(parts) == 2:
            found[parts[0]] = None
        elif len(parts) == 4:
            found.setdefault(parts[0], {})[parts[2]] = parts[3] == "1"
    return found


def bound_events(source_root):
    """On... names the Lua bindings handle, from their quoted names in the sources.
    Widgets ignore unknown members silently and many events cannot be read
    back, so the live probe alone cannot see them."""
    names = set()
    root = pathlib.Path(source_root)
    for path in list(root.glob("scripting/*.cpp")) + list(root.glob("gui/lua*.cpp")):
        names.update(re.findall(r'"(On[A-Z]\w*)"', path.read_text(encoding="utf-8", errors="replace")))
    return names


def bound_names(source_root):
    """Every quoted identifier in the Lua bindings: a property the bindings
    handle by name but that reads nil on a new object (Parent, Selected,
    SelectedRecord, a colour nobody set) is among them. A loose measure: a name
    can be quoted for another class."""
    names = set()
    root = pathlib.Path(source_root)
    for path in (list(root.glob("scripting/*.cpp")) + list(root.glob("scripting/*.inc"))
                 + list(root.glob("gui/lua*.cpp"))):
        text = path.read_text(encoding="utf-8", errors="replace")
        names.update(re.findall(r'"([A-Za-z_]\w*)"', text))
        # The Lua preludes in the C++ files: names in single quotes (an
        # event's name) and the properties a getter answers (getSQLConnection
        # = function...), which read nil until they are set.
        names.update(re.findall(r"'([A-Za-z_]\w+)'", text))
        names.update(re.findall(r"\bget([A-Z]\w*)\s*=\s*function", text))
    return names


def class_report(classes, found, events=frozenset()):
    """Counts own members per class (inherited ones are counted at the class that declares them)."""
    total = present = 0
    rows, missing_by_class, uncreated = [], {}, []
    # A member counts for the class that declares it when the object of that
    # class, or of any class that inherits it, answers.
    answered = {(cls, member): ok for cls, members in found.items() for member, ok in (members or {}).items()}
    for name in sorted(classes, key=str.lower):
        own = classes[name]["members"]
        # The objects whose probe covers this class: itself, or classes that inherit from it.
        probes = [c for c, m in found.items() if m is not None and (c == name or name in all_parents(classes, c))]
        have = {m for m in own if any(answered.get((c, m)) for c in probes)
                or (probes and m.startswith("On") and m in events)}
        total += len(own)
        present += len(have)
        if not probes:
            uncreated.append(name)
        lost = sorted(set(own) - have)
        if lost:
            missing_by_class[name] = lost
        rows.append((name, len(own), len(have), bool(probes)))
    return total, present, rows, missing_by_class, uncreated


def all_parents(classes, name):
    by_lower = {k.lower(): k for k in classes}
    out, todo = set(), list(classes.get(name, {}).get("parents", []))
    while todo:
        p = todo.pop()
        key = by_lower.get(p.lower())
        if key and key not in out:
            out.add(key)
            todo.extend(classes[key]["parents"])
    return out


LUA_LIBRARIES = {"table", "string", "math", "os", "io", "utf8", "coroutine", "debug", "package"}


def script_member_uses(missing_by_class, scripts):
    """How many script files use each missing member as .Name or :name( (text search only)."""
    names = collections.Counter()
    wanted = {m for members in missing_by_class.values() for m in members}
    for root in scripts:
        for path in sorted(pathlib.Path(root).rglob("*")):
            if path.suffix.lower() not in (".lua", ".ct", ".cetrainer"):
                continue
            src = path.read_text(encoding="utf-8", errors="replace")
            # Not table.insert, string.format and the like: those are Lua's own.
            used = {m.group(2) for m in re.finditer(r"(\w*)[.:]([A-Za-z_]\w*)", src)
                    if m.group(1) not in LUA_LIBRARIES} & wanted
            names.update(used)
    return names


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--celua", required=True)
    ap.add_argument("--build", default="build")
    ap.add_argument("--scripts", nargs="*", default=[])
    ap.add_argument("--classes", action="store_true", help="also measure class properties and methods")
    ap.add_argument("--class-report", help="write the class table as Markdown to this file")
    args = ap.parse_args()

    ce = ce_functions(args.celua)
    found = cli_globals(args.build) | gui_globals(args.build)
    stubs = {n[1:] for n in found if n.startswith("!")}
    have = {n for n in found if not n.startswith("!")}
    missing = sorted(ce - have - stubs)
    print(f"CE 7.7.1 global functions: {len(ce)}")
    print(f"present: {len(ce & have)} ({100 * len(ce & have) // len(ce)}%), "
          f"Windows-only (answer 'not available on Linux'): {len(ce & stubs)}, missing: {len(missing)}")

    groups = collections.OrderedDict([
        ("dbk_/dbvm_ (Windows kernel driver and hypervisor)", lambda n: n.startswith(("dbk_", "dbvm_"))),
        ("create* (forms, controls, objects)", lambda n: n.startswith("create")),
        ("debug_*", lambda n: n.startswith("debug_")),
        ("register*/unregister*/callbacks", lambda n: n.startswith(("register", "unregister", "on", "On"))),
        ("other", lambda n: True),
    ])
    rest = set(missing)
    for label, test in groups.items():
        part = sorted(n for n in rest if test(n))
        rest -= set(part)
        print(f"\n{label}: {len(part)}\n  " + ", ".join(part))

    if args.scripts:
        uses = collections.Counter()
        for root in args.scripts:
            for path in sorted(pathlib.Path(root).rglob("*")):
                if path.suffix.lower() not in (".lua", ".ct", ".cetrainer"):
                    continue
                src = path.read_text(encoding="utf-8", errors="replace")
                used = [n for n in missing if re.search(r"(?<![\w.:])" + n + r"\s*\(", src)]
                uses.update(used)
                if used:
                    print(f"\n{path}: {', '.join(used)}")
        print("\nmissing functions by number of scripts that call them:")
        print(", ".join(f"{n}({c})" for n, c in uses.most_common()))

    if args.classes:
        classes = ce_classes(args.celua)
        found = gui_class_probe(args.build, classes)
        events = bound_events(pathlib.Path(__file__).resolve().parent.parent)
        total, present, rows, missing_by_class, uncreated = class_report(classes, found, events)
        print(f"\nCE 7.7.1 classes: {len(classes)}, their own members: {total}")
        print(f"present: {present} ({100 * present // max(total, 1)}%), not found: {total - present}")
        named = bound_names(pathlib.Path(__file__).resolve().parent.parent)
        loose = sum(1 for name, lost in missing_by_class.items() if name not in uncreated
                    for member in lost if member in named)
        print(f"not found but named in the bindings (most read nil on a new object): {loose}; "
              f"counting them, {present + loose} ({100 * (present + loose) // max(total, 1)}%)")
        print(f"classes this build cannot create (not measured, counted as missing): {len(uncreated)}\n  "
              + ", ".join(uncreated))
        for name, lost in missing_by_class.items():
            if name not in uncreated:
                print(f"\n{name}: {len(lost)} not found\n  " + ", ".join(lost))
        if args.scripts:
            uses = script_member_uses({k: v for k, v in missing_by_class.items() if k not in uncreated}, args.scripts)
            print("\nmembers not found, by number of script files that use the name (.Name or :name):")
            print(", ".join(f"{n}({c})" for n, c in uses.most_common(60)))
        if args.class_report:
            lines = ["| Class | Members | Present |", "|---|---:|---:|"]
            for name, own, have, created in rows:
                lines.append(f"| {name} | {own} | {have if created else 'not created'} |")
            pathlib.Path(args.class_report).write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()

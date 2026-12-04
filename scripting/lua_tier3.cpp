// Cheat Engine 7.7.1 Lua objects written in Lua over the native bindings
// (docs/LUA_COMPAT.md, tier 3): disassembler objects, structures and their
// global list, the debugger's context globals, and the extension hooks that
// structure and disassembler scripts register. Runs once per Lua engine.
#include "scripting/lua_bindings_internal.hpp"

extern "C" {
#include <lua.h>
#include <lauxlib.h>
}

#include <cstdio>

namespace ce::lua_detail {

namespace {

const char* kTier3 = R"lua(
local function hex(n) return string.format("%X", n) end
-- Methods work as obj.f(...) and obj:f(...), as CE binds them.
local function bind(obj, f)
  return function(first, ...)
    if first == obj then return f(...) end
    return f(first, ...)
  end
end

-- "address - bytes - opcode : extra" (CE's disassembler text).
function splitDisassembledString(s)
  local addr, bytes, rest = tostring(s):match("^%s*(.-)%s+%-%s+(.-)%s+%-%s+(.*)$")
  if not addr then return "", "", tostring(s), "" end
  local opcode, extra = rest:match("^(.-)%s+:%s+(.*)$")
  return addr, bytes, opcode or rest, extra or ""
end

-- registerGlobalDisassembleOverride(function(address, ldd) -> text or nil)
local disassembleOverrides, nextOverride = {}, 1
function registerGlobalDisassembleOverride(f)
  local id = nextOverride; nextOverride = nextOverride + 1
  disassembleOverrides[id] = f
  return id
end
function unregisterGlobalDisassembleOverride(id) disassembleOverrides[id] = nil end

local function newDisassembler()
  local d = {}
  d.LastDisassembleData = {}
  -- CE: whether the text may carry its syntax highlighting codes; the
  -- text here has none either way.
  d.syntaxhighlighting = false
  d.disassemble = bind(d, function(address)
    if type(address) == "string" then address = getAddress(address) end
    local ldd = {address = address, bytes = {}, opcode = "??", parameters = "", description = "",
                 isJump = false, isCall = false, isRet = false, isConditionalJump = false}
    for _, f in pairs(disassembleOverrides) do
      local ok, text = pcall(f, address, ldd)
      if ok and type(text) == "string" then d.LastDisassembleData = ldd; return text end
    end
    local line, size = disassemble(address)
    if not line then d.LastDisassembleData = ldd; return hex(address) .. " - ?? - ??" end
    local _, _, text = splitDisassembledString(line)
    local bytes = readBytes(address, size or 1, true) or {}
    local hexBytes = {}
    for i, v in ipairs(bytes) do hexBytes[i] = string.format("%02x", v) end
    local opcode, params = text:match("^(%S+)%s*(.*)$")
    opcode = opcode or text
    ldd.bytes = bytes
    ldd.opcode = opcode
    ldd.parameters = params or ""
    ldd.isJump = opcode:sub(1, 1) == "j"
    ldd.isConditionalJump = ldd.isJump and opcode ~= "jmp"
    ldd.isCall = opcode == "call"
    ldd.isRet = opcode:sub(1, 3) == "ret"
    d.LastDisassembleData = ldd
    return string.format("%s - %s - %s", hex(address), table.concat(hexBytes, " "), text)
  end)
  d.getLastDisassembleData = bind(d, function() return d.LastDisassembleData end)
  d.decodeLastParametersToString = bind(d, function() return d.LastDisassembleData.parameters or "" end)
  d.destroy = bind(d, function() end)
  return d
end
local defaultDisassembler
function createDisassembler() return newDisassembler() end
function getDefaultDisassembler()
  defaultDisassembler = defaultDisassembler or newDisassembler()
  return defaultDisassembler
end
getVisibleDisassembler = getDefaultDisassembler

-- Structures: createStructure(name), the global structure list, elements.
local globalStructures = {}
local structureListCallbacks, nextStructureCallback = {}, 1
local function structureListChanged()
  for _, f in pairs(structureListCallbacks) do pcall(f) end
end
function registerGlobalStructureListUpdateNotification(f)
  local id = nextStructureCallback; nextStructureCallback = nextStructureCallback + 1
  structureListCallbacks[id] = f
  return id
end
function unregisterGlobalStructureListUpdateNotification(id) structureListCallbacks[id] = nil end

local typeSizes = {[vtByte or 0] = 1, [vtWord or 1] = 2, [vtDword or 2] = 4, [vtQword or 3] = 8,
                   [vtSingle or 4] = 4, [vtDouble or 5] = 8, [vtPointer or 12] = 8}

local function newElement(s)
  local e = {Owner = s, Offset = 0, Name = "", Vartype = vtDword or 2, Bytesize = 4, ChildStruct = nil,
             ChildStructStart = 0, DisplayMethod = "dtUnsignedInteger", CustomType = nil, CustomTypeName = "",
             ChildClassName = "", BitStart = 0, BitSize = 1, BackgroundColor = 0x20000000}
  e.getOwnerStructure = bind(e, function() return s end)
  e.getOffset = bind(e, function() return e.Offset end)
  e.setOffset = bind(e, function(o) e.Offset = o end)
  e.getName = bind(e, function() return e.Name end)
  e.setName = bind(e, function(n) e.Name = n end)
  e.getVartype = bind(e, function() return e.Vartype end)
  e.setVartype = bind(e, function(v) e.Vartype = v; e.Bytesize = typeSizes[v] or e.Bytesize end)
  e.getBytesize = bind(e, function() return e.Bytesize end)
  e.setBytesize = bind(e, function(b) e.Bytesize = b end)
  e.getChildStruct = bind(e, function() return e.ChildStruct end)
  e.setChildStruct = bind(e, function(c) e.ChildStruct = c end)
  e.getChildStructStart = bind(e, function() return e.ChildStructStart end)
  e.setChildStructStart = bind(e, function(o) e.ChildStructStart = o end)
  -- getValue(address) reads the element at that address; getValueFromBase
  -- adds its offset to a structure's base, as Cheat Engine's.
  local function valueAt(a)
    local v = e.Vartype
    if v == (vtByte or 0) then return readBytes(a, 1) end
    if v == (vtWord or 1) then return readSmallInteger and readSmallInteger(a) end
    if v == (vtQword or 3) or v == (vtPointer or 12) then return readQword(a) end
    if v == (vtSingle or 4) then return readFloat(a) end
    if v == (vtDouble or 5) then return readDouble(a) end
    if v == (vtString or 6) then return readString(a, e.Bytesize) end
    if v == (vtUnicodeString or 7) then return readString(a, e.Bytesize, true) end
    if v == (vtByteArray or 8) then return readBytes(a, e.Bytesize, true) end
    if v == (vtBinary or 9) then
      local raw = readInteger(a) or 0
      return (raw >> (e.BitStart or 0)) & ((1 << (e.BitSize or 1)) - 1)
    end
    return readInteger(a)
  end
  local function setValueAt(a, value)
    local v = e.Vartype
    if v == (vtByte or 0) then return writeBytes(a, tonumber(value)) end
    if v == (vtWord or 1) then return writeSmallInteger(a, tonumber(value)) end
    if v == (vtQword or 3) or v == (vtPointer or 12) then return writeQword(a, tonumber(value)) end
    if v == (vtSingle or 4) then return writeFloat(a, tonumber(value)) end
    if v == (vtDouble or 5) then return writeDouble(a, tonumber(value)) end
    if v == (vtString or 6) then return writeString(a, tostring(value)) end
    if v == (vtUnicodeString or 7) then return writeString(a, tostring(value), true) end
    if v == (vtByteArray or 8) then return writeBytes(a, value) end
    if v == (vtBinary or 9) then
      local mask = ((1 << (e.BitSize or 1)) - 1) << (e.BitStart or 0)
      local raw = readInteger(a) or 0
      return writeInteger(a, (raw & ~mask) | ((tonumber(value) << (e.BitStart or 0)) & mask))
    end
    return writeInteger(a, tonumber(value))
  end
  e.getValue = bind(e, function(address) return valueAt(address) end)
  e.setValue = bind(e, function(address, value) return setValueAt(address, value) end)
  e.getValueFromBase = bind(e, function(base) return valueAt(base + e.Offset) end)
  e.setValueFromBase = bind(e, function(base, value) return setValueAt(base + e.Offset, value) end)
  return e
end

local function newStructure(name)
  local s = {Name = name or "unnamed structure", Elements = {}}
  local function sorted() table.sort(s.Elements, function(a, b) return a.Offset < b.Offset end) end
  s.getName = bind(s, function() return s.Name end)
  s.setName = bind(s, function(n) s.Name = n end)
  s.getElementCount = bind(s, function() return #s.Elements end)
  s.getSize = bind(s, function()
    local size = 0
    for _, e in ipairs(s.Elements) do size = math.max(size, e.Offset + (e.Bytesize or 0)) end
    return size
  end)
  s.addElement = bind(s, function()
    local e = newElement(s)
    table.insert(s.Elements, e)
    return e
  end)
  s.getElement = bind(s, function(i) sorted(); return s.Elements[i + 1] end)
  s.getElementByOffset = bind(s, function(o)
    for _, e in ipairs(s.Elements) do
      if o >= e.Offset and o < e.Offset + math.max(e.Bytesize or 1, 1) then return e end
    end
  end)
  s.getElementByOffsetExact = bind(s, function(o)
    for _, e in ipairs(s.Elements) do if e.Offset == o then return e end end
  end)
  -- clone(): a new structure with copies of the elements (not in the global list).
  s.clone = bind(s, function()
    local c = newStructure(s.Name)
    for _, e in ipairs(s.Elements) do
      local n = c.addElement()
      for _, k in ipairs({"Offset", "Name", "Vartype", "Bytesize", "ChildStruct", "ChildStructStart", "DisplayMethod",
                          "CustomType", "CustomTypeName", "ChildClassName", "BitStart", "BitSize", "BackgroundColor"}) do
        n[k] = e[k]
      end
    end
    return c
  end)
  s.Internal = false   -- CE: true for a structure Cheat Engine made for itself
  s.beginUpdate = bind(s, function() end)
  s.endUpdate = bind(s, function() sorted() end)
  s.addToGlobalStructureList = bind(s, function()
    for _, g in ipairs(globalStructures) do if g == s then return end end
    table.insert(globalStructures, s)
    structureListChanged()
  end)
  s.removeFromGlobalStructureList = bind(s, function()
    for i, g in ipairs(globalStructures) do
      if g == s then table.remove(globalStructures, i); structureListChanged(); return end
    end
  end)
  -- Fill from memory with the structure dissector's guesses.
  s.autoGuess = bind(s, function(base, offset, size)
    if not dissectStructure then return end
    local fields = dissectStructure(base + (offset or 0), size or 4096)
    if type(fields) ~= "table" then return end
    for _, f in ipairs(fields) do
      local e = s.addElement()
      e.Offset = (offset or 0) + (f.offset or 0)
      e.Name = f.name or ""
      local t = tostring(f.type or ""):lower()
      if t:find("pointer") then e.setVartype(vtPointer or 12)
      elseif t:find("double") then e.setVartype(vtDouble or 5)
      elseif t:find("float") then e.setVartype(vtSingle or 4)
      elseif t:find("8") or t:find("qword") then e.setVartype(vtQword or 3)
      elseif t:find("2") or t:find("word") then e.setVartype(vtWord or 1)
      elseif t:find("byte") then e.setVartype(vtByte or 0)
      else e.setVartype(vtDword or 2) end
    end
    sorted()
  end)
  s.fillFromDotNetAddress = bind(s, function() return false end)
  s.destroy = bind(s, function() s.removeFromGlobalStructureList() end)
  return setmetatable(s, {__index = function(t, k)
    if k == "Count" then return #t.Elements end
    if k == "Size" then return t.getSize() end
    if k == "Element" then return setmetatable({}, {__index = function(_, i) return t.getElement(i) end}) end
  end})
end
function createStructure(name) return newStructure(name) end
function getStructureCount() return #globalStructures end
function getStructure(i)
  if type(i) == "string" then
    for _, g in ipairs(globalStructures) do if g.Name == i then return g end end
    return nil
  end
  return globalStructures[i + 1]
end

-- createStructureForm(address, groupname, structurename): CE's structure
-- dissect window as an object scripts fill (MainStruct, columns with an
-- address each, groups). Wolf CE's own Dissect window does not show it.
local structureForms = {}
local function newColumn(group, address)
  local c = {Focused = false, Owner = group}
  local value = address or 0
  c.focus = bind(c, function()
    for _, f in ipairs(structureForms) do
      for _, g in ipairs(f.Groups) do for _, o in ipairs(g.Columns) do o.Focused = false end end
    end
    c.Focused = true
  end)
  c.getAddress = bind(c, function() return value end)
  c.setAddress = bind(c, function(a) value = a end)
  return setmetatable(c, {
    __index = function(_, k)
      if k == "Address" then return value end
      if k == "AddressText" then return string.format("%X", value) end
    end,
    __newindex = function(t, k, v)
      if k == "Address" then value = v
      elseif k == "AddressText" then
        local a = getAddressSafe and getAddressSafe(v) or tonumber(v, 16)
        value = a or 0
      else rawset(t, k, v) end
    end})
end
local function newGroup(form, name)
  local g = {name = name or ("Group " .. (#form.Groups + 1)), Columns = {}, box = nil}
  g.addColumns = bind(g, function()
    local c = newColumn(g)
    table.insert(g.Columns, c)
    return c
  end)
  return setmetatable(g, {__index = function(t, k)
    if k == "columnCount" then return #t.Columns end
    if k == "columns" then return setmetatable({}, {__index = function(_, i) return t.Columns[i + 1] end}) end
  end})
end
function createStructureForm(address, groupname, structurename)
  local f = {Groups = {}, Visible = false, Caption = "Structure dissect", OnStatusbarUpdate = nil}
  local main
  if structurename then main = getStructure(structurename) or newStructure(structurename) end
  local function allColumns()
    local list = {}
    for _, g in ipairs(f.Groups) do for _, c in ipairs(g.Columns) do list[#list + 1] = c end end
    return list
  end
  local first = newGroup(f, groupname or "Group 1")
  table.insert(f.Groups, first)
  table.insert(first.Columns, newColumn(first, address or 0))
  f.addGroup = bind(f, function()
    local g = newGroup(f)
    table.insert(f.Groups, g)
    return g
  end)
  f.addColumn = bind(f, function()
    local into = f.Groups[1]
    for _, g in ipairs(f.Groups) do
      for _, c in ipairs(g.Columns) do if c.Focused then into = g end end
    end
    return into.addColumns()
  end)
  f.structChange = bind(f, function() end)
  f.getSelectedStructElement = bind(f, function() return nil end)
  f.show = bind(f, function() f.Visible = true end)
  f.hide = bind(f, function() f.Visible = false end)
  f.close = f.hide
  f.destroy = bind(f, function()
    for i, o in ipairs(structureForms) do if o == f then table.remove(structureForms, i) return end end
  end)
  table.insert(structureForms, f)
  return setmetatable(f, {
    __index = function(t, k)
      if k == "MainStruct" then return main end
      if k == "ColumnCount" then return #allColumns() end
      if k == "Column" then return setmetatable({}, {__index = function(_, i) return allColumns()[i + 1] end}) end
      if k == "GroupCount" then return #t.Groups end
      if k == "Group" then return setmetatable({}, {__index = function(_, i) return t.Groups[i + 1] end}) end
    end,
    __newindex = function(t, k, v)
      if k == "MainStruct" then main = v else rawset(t, k, v) end
    end})
end
function enumStructureForms()
  local list = {}
  for i, f in ipairs(structureForms) do list[i] = f end
  return list
end

-- createRegion(): CE's Region, a shape made of rectangles and polygons.
-- Wolf CE keeps the shapes (Rectangles, Polygons) and answers containsPoint.
function createRegion()
  local r = {Rectangles = {}, Polygons = {}}
  r.addRectangle = function(a, x1, y1, x2, y2)
    if a ~= r then x1, y1, x2, y2 = a, x1, y1, x2 end
    table.insert(r.Rectangles, {math.min(x1, x2), math.min(y1, y2), math.max(x1, x2), math.max(y1, y2)})
  end
  r.addPolygon = function(a, points)
    if a ~= r then points = a end
    if type(points) ~= "table" or #points < 3 then error("addPolygon: a table of at least three {x, y} points") end
    local copy = {}
    for i, p in ipairs(points) do copy[i] = {p[1] or p.x, p[2] or p.y} end
    table.insert(r.Polygons, copy)
  end
  r.containsPoint = function(a, x, y)
    if a ~= r then x, y = a, x end
    for _, q in ipairs(r.Rectangles) do
      if x >= q[1] and x < q[3] and y >= q[2] and y < q[4] then return true end
    end
    for _, poly in ipairs(r.Polygons) do
      local inside, j = false, #poly
      for i = 1, #poly do
        local xi, yi, xj, yj = poly[i][1], poly[i][2], poly[j][1], poly[j][2]
        if ((yi > y) ~= (yj > y)) and (x < (xj - xi) * (y - yi) / (yj - yi) + xi) then inside = not inside end
        j = i
      end
      if inside then return true end
    end
    return false
  end
  r.destroy = function() r.Rectangles, r.Polygons = {}, {} end
  return r
end

-- registerBinUtil(config): CE adds a binutils toolset (objdump and as for
-- another processor) to its memory viewer. Wolf CE has its own assembler
-- and disassembler; the toolsets are kept, checked as CE checks them, and
-- listed by getRegisteredBinUtils().
local binUtils = {}
function registerBinUtil(config)
  if type(config) ~= "table" then error("registerBinUtil: a table with Name and Architecture") end
  if type(config.Architecture) ~= "string" or config.Architecture == "" then
    error("registerBinUtil: Architecture is required (objdump -m<architecture>)")
  end
  local entry = {}
  for k, v in pairs(config) do entry[k] = v end
  entry.Name = entry.Name or entry.Architecture
  table.insert(binUtils, entry)
  return #binUtils
end
function getRegisteredBinUtils()
  local list = {}
  for i, b in ipairs(binUtils) do list[i] = b end
  return list
end

-- getCEServerInterface(): the server Wolf CE is connected to (connectToCEServer).
-- connected and path answer from the connection; the file and option
-- requests of CE's own server are not part of Wolf CE's protocol and
-- return nil and why.
function getCEServerInterface()
  local why = "not part of Wolf CE's server protocol"
  local i = {Option = {}}
  i.getOptionList = function() return {} end
  i.getCurrentPath = function() return getCEServerPath and getCEServerPath() or nil end
  for _, name in ipairs({"setCurrentPath", "enumFiles", "createDir", "deleteFile", "getFilePermission", "setFilePermission",
                         "getFile", "getFilePart", "putFile", "getLoadModuleError"}) do
    i[name] = function() return nil, why end
  end
  return setmetatable(i, {__index = function(_, k)
    if k == "connected" then return isConnectedToCEServer and isConnectedToCEServer() or false end
    if k == "path" then return getCEServerPath and getCEServerPath() or "" end
  end})
end

-- getCodeFilter(): CE's code filter form (addresses of code that ran).
-- Wolf CE has no such form: an empty list that answers isInList.
local codeFilter
function getCodeFilter()
  if not codeFilter then
    codeFilter = {Count = 0, Visible = false, Caption = "Code Filter"}
    codeFilter.isInList = function() return false end
    codeFilter.show = function() codeFilter.Visible = true end
    codeFilter.hide = function() codeFilter.Visible = false end
  end
  return codeFilter
end

-- getHotkeyHandlerThread(): the thread CE handles hotkeys on. state: 0 all
-- hotkeys, 1 memory record hotkeys only, 2 all but memory records, 3 none.
-- Wolf CE's GUI reads it through hotkeyHandlerState() before it runs a hotkey.
local hotkeyState = 0
local hotkeyThread
function getHotkeyHandlerThread()
  if not hotkeyThread then
    hotkeyThread = setmetatable({Name = "HotkeyHandlerThread"}, {
      __index = function(_, k) if k == "state" or k == "State" then return hotkeyState end end,
      __newindex = function(t, k, v)
        if k == "state" or k == "State" then
          v = math.tointeger(v)
          if not v or v < 0 or v > 3 then error("state is 0, 1, 2 or 3") end
          hotkeyState = v
        else rawset(t, k, v) end
      end})
  end
  return hotkeyThread
end
function hotkeyHandlerState() return hotkeyState end

-- resetLuaState(): in CE a new Lua state for what runs next (the old one is
-- not freed). Wolf CE keeps one state: the globals a table or script added
-- since Wolf CE started are removed and the ones it replaced come back, so
-- what runs next sees a fresh state. Returns how many globals were reset.
local startGlobals
function __wolfce_markLuaStateStart()
  startGlobals = {}
  for k, v in pairs(_G) do startGlobals[k] = v end
end
function resetLuaState()
  if not startGlobals then return 0 end
  local changed = {}
  for k, v in pairs(_G) do if startGlobals[k] ~= v then changed[#changed + 1] = k end end
  for k in pairs(startGlobals) do if rawget(_G, k) == nil then changed[#changed + 1] = k end end
  for _, k in ipairs(changed) do rawset(_G, k, startGlobals[k]) end
  collectgarbage()
  return #changed
end

-- Hooks that structure and disassembler extensions register (UE tools,
-- .NET dissectors). They are kept so those scripts load; the native
-- structure dissector does not call them.
local hooks, nextHook = {}, 1
local function hookPair(kind)
  _G["register" .. kind] = function(f) local id = nextHook; nextHook = nextHook + 1; hooks[id] = {kind, f}; return id end
  _G["unregister" .. kind] = function(id) hooks[id] = nil end
end
for _, k in ipairs({"StructureDissectOverride", "StructureDissectOverride2", "StructureNameLookup",
                    "StructureAndElementListCallback"}) do hookPair(k) end

-- Debugger context: debug_getContext copies the stopped thread's registers
-- into globals (RAX, RIP, EAX, ...); debug_setContext writes changed ones back.
local lastContext = {}
local function lower32(v) return v & 0xFFFFFFFF end
function debug_getCurrentContextTable() return debug_getRegisters and debug_getRegisters() end
function debug_getContext()
  local regs = debug_getRegisters and debug_getRegisters()
  if not regs then return false end
  lastContext = {}
  for name, value in pairs(regs) do
    _G[name] = value
    lastContext[name] = value
    if name:sub(1, 1) == "R" and #name == 3 and not name:match("%d") then
      local short = "E" .. name:sub(2)
      _G[short] = lower32(value)
      lastContext[short] = lower32(value)
    end
  end
  return true
end
function debug_setContext()
  if not debug_setRegister then return false end
  local ok = true
  for name, old in pairs(lastContext) do
    local now = _G[name]
    if type(now) == "number" and now ~= old then ok = debug_setRegister(name, now) and ok end
  end
  return ok
end
function debug_isStepping() return false end
function debug_canBreak() return debug_isDebugging ~= nil and debug_isDebugging() == true end
function debug_updateGUI() end

-- CE's Stringlist object: createStringlist() returns one, with Text, Count,
-- sl[i], add, insert, indexOf, Sorted and the rest. The older stringlist_*
-- functions and object_destroy take it as well as the numbers they took before.
do
  local lists = setmetatable({}, {__mode = "k"})
  local Stringlist = {}
  local function state(self) return lists[self] end
  local function key(s, text) return s.CaseSensitive and text or tostring(text):lower() end
  local function find(s, text)
    local wanted = key(s, text)
    for i, v in ipairs(s.items) do if key(s, v) == wanted then return i - 1 end end
    return -1
  end
  local function sort(s)
    local order = {}
    for i = 1, #s.items do order[i] = i end
    table.sort(order, function(a, b)
      local x, y = key(s, s.items[a]), key(s, s.items[b])
      if x == y then return a < b end
      return x < y
    end)
    local items, data = {}, {}
    for i, from in ipairs(order) do items[i], data[i] = s.items[from], s.data[from] end
    s.items, s.data = items, data
  end
  local function checkIndex(s, i)
    i = math.tointeger(i)
    if not i or i < 0 or i >= #s.items then error("List index (" .. tostring(i) .. ") out of bounds", 3) end
    return i + 1
  end
  local function lines(text)
    local out = {}
    text = tostring(text or ""):gsub("\r\n", "\n"):gsub("\r", "\n")
    if text == "" then return out end
    if text:sub(-1) ~= "\n" then text = text .. "\n" end
    for line in text:gmatch("(.-)\n") do out[#out + 1] = line end
    return out
  end
  function Stringlist.add(self, text, data)
    local s = state(self)
    text = tostring(text)
    if s.Sorted then
      local at = find(s, text)
      if at >= 0 and s.Duplicates == "dupIgnore" then return at end
      if at >= 0 and s.Duplicates == "dupError" then error("String list does not allow duplicates", 2) end
      local pos = #s.items + 1
      for i, v in ipairs(s.items) do if key(s, text) < key(s, v) then pos = i break end end
      table.insert(s.items, pos, text)
      table.insert(s.data, pos, data or 0)
      return pos - 1
    end
    s.items[#s.items + 1] = text
    s.data[#s.items] = data or 0
    return #s.items - 1
  end
  function Stringlist.addText(self, text) for _, l in ipairs(lines(text)) do Stringlist.add(self, l) end end
  function Stringlist.clear(self) local s = state(self); s.items, s.data = {}, {} end
  function Stringlist.delete(self, i)
    local s = state(self); local at = checkIndex(s, i)
    table.remove(s.items, at); table.remove(s.data, at)
  end
  function Stringlist.remove(self, text)
    local s = state(self); local at = find(s, text)
    if at >= 0 then Stringlist.delete(self, at) end
  end
  function Stringlist.insert(self, i, text)
    local s = state(self)
    i = math.tointeger(i)
    if not i or i < 0 or i > #s.items then error("List index (" .. tostring(i) .. ") out of bounds", 2) end
    table.insert(s.items, i + 1, tostring(text)); table.insert(s.data, i + 1, 0)
  end
  function Stringlist.insertText(self, i, text)
    for n, l in ipairs(lines(text)) do Stringlist.insert(self, i + n - 1, l) end
  end
  function Stringlist.indexOf(self, text) return find(state(self), text) end
  function Stringlist.getCount(self) return #state(self).items end
  function Stringlist.getText(self)
    local s = state(self)
    if #s.items == 0 then return "" end
    return table.concat(s.items, s.LineBreak) .. s.LineBreak
  end
  function Stringlist.setText(self, text)
    local s = state(self); s.items, s.data = lines(text), {}
    for i = 1, #s.items do s.data[i] = 0 end
    if s.Sorted then sort(s) end
  end
  function Stringlist.getString(self, i) local s = state(self); return s.items[checkIndex(s, i)] end
  function Stringlist.setString(self, i, text) local s = state(self); s.items[checkIndex(s, i)] = tostring(text) end
  function Stringlist.getData(self, i) local s = state(self); return s.data[checkIndex(s, i)] end
  function Stringlist.setData(self, i, v) local s = state(self); s.data[checkIndex(s, i)] = math.tointeger(v) or 0 end
  function Stringlist.loadFromFile(self, path)
    if not readFile then error("loadFromFile: reading files is not available here", 2) end
    Stringlist.setText(self, readFile(path))
  end
  function Stringlist.saveToFile(self, path)
    if not writeFile then error("saveToFile: writing files is not available here", 2) end
    return writeFile(path, Stringlist.getText(self))
  end
  function Stringlist.sort(self) sort(state(self)) end
  function Stringlist.beginUpdate() end
  function Stringlist.endUpdate() end
  function Stringlist.assign(self, other)
    local s = state(self); s.items, s.data = {}, {}
    local n = other.Count or (other.getCount and other.getCount()) or 0
    for i = 0, n - 1 do Stringlist.add(self, other[i]) end
  end
  function Stringlist.getSorted(self) return state(self).Sorted end
  function Stringlist.setSorted(self, v) local s = state(self); s.Sorted = v and true or false; if s.Sorted then sort(s) end end
  function Stringlist.getDuplicates(self) return state(self).Duplicates end
  function Stringlist.setDuplicates(self, v) state(self).Duplicates = tostring(v) end
  function Stringlist.getCaseSensitive(self) return state(self).CaseSensitive end
  function Stringlist.setCaseSensitive(self, v) state(self).CaseSensitive = v and true or false end
  function Stringlist.destroy(self) Stringlist.clear(self); state(self).destroyed = true end
  function Stringlist.getClassName() return "TStringList" end

  local properties = {
    Count = Stringlist.getCount, Text = Stringlist.getText, ClassName = Stringlist.getClassName,
    Sorted = Stringlist.getSorted, Duplicates = Stringlist.getDuplicates,
    CaseSensitive = Stringlist.getCaseSensitive,
    LineBreak = function(self) return state(self).LineBreak end,
  }
  local setters = {
    Text = Stringlist.setText, Sorted = Stringlist.setSorted, Duplicates = Stringlist.setDuplicates,
    CaseSensitive = Stringlist.setCaseSensitive,
    LineBreak = function(self, v) state(self).LineBreak = tostring(v) end,
  }
  local function indexer(self, getter, setter)
    return setmetatable({}, {
      __index = function(_, i) return getter(self, i) end,
      __newindex = function(_, i, v) setter(self, i, v) end,
    })
  end
  local meta = {}
  meta.__index = function(self, k)
    if type(k) == "number" then return Stringlist.getString(self, k) end
    if k == "String" or k == "Strings" then return indexer(self, Stringlist.getString, Stringlist.setString) end
    if k == "Data" then return indexer(self, Stringlist.getData, Stringlist.setData) end
    local p = properties[k]
    if p then return p(self) end
    local f = Stringlist[k]
    if f then return bind(self, function(...) return f(self, ...) end) end
    return nil
  end
  meta.__newindex = function(self, k, v)
    if type(k) == "number" then return Stringlist.setString(self, k, v) end
    local set = setters[k]
    if not set then error("Stringlist has no property '" .. tostring(k) .. "'", 2) end
    set(self, v)
  end
  meta.__len = function(self) return #state(self).items end
  meta.__tostring = function() return "Stringlist" end
  meta.__name = "Stringlist"

  function createStringlist()
    local self = setmetatable({}, meta)
    lists[self] = {items = {}, data = {}, LineBreak = "\n", Sorted = false, Duplicates = "dupAccept",
                   CaseSensitive = false}
    return self
  end

  local function isList(x) return type(x) == "table" and lists[x] ~= nil end
  local function wrap(name, f)
    local native = _G[name]
    _G[name] = function(sl, ...)
      if isList(sl) then return f(sl, ...) end
      if native then return native(sl, ...) end
    end
  end
  wrap("stringlist_add", Stringlist.add)
  wrap("stringlist_getCount", Stringlist.getCount)
  wrap("stringlist_getString", Stringlist.getString)
  wrap("stringlist_setString", Stringlist.setString)
  wrap("stringlist_remove", Stringlist.delete)
  wrap("stringlist_clear", Stringlist.clear)
  wrap("object_destroy", Stringlist.destroy)
end

-- addSnapshotAsComment(script, address [, radius]): CE's comment block of
-- the code around an injection point, appended to a Strings object (an AA
-- script's lines): `radius` instructions before and after it.
function addSnapshotAsComment(script, address, radius)
  radius = radius or 10
  if type(address) == "string" then address = getAddress(address) end
  local function line(a)
    local size = getInstructionSize(a)
    if not size or size <= 0 then return nil, 0 end
    local _, hexBytes, text = splitDisassembledString(disassemble(a))
    return string.format("%s: %-20s - %s", getNameFromAddress(a), hexBytes, tostring(text)), size
  end
  local first = address
  for _ = 1, radius do
    local previous = getPreviousOpcode(first)
    if not previous or previous >= first or first - previous > 15 then break end
    first = previous
  end
  local lines = {"{", "// ORIGINAL CODE - INJECTION POINT: " .. getNameFromAddress(address), ""}
  local a = first
  while a < address do
    local text, size = line(a)
    if not text then break end
    lines[#lines + 1] = text
    a = a + size
  end
  lines[#lines + 1] = "// ---------- INJECTING HERE ----------"
  local text, size = line(address)
  lines[#lines + 1] = text or getNameFromAddress(address) .. ": ??"
  lines[#lines + 1] = "// ---------- DONE INJECTING  ----------"
  a = address + math.max(size or 0, 1)
  for _ = 1, radius do
    local after, n = line(a)
    if not after then break end
    lines[#lines + 1] = after
    a = a + n
  end
  lines[#lines + 1] = "}"
  for _, l in ipairs(lines) do script.add(l) end
end

-- Wolf CE shows no donation banner, so CE's banner calls do nothing (a
-- trainer that calls them still runs).
function supportCheatEngine() end
function fuckCheatEngine() end
-- Hotkeys here are events from the desktop, not polled: nothing to set.
function setGlobalKeyPollInterval(interval) end
-- encodeFunction always writes the one format decodeFunction reads.
function encodeFunctionCompatibilityMode(state) end

-- RemoteExecutor (CE 7.5+): a call prepared once as a stub
-- (createExecuteCodeExStub, createExecuteMethodStub) and run with
-- executor.executeStub(stub, {parameters}, timeout). Each call goes through
-- executeCodeEx or executeMethod, which use one of the game's own threads, so
-- no executor thread is left waiting in the game. A parameter type is a type
-- number (0 integer or pointer, 1 float, 2 double, 3 ASCII string, 4 wide
-- string) or {type=5, size=n, isOutputOnly=, isInputOnly=}: a buffer of n
-- bytes allocated in the game for the call, filled from a byte table or a
-- string (unless isOutputOnly) and read back after it (unless isInputOnly).
local function newStub(isMethod, callmethod, address, register, types)
  address = getAddressSafe(address)
  local stub = {CallMethod = callmethod or 0, Address = address,
                IsMethod = isMethod, ClassRegister = register or 1, Parameters = types}
  if type(stub.Address) ~= "number" then error("ExecuteCodeExStub: unknown address " .. tostring(address)) end
  for i, t in ipairs(types) do
    local kind = type(t) == "table" and t.type or t
    if type(kind) ~= "number" or kind < 0 or kind > 5 then error("ExecuteCodeExStub: parameter " .. i .. " has an unknown type") end
    if kind == 5 and (type(t) ~= "table" or type(t.size) ~= "number" or t.size <= 0) then
      error("ExecuteCodeExStub: buffer parameter " .. i .. " needs a size")
    end
  end
  stub.destroy = function() end
  return stub
end

function createExecuteCodeExStub(callmethod, address, ...)
  return newStub(false, callmethod, address, nil, {...})
end

function createExecuteMethodStub(callmethod, address, classregisternr, ...)
  return newStub(true, callmethod, address, classregisternr, {...})
end

function createRemoteExecutor()
  local executor = {}
  local function execute(stub, parameters, timeout)
    if type(stub) ~= "table" or stub.Parameters == nil then error("executeStub: not an ExecuteCodeExStub") end
    parameters = parameters or {}
    local args, buffers = {}, {}
    local first = 1
    if stub.IsMethod then first = 2 end
    for i, t in ipairs(stub.Parameters) do
      local value = parameters[i + first - 1]
      local kind = type(t) == "table" and t.type or t
      if kind == 5 then
        local memory, why = allocateMemory(t.size)
        if not memory or memory == 0 then error("executeStub: cannot allocate a buffer in the game: " .. tostring(why)) end
        if not t.isOutputOnly and value ~= nil then
          local bytes = value
          if type(value) == "string" then bytes = {string.byte(value, 1, math.min(#value, t.size))} end
          writeBytes(memory, bytes)
        end
        buffers[#buffers + 1] = {address = memory, size = t.size, out = not t.isInputOnly}
        args[#args + 1] = {type = 0, value = memory}
      else
        args[#args + 1] = {type = kind, value = value}
      end
    end
    local ok, result
    if stub.IsMethod then
      ok, result = pcall(executeMethod, stub.CallMethod, timeout or -1, stub.Address,
                         {regnr = stub.ClassRegister, classinstance = parameters[1]}, table.unpack(args))
    else
      ok, result = pcall(executeCodeEx, stub.CallMethod, timeout or -1, stub.Address, table.unpack(args))
    end
    local outputs = {}
    for _, b in ipairs(buffers) do
      if b.out and ok then outputs[#outputs + 1] = readBytes(b.address, b.size, true) end
      deAlloc(b.address)
    end
    if not ok then error(result, 0) end
    return result, outputs
  end
  executor.executeStub = bind(executor, execute)
  executor.destroy = function() end
  return executor
end

-- getSelectedStructElement(): CE's structure window's selected element and
-- its path. Wolf CE's structure dissector does not share its selection with
-- Lua, so there is none (nil, and an empty path).
function getSelectedStructElement()
  return nil, {}
end
)lua";

} // namespace

void runTier3Prelude(lua_State* L) {
    if (luaL_loadbuffer(L, kTier3, std::char_traits<char>::length(kTier3), "=tier3") != LUA_OK ||
        lua_pcall(L, 0, 0, 0) != LUA_OK) {
        std::fprintf(stderr, "[cecore] Lua tier 3 prelude: %s\n", lua_tostring(L, -1));
        lua_pop(L, 1);
    }
}

} // namespace ce::lua_detail

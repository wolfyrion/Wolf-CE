// Cheat Engine's SQL objects (createSQLite3Connection, createSQLTransaction,
// createSQLQuery) over the system's SQLite library, loaded when a script first
// uses them (no build dependency). The C side runs statements; the objects
// (connection, transaction, a buffered query with params and fields) are Lua.
//
// Safety: without WOLFCE_LUA_ALLOW_UNSAFE=1 a database file opens read-only
// (":memory:" databases stay writable) and ATTACH is off, so a table cannot
// write files through SQL. setSQLiteLibraryName loads code, so a path or a
// name other than libsqlite3 needs the opt-in too. Results are capped.

#include "scripting/lua_bindings_internal.hpp"
#include "scripting/lua_safe.hpp"

extern "C" {
#include <lua.h>
#include <lauxlib.h>
}

#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <string>

namespace ce::lua_detail {

namespace {

// The parts of the SQLite C API used here (stable since SQLite 3.7).
struct sqlite3;
struct sqlite3_stmt;
constexpr int kOk = 0, kRow = 100, kDone = 101;
constexpr int kInteger = 1, kFloat = 2, kText = 3, kBlob = 4, kNull = 5;
constexpr int kOpenReadOnly = 0x1, kOpenReadWrite = 0x2, kOpenCreate = 0x4, kOpenUri = 0x40;
constexpr int kLimitAttached = 7;
constexpr size_t kMaxRows = 200000, kMaxResultBytes = size_t(256) << 20;

struct Api {
    void* library = nullptr;
    int (*open_v2)(const char*, sqlite3**, int, const char*) = nullptr;
    int (*close_v2)(sqlite3*) = nullptr;
    int (*prepare_v2)(sqlite3*, const char*, int, sqlite3_stmt**, const char**) = nullptr;
    int (*step)(sqlite3_stmt*) = nullptr;
    int (*finalize)(sqlite3_stmt*) = nullptr;
    int (*column_count)(sqlite3_stmt*) = nullptr;
    const char* (*column_name)(sqlite3_stmt*, int) = nullptr;
    int (*column_type)(sqlite3_stmt*, int) = nullptr;
    long long (*column_int64)(sqlite3_stmt*, int) = nullptr;
    double (*column_double)(sqlite3_stmt*, int) = nullptr;
    const unsigned char* (*column_text)(sqlite3_stmt*, int) = nullptr;
    const void* (*column_blob)(sqlite3_stmt*, int) = nullptr;
    int (*column_bytes)(sqlite3_stmt*, int) = nullptr;
    int (*bind_parameter_index)(sqlite3_stmt*, const char*) = nullptr;
    int (*bind_parameter_count)(sqlite3_stmt*) = nullptr;
    int (*bind_int64)(sqlite3_stmt*, int, long long) = nullptr;
    int (*bind_double)(sqlite3_stmt*, int, double) = nullptr;
    int (*bind_text)(sqlite3_stmt*, int, const char*, int, void (*)(void*)) = nullptr;
    int (*bind_null)(sqlite3_stmt*, int) = nullptr;
    int (*changes)(sqlite3*) = nullptr;
    long long (*last_insert_rowid)(sqlite3*) = nullptr;
    const char* (*errmsg)(sqlite3*) = nullptr;
    int (*limit)(sqlite3*, int, int) = nullptr;
    int (*busy_timeout)(sqlite3*, int) = nullptr;
};

std::mutex g_mutex;
Api g_api;
std::string g_libraryName = "libsqlite3.so.0";
std::string g_loadError;

template <typename F>
bool bind(F& field, const char* name) {
    field = reinterpret_cast<F>(::dlsym(g_api.library, name));
    return field != nullptr;
}

// The library, loaded on first use; nullptr and g_loadError when it cannot be.
Api* api() {
    std::lock_guard lock(g_mutex);
    if (g_api.library) return &g_api;
    void* library = ::dlopen(g_libraryName.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!library && g_libraryName == "libsqlite3.so.0") library = ::dlopen("libsqlite3.so", RTLD_NOW | RTLD_LOCAL);
    if (!library) { g_loadError = "cannot load SQLite (" + g_libraryName + "): install libsqlite3"; return nullptr; }
    g_api.library = library;
    const bool ok = bind(g_api.open_v2, "sqlite3_open_v2") && bind(g_api.close_v2, "sqlite3_close_v2") &&
        bind(g_api.prepare_v2, "sqlite3_prepare_v2") && bind(g_api.step, "sqlite3_step") &&
        bind(g_api.finalize, "sqlite3_finalize") && bind(g_api.column_count, "sqlite3_column_count") &&
        bind(g_api.column_name, "sqlite3_column_name") && bind(g_api.column_type, "sqlite3_column_type") &&
        bind(g_api.column_int64, "sqlite3_column_int64") && bind(g_api.column_double, "sqlite3_column_double") &&
        bind(g_api.column_text, "sqlite3_column_text") && bind(g_api.column_blob, "sqlite3_column_blob") &&
        bind(g_api.column_bytes, "sqlite3_column_bytes") &&
        bind(g_api.bind_parameter_index, "sqlite3_bind_parameter_index") &&
        bind(g_api.bind_parameter_count, "sqlite3_bind_parameter_count") &&
        bind(g_api.bind_int64, "sqlite3_bind_int64") && bind(g_api.bind_double, "sqlite3_bind_double") &&
        bind(g_api.bind_text, "sqlite3_bind_text") && bind(g_api.bind_null, "sqlite3_bind_null") &&
        bind(g_api.changes, "sqlite3_changes") && bind(g_api.last_insert_rowid, "sqlite3_last_insert_rowid") &&
        bind(g_api.errmsg, "sqlite3_errmsg") && bind(g_api.limit, "sqlite3_limit") &&
        bind(g_api.busy_timeout, "sqlite3_busy_timeout");
    if (!ok) {
        ::dlclose(library);
        g_api = Api{};
        g_loadError = g_libraryName + " is not an SQLite library";
        return nullptr;
    }
    return &g_api;
}

constexpr const char* kDbMeta = "wolfce.sqlite";

struct Db { sqlite3* handle = nullptr; };

Db* checkDb(lua_State* L, int index) {
    auto* db = static_cast<Db*>(luaL_checkudata(L, index, kDbMeta));
    if (!db->handle) luaL_error(L, "the database is closed");
    return db;
}

int dbGc(lua_State* L) {
    auto* db = static_cast<Db*>(luaL_checkudata(L, 1, kDbMeta));
    if (db->handle && g_api.close_v2) g_api.close_v2(db->handle);
    db->handle = nullptr;
    return 0;
}

// wolfceSqlOpen(path) -> database, or nil and why
int l_open(lua_State* L) {
    const char* path = luaL_checkstring(L, 1);
    auto* a = api();
    if (!a) { lua_pushnil(L); lua_pushstring(L, g_loadError.c_str()); return 2; }
    const bool memory = std::strcmp(path, ":memory:") == 0 || *path == '\0';
    const bool unsafe = luaUnsafeAllowed(L);
    if (!memory) {
        if (std::strncmp(path, "file:", 5) == 0) { lua_pushnil(L); lua_pushstring(L, "give a file path, not a file: URI"); return 2; }
        checkLuaFileRead(L, path);
    }
    const int flags = memory || unsafe ? kOpenReadWrite | kOpenCreate : kOpenReadOnly;
    sqlite3* handle = nullptr;
    if (a->open_v2(memory ? ":memory:" : path, &handle, flags, nullptr) != kOk) {
        lua_pushnil(L);
        lua_pushstring(L, handle ? a->errmsg(handle) : "cannot open the database");
        if (handle) a->close_v2(handle);
        if (!memory && !unsafe) {
            lua_pushfstring(L, "%s (without WOLFCE_LUA_ALLOW_UNSAFE=1 a database file opens read-only and must exist)",
                            lua_tostring(L, -1));
            lua_remove(L, -2);
        }
        return 2;
    }
    if (!unsafe) a->limit(handle, kLimitAttached, 0);   // ATTACH could create a file
    a->busy_timeout(handle, 2000);
    auto* db = static_cast<Db*>(lua_newuserdata(L, sizeof(Db)));
    db->handle = handle;
    luaL_setmetatable(L, kDbMeta);
    return 1;
}

int l_close(lua_State* L) { return dbGc(L); }

bool bindParams(lua_State* L, Api* a, sqlite3_stmt* statement, int paramsIndex) {
    if (!lua_istable(L, paramsIndex)) return true;
    const int count = a->bind_parameter_count(statement);
    for (int i = 1; i <= count; ++i) {
        a->bind_null(statement, i);
    }
    lua_pushnil(L);
    while (lua_next(L, paramsIndex) != 0) {
        int index = 0;
        if (lua_type(L, -2) == LUA_TNUMBER) index = static_cast<int>(lua_tointeger(L, -2));
        else if (lua_type(L, -2) == LUA_TSTRING) {
            const std::string name = lua_tostring(L, -2);
            for (const char* prefix : {":", "@", "$", "?"}) {
                index = a->bind_parameter_index(statement, (prefix + name).c_str());
                if (index) break;
            }
        }
        if (index > 0 && index <= count) {
            switch (lua_type(L, -1)) {
            case LUA_TNUMBER:
                if (lua_isinteger(L, -1)) a->bind_int64(statement, index, lua_tointeger(L, -1));
                else a->bind_double(statement, index, lua_tonumber(L, -1));
                break;
            case LUA_TBOOLEAN: a->bind_int64(statement, index, lua_toboolean(L, -1)); break;
            case LUA_TSTRING: {
                size_t size = 0;
                const char* text = lua_tolstring(L, -1, &size);
                a->bind_text(statement, index, text, static_cast<int>(size), reinterpret_cast<void (*)(void*)>(-1));
                break;
            }
            default: break;   // nil (and others): NULL
            }
        }
        lua_pop(L, 1);
    }
    return true;
}

// wolfceSqlExec(db, sql[, params]) -> {columns = {...}, rows = {{...}, ...},
// changes = n, lastInsertId = n}, or nil and the error. Every statement in
// sql runs; the result rows are the last statement's that returned columns.
int l_exec(lua_State* L) {
    Db* db = checkDb(L, 1);
    size_t sqlSize = 0;
    const char* sql = luaL_checklstring(L, 2, &sqlSize);
    const char* end = sql + sqlSize;
    Api* a = &g_api;
    lua_newtable(L);                 // the result
    const int result = lua_gettop(L);
    size_t bytes = 0;
    bool haveRows = false;
    while (sql < end) {
        sqlite3_stmt* statement = nullptr;
        const char* tail = nullptr;
        if (a->prepare_v2(db->handle, sql, static_cast<int>(end - sql), &statement, &tail) != kOk) {
            lua_pushnil(L);
            lua_pushstring(L, a->errmsg(db->handle));
            return 2;
        }
        sql = tail ? tail : end;
        if (!statement) continue;    // white space or a comment
        bindParams(L, a, statement, 3);
        const int columns = a->column_count(statement);
        if (columns > 0) {
            haveRows = true;
            lua_createtable(L, columns, 0);
            for (int c = 0; c < columns; ++c) {
                const char* name = a->column_name(statement, c);
                lua_pushstring(L, name ? name : "");
                lua_rawseti(L, -2, c + 1);
            }
            lua_setfield(L, result, "columns");
            lua_newtable(L);
            lua_setfield(L, result, "rows");
        }
        lua_getfield(L, result, "rows");
        const int rows = lua_gettop(L);
        int status = 0;
        size_t count = 0;
        while ((status = a->step(statement)) == kRow) {
            if (++count > kMaxRows || bytes > kMaxResultBytes) {
                a->finalize(statement);
                lua_pushnil(L);
                lua_pushstring(L, "the result is too large (at most 200000 rows and 256 MiB)");
                return 2;
            }
            lua_createtable(L, columns, 0);
            for (int c = 0; c < columns; ++c) {
                switch (a->column_type(statement, c)) {
                case kInteger: lua_pushinteger(L, a->column_int64(statement, c)); bytes += 8; break;
                case kFloat: lua_pushnumber(L, a->column_double(statement, c)); bytes += 8; break;
                case kText: case kBlob: {
                    const void* data = a->column_type(statement, c) == kText
                        ? static_cast<const void*>(a->column_text(statement, c)) : a->column_blob(statement, c);
                    const int size = a->column_bytes(statement, c);
                    lua_pushlstring(L, static_cast<const char*>(data), data ? static_cast<size_t>(size) : 0);
                    bytes += static_cast<size_t>(size);
                    break;
                }
                // nil cannot sit in a sequence: NULL is a sentinel the Lua side knows
                case kNull: default: lua_getfield(L, LUA_REGISTRYINDEX, "wolfce_sql_null"); break;
                }
                lua_rawseti(L, -2, c + 1);
            }
            lua_rawseti(L, rows, static_cast<lua_Integer>(count));
        }
        lua_pop(L, 1);   // rows
        a->finalize(statement);
        if (status != kDone) {
            lua_pushnil(L);
            lua_pushstring(L, a->errmsg(db->handle));
            return 2;
        }
    }
    if (!haveRows) {
        lua_newtable(L);
        lua_setfield(L, result, "columns");
        lua_newtable(L);
        lua_setfield(L, result, "rows");
    }
    lua_pushinteger(L, a->changes(db->handle));
    lua_setfield(L, result, "changes");
    lua_pushinteger(L, a->last_insert_rowid(db->handle));
    lua_setfield(L, result, "lastInsertId");
    lua_pushvalue(L, result);
    return 1;
}

// setSQLiteLibraryName(name): which library to load. Loading a library runs
// its code, so only a plain libsqlite3 name is allowed without the opt-in.
int l_setLibraryName(lua_State* L) {
    const std::string name = luaL_checkstring(L, 1);
    const bool plain = name.rfind("libsqlite3", 0) == 0 && name.find('/') == std::string::npos;
    if (!plain && !luaUnsafeAllowed(L))
        return luaL_error(L, "setSQLiteLibraryName: loading '%s' would run its code inside Wolf CE. Only a libsqlite3 "
                             "name is allowed unless WOLFCE_LUA_ALLOW_UNSAFE=1 is set (see SECURITY.md).", name.c_str());
    std::lock_guard lock(g_mutex);
    if (!g_api.library) g_libraryName = name;
    lua_pushboolean(L, g_api.library == nullptr);   // false: already loaded, the name is kept
    return 1;
}

const char* kSqlLua = R"lua(
local open, exec, close, NULL = wolfceSqlOpen, wolfceSqlExec, wolfceSqlClose, wolfceSqlNull
wolfceSqlOpen, wolfceSqlExec, wolfceSqlClose, wolfceSqlNull = nil, nil, nil, nil
local function value(v) if v == NULL then return nil end return v end
local function object(fields, methods)
  return setmetatable({}, {
    __index = function(t, k)
      local getter = fields['get' .. k]
      if getter then return getter() end
      return methods[k]
    end,
    __newindex = function(t, k, v)
      local setter = fields['set' .. k]
      if setter then setter(v) else rawset(t, k, v) end
    end})
end
local function typed(get, set)
  return {
    getValue = get, setValue = set,
    getAsString = function() local v = get(); return v == nil and '' or tostring(v) end,
    setAsString = set, setText = set, getText = function() local v = get(); return v == nil and '' or tostring(v) end,
    getAsInteger = function() return math.tointeger(tonumber(get()) or 0) or math.floor(tonumber(get()) or 0) end,
    setAsInteger = set,
    getAsNumber = function() return tonumber(get()) or 0 end, setAsNumber = set,
    getAsBoolean = function() local v = get(); return v ~= nil and v ~= 0 and v ~= '0' and v ~= false end,
    setAsBoolean = function(b) set(b and 1 or 0) end,
    getIsNull = function() return get() == nil end,
  }
end

-- A string list for Params (createStringList comes with the stream bindings).
local function stringList()
  if createStringList then return createStringList() end
  return {}
end

function createSQLite3Connection(owner)
  local db, state = nil, {name = '', transaction = nil}
  local self
  local function connected() return db ~= nil end
  -- The connection's events: BeforeConnect, AfterConnect, BeforeDisconnect
  -- and AfterDisconnect, each function(sender) or nil.
  local function fire(name) local f = rawget(self, name); if type(f) == 'function' then f(self) end end
  local function connect(on)
    if on and not db then
      fire('BeforeConnect')
      local d, why = open(state.name)
      if not d then error('SQLite3Connection: ' .. tostring(why), 3) end
      db = d
      fire('AfterConnect')
    elseif not on and db then
      fire('BeforeDisconnect')
      close(db); db = nil
      fire('AfterDisconnect')
    end
  end
  local function run(sql, params)
    if not db then connect(true) end
    local r, why = exec(db, sql, params)
    if not r then error('SQLite3Connection: ' .. tostring(why), 3) end
    return r
  end
  local methods = {
    open = function() connect(true) end,
    close = function() connect(false) end,
    executeDirect = function(_, sql) run(sql) end,
    getTableNames = function()
      local r = run("select name from sqlite_master where type='table' order by name")
      local names = {}
      for i, row in ipairs(r.rows) do names[i] = row[1] end
      return names
    end,
    createDB = function() connect(true) end,
    dropDB = function()
      connect(false)
      if not os.remove then error('SQLite3Connection.dropDB deletes a file; it needs WOLFCE_LUA_ALLOW_UNSAFE=1', 2) end
      os.remove(state.name)
    end,
    getInsertID = function() return run('select last_insert_rowid()').rows[1][1] end,
    startTransaction = function() run('begin') end,
    endTransaction = function() run('commit') end,
    destroy = function() connect(false) end,
    wolfceRun = function(_, sql, params) return run(sql, params) end,
  }
  methods.Destroy = methods.destroy
  self = object({
    getConnected = connected, setConnected = connect,
    getDatabaseName = function() return state.name end,
    setDatabaseName = function(v) if db then connect(false) end state.name = tostring(v or '') end,
    getTransaction = function() return state.transaction end,
    setTransaction = function(t) state.transaction = t; if t then rawset(t, 'wolfceConnection', self) end end,
    getTransactionCount = function() return state.transaction and 1 or 0 end,
  }, methods)
  self.LoginPrompt, self.KeepConnection = false, true
  -- Kept as set: SQLite opens a file and asks for no login or host.
  self.UserName, self.Password, self.HostName, self.CharSet, self.Options = '', '', '', '', ''
  self.Params = stringList()
  return self
end

function createSQLTransaction(owner)
  local state = {connection = nil, active = false}
  local self
  local function conn()
    local c = state.connection or rawget(self, 'wolfceConnection')
    if not c then error('SQLTransaction: set SQLConnection (or the connection\'s Transaction) first', 3) end
    return c
  end
  local function start() if not state.active then conn():wolfceRun('begin'); state.active = true end end
  local function finish(sql) if state.active then conn():wolfceRun(sql); state.active = false end end
  local methods = {
    startTransaction = start,
    commit = function() finish('commit') end,
    commitRetaining = function() finish('commit'); start() end,
    rollback = function() finish('rollback') end,
    rollbackRetaining = function() finish('rollback'); start() end,
    endTransaction = function() finish('commit') end,
    closeDataSets = function() end,
    destroy = function() end,
  }
  methods.Destroy = methods.destroy
  self = object({
    getActive = function() return state.active end,
    setActive = function(v) if v then start() else finish('commit') end end,
    getSQLConnection = function() return state.connection end, setSQLConnection = function(c) state.connection = c end,
    getDataBase = function() return state.connection end, setDataBase = function(c) state.connection = c end,
  }, methods)
  self.Action, self.Options = 'caCommit', ''
  self.Params = stringList()
  return self
end

function createSQLQuery(owner)
  local state = {connection = nil, transaction = nil, sql = '', params = {}, paramNames = {},
                 columns = {}, rows = {}, pos = 0, active = false, affected = 0}
  local self
  local function conn()
    local c = state.connection or (state.transaction and (state.transaction.SQLConnection or rawget(state.transaction, 'wolfceConnection')))
    if not c then error('SQLQuery: set SQLConnection (or Database) first', 3) end
    return c
  end
  local function setSQL(v)
    if type(v) == 'table' or type(v) == 'userdata' then v = v.Text end
    state.sql = tostring(v or '')
    state.paramNames = {}
    for name in state.sql:gmatch(':([%a_][%w_]*)') do
      if not state.params[name] then state.params[name] = {value = nil} end
      state.paramNames[#state.paramNames + 1] = name
    end
  end
  local function param(name)
    local p = state.params[name]
    if not p then p = {value = nil}; state.params[name] = p end
    local fields = typed(function() return p.value end, function(v) p.value = v end)
    fields.getName = function() return name end
    fields.getDataType = function() return math.type(p.value) == 'integer' and 'ftInteger' or type(p.value) == 'number' and 'ftFloat' or 'ftString' end
    return object(fields, {Clear = function() p.value = nil end})
  end
  local function bound()
    local out = {}
    for name, p in pairs(state.params) do out[name] = p.value end
    return out
  end
  local function field(index)
    local name = state.columns[index]
    if not name then return nil end
    local fields = typed(function()
      local row = state.rows[state.pos]
      return row and value(row[index]) or nil
    end, function() error('SQLQuery: fields are read only here; run an UPDATE', 2) end)
    fields.getFieldName = function() return name end
    fields.getIndex = function() return index - 1 end
    fields.getDataType = function()
      local v = fields.getValue()
      return math.type(v) == 'integer' and 'ftLargeint' or type(v) == 'number' and 'ftFloat' or 'ftString'
    end
    fields.getSize = function() local v = fields.getValue(); return type(v) == 'string' and #v or 0 end
    return object(fields, {})
  end
  local function indexOf(name)
    name = tostring(name):lower()
    for i, c in ipairs(state.columns) do if c:lower() == name then return i end end
    return nil
  end
  local fieldsObject = setmetatable({}, {
    __index = function(t, k)
      if k == 'Count' then return #state.columns end
      if k == 'Fields' then return setmetatable({}, {__index = function(_, i) return field(i + 1) end}) end
      if k == 'fieldByName' then return function(_, n) local i = indexOf(n); if not i then error('Field not found: ' .. tostring(n), 2) end return field(i) end end
      if k == 'fieldByNumber' then return function(_, i) return field(i) end end
      if k == 'indexOf' then return function(_, f) return f and f.Index or -1 end end
      if k == 'add' or k == 'clear' then return function() end end
      if math.type(k) == 'integer' then return field(k + 1) end
    end})
  local function run(select)
    local r = conn():wolfceRun(state.sql, bound())
    state.affected = r.changes
    if select then state.columns, state.rows, state.pos, state.active = r.columns, r.rows, 1, true end
  end
  local function move(to)
    if #state.rows == 0 then state.pos = 1; return end
    state.pos = math.max(1, math.min(#state.rows + 1, to))
  end
  local methods = {
    open = function() run(true) end,
    close = function() state.active, state.rows, state.columns, state.pos = false, {}, {}, 0 end,
    execSQL = function() run(false) end,
    rowsAffected = function() return state.affected end,
    prepare = function() end, unprepare = function() end,
    paramByName = function(_, name) return param(name) end,
    first = function() move(1) end,
    last = function() move(#state.rows) end,
    next = function() move(state.pos + 1) end,
    prior = function() move(state.pos - 1) end,
    moveBy = function(_, n) move(state.pos + n) end,
    isEmpty = function() return #state.rows == 0 end,
    fieldByName = function(_, n) local i = indexOf(n); if not i then error('Field not found: ' .. tostring(n), 2) end return field(i) end,
    findField = function(_, n) local i = indexOf(n); return i and field(i) or nil end,
    refresh = function() local at = state.pos; run(true); move(at) end,
    locate = function(_, key, wanted, options)
      local i = indexOf(key); if not i then return false end
      local loose = type(options) == 'string' and options:find('loCaseInsensitive')
      for r, row in ipairs(state.rows) do
        local v = value(row[i])
        if v == wanted or (v ~= nil and tostring(v) == tostring(wanted)) or
           (loose and v ~= nil and tostring(v):lower() == tostring(wanted):lower()) then state.pos = r; return true end
      end
      return false
    end,
    destroy = function() state.rows = {} end,
    -- The find methods move and say whether they could (Found as well).
    findFirst = function() state.found = #state.rows > 0; move(1); return state.found end,
    findLast = function() state.found = #state.rows > 0; move(#state.rows); return state.found end,
    findNext = function() state.found = state.pos < #state.rows; if state.found then move(state.pos + 1) end return state.found end,
    findPrior = function() state.found = state.pos > 1 and #state.rows > 0; if state.found then move(state.pos - 1) end return state.found end,
    -- lookup(keyField, keyValue, resultField): the result field's value in
    -- the first row whose key matches, without moving.
    lookup = function(_, key, wanted, result)
      local k, r = indexOf(key), indexOf(result)
      if not k or not r then return nil end
      for _, row in ipairs(state.rows) do
        local v = value(row[k])
        if v == wanted or (v ~= nil and tostring(v) == tostring(wanted)) then return value(row[r]) end
      end
      return nil
    end,
    -- Rows here are what the query returned: they are changed with SQL
    -- (INSERT, UPDATE, DELETE and execSQL), not in place, so the editing
    -- methods say so; CanModify is false.
    insert = function() error('SQLQuery: rows are read only here; run an INSERT with execSQL', 2) end,
    append = function() error('SQLQuery: rows are read only here; run an INSERT with execSQL', 2) end,
    appendRecord = function() error('SQLQuery: rows are read only here; run an INSERT with execSQL', 2) end,
    post = function() error('SQLQuery: rows are read only here; run an UPDATE with execSQL', 2) end,
    clearFields = function() error('SQLQuery: rows are read only here; run an UPDATE with execSQL', 2) end,
    cancel = function() end, checkBrowseMode = function() end,
    updateCursorPos = function() end, updateRecord = function() end,
    controlsDisabled = function() return false end,
    applyUpdates = function() end, cancelUpdates = function() end,
    createDataset = function() error('SQLQuery: create a table with execSQL (CREATE TABLE)', 2) end,
    saveToFile = function() return false, 'not available in Wolf CE: the data is in the SQLite file' end,
    loadFromFile = function() return false, 'not available in Wolf CE: the data is in the SQLite file' end,
    saveToStream = function() return false, 'not available in Wolf CE: the data is in the SQLite file' end,
    loadFromStream = function() return false, 'not available in Wolf CE: the data is in the SQLite file' end,
  }
  methods.Destroy = methods.destroy
  self = object({
    getFound = function() return state.found == true end,
    getCanModify = function() return false end, getModified = function() return false end,
    getIsUniDirectional = function() return false end, getChangeCount = function() return 0 end,
    -- CE's statement kind, from the SQL's first word.
    getStatementType = function()
      local word = (state.sql:match('^%s*(%a+)') or ''):lower()
      local kinds = {select = 'stSelect', insert = 'stInsert', update = 'stUpdate', delete = 'stDelete', create = 'stDDL',
                     drop = 'stDDL', alter = 'stDDL', begin = 'stStartTrans', commit = 'stCommit', rollback = 'stRollback'}
      return kinds[word] or 'stUnknown'
    end,
    getSQL = function() return state.sql end, setSQL = setSQL,
    getSQLConnection = function() return state.connection end, setSQLConnection = function(c) state.connection = c end,
    getDatabase = function() return state.connection end, setDatabase = function(c) state.connection = c end,
    getDataBase = function() return state.connection end, setDataBase = function(c) state.connection = c end,
    getSQLTransaction = function() return state.transaction end, setSQLTransaction = function(t) state.transaction = t end,
    getTransaction = function() return state.transaction end, setTransaction = function(t) state.transaction = t end,
    getActive = function() return state.active end,
    setActive = function(v) if v then run(true) else methods.close() end end,
    getEOF = function() return state.pos > #state.rows end,
    getBOF = function() return state.pos <= 1 end,
    getRecordCount = function() return #state.rows end,
    getRecNo = function() return state.pos end, setRecNo = function(n) move(n) end,
    getFieldCount = function() return #state.columns end,
    getFields = function() return fieldsObject end,
    getFieldValues = function()
      return setmetatable({}, {__index = function(_, n) local i = indexOf(n); local row = state.rows[state.pos]; return i and row and value(row[i]) or nil end})
    end,
    getParams = function()
      return setmetatable({}, {__index = function(_, k)
        if k == 'Count' then return #state.paramNames end
        if k == 'Items' then return setmetatable({}, {__index = function(_, i) local n = state.paramNames[i + 1]; return n and param(n) end}) end
        if k == 'paramByName' or k == 'ParamByName' then return function(_, n) return param(n) end end
        -- AddParam(param): a parameter by the given one's name and value.
        if k == 'AddParam' or k == 'addParam' then
          return function(_, p)
            local name = type(p) == 'string' and p or p and p.Name
            if not name or name == '' then error('Params.AddParam: the parameter needs a Name', 2) end
            if not state.params[name] then state.params[name] = {value = nil}; state.paramNames[#state.paramNames + 1] = name end
            if type(p) ~= 'string' and p.Value ~= nil then state.params[name].value = p.Value end
            return param(name)
          end
        end
        if math.type(k) == 'integer' then local n = state.paramNames[k + 1]; return n and param(n) end
      end})
    end,
    getprepared = function() return true end,
    getPrepared = function() return true end,
  }, methods)
  self.ParamCheck, self.ParseSQL, self.ReadOnly, self.Options = true, true, false, ''
  -- Kept as set (Filter is not applied to the rows: narrow them with WHERE).
  self.Filter, self.Filtered, self.FilterOptions = '', false, ''
  self.AutoCalcFields, self.BlockReadSize, self.DefaultFields = true, 0, true
  self.FileName, self.IndexName, self.MaxIndexesCount, self.PacketRecords, self.UniDirectional = '', '', 2, 10, false
  self.InsertSQL, self.UpdateSQL, self.DeleteSQL, self.RefreshSQL = '', '', '', ''
  self.SchemaType, self.UpdateMode, self.UsePrimaryKeyAsKey = 'stNoSchema', 'upWhereKeyOnly', true
  return self
end
)lua";

}  // namespace

void registerSqlBindings(lua_State* L) {
    luaL_newmetatable(L, kDbMeta);
    lua_pushcfunction(L, dbGc);
    lua_setfield(L, -2, "__gc");
    lua_pushliteral(L, "locked");
    lua_setfield(L, -2, "__metatable");
    lua_pop(L, 1);
    // NULL in a result row (a table, so no script value can equal it).
    lua_newtable(L);
    lua_pushvalue(L, -1);
    lua_setfield(L, LUA_REGISTRYINDEX, "wolfce_sql_null");
    lua_setglobal(L, "wolfceSqlNull");
    lua_register(L, "wolfceSqlOpen", l_open);
    lua_register(L, "wolfceSqlExec", l_exec);
    lua_register(L, "wolfceSqlClose", l_close);
    lua_register(L, "setSQLiteLibraryName", l_setLibraryName);
    if (luaL_dostring(L, kSqlLua) != LUA_OK) {
        std::fprintf(stderr, "sql lua: %s\n", lua_tostring(L, -1));
        lua_pop(L, 1);
    }
}

}  // namespace ce::lua_detail

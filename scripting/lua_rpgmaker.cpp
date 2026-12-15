// RPG Maker MV, MZ, XP, VX and VX Ace saves from Lua (Wolf CE's own functions), over
// core/rpgmaker_save. Reading only: changing a save is wolfce-cli
// rpgmaker-save's job, as table Lua does not write files.
//
//   rpgmakerSave(file)               {Format ("MV", "MZ", "XP", "VX", "VX Ace", "data"), Gold, Party, Actors, Items, Weapons, Armors,
//                                    Variables, Switches, MapId}, or nil and why
//   rpgmakerSaveValue(file, path)    the value at a path ("party._gold") as JSON text, or nil
//   rpgmakerGameNames(saveOrFolder)  {Title, Source, Variables, Switches, Items, Weapons, Armors,
//                                    Actors} (each by id) from the game's data, or nil and why
//   rpgmakerArchive(file)            an XP, VX or VX Ace archive's files {Name, Size} and its
//                                    version, or nil and why
//
//   gamemakerData(file)              a GameMaker data.win's {Name, DisplayName, Version, Objects,
//                                    Rooms, Scripts, Globals, InstanceVariables}, or nil and why
//   gamemakerFindValue(value [, previous [, tolerance]])
//                                    the addresses of the GameMaker numbers (RValue reals)
//                                    holding value in the opened game; with previous (a list
//                                    from an earlier call) only those still holding it
//
//   rpgmakerFindValue(value [, previous])
//                                    the places in the opened RPG Maker MV/MZ game (V8)
//                                    holding a whole number: {Address, Layout} with Layout
//                                    "compressed" (a 32-bit slot, the number doubled) or
//                                    "full" (a 64-bit slot, the number at Address+4);
//                                    with previous, only those still holding it
//   rpgmakerWriteValue(place, value) writes value at one such place, in its layout
//
//   javaCommand(command)             a read-only jcmd command's text from the opened Java
//                                    game's JVM ("VM.version", "Thread.print"), or nil and why
//   javaClasses([text])              {Name, Instances, Bytes} per class from
//                                    GC.class_histogram (a short pause), whose name holds text
//   javaFields(class)                {Name, Type, Static, Owner} per field, through Wolf CE's
//                                    helper in the game (loaded by its JVM on first use)
//   javaObjects(class [, limit])     {Tag, Fields = {name = value}} per live object, and
//                                    the statics as a second result {name = value}
//   javaSetField(class, tag|"static", field, value)
//                                    sets a number or boolean field; true, or nil and why
//   javaFreeze(class, tag|"static"|"all", field, value)
//                                    keeps it set ten times a second ("all": every live
//                                    object of the class now); true, or nil and why
//   javaUnfreeze(class, tag|"static"|"all", field)
//
//   reEngineTypeDatabases([limit])   an RE Engine game's type database candidates in
//                                    memory, best first: {Address, Version, Counts, Region}
//   reEngineTypes(text [, limit])    its classes whose name holds the text: {Index, Name,
//                                    FieldCount}; nil and why when it cannot be read
//   (also ObjectFields = {{Name, Type, Offset, Class}...}: what an object holds, the base classes' fields too, by offset)
//   reEngineFields(name | index)     one class: {Index, Name, Parent, FieldBytes, Fields =
//                                    {Name, Type, Offset, Static}} (format version 71)
//
// The file is read under the table's file rules.
#include "core/rpgmaker_save.hpp"
#include "core/rgss_archive.hpp"
#include <mutex>
#include <optional>
#include "core/gamemaker_data.hpp"
#include "core/gamemaker_values.hpp"
#include "analysis/re_engine.hpp"
#include "core/v8_values.hpp"
#include "platform/linux/jvm_attach.hpp"
#include "analysis/mono_dissector.hpp"
#include "scripting/lua_bindings_internal.hpp"
#include "scripting/lua_safe.hpp"

extern "C" {
#include <lauxlib.h>
#include <lua.h>
}

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>

namespace ce::lua_detail {

namespace {

// Reads and parses the save; on failure pushes nil and why and returns nothing.
std::optional<RpgMakerSave> loadSave(lua_State* L, const char* file) {
    std::string bytes, error;
    {
        std::ifstream in(file, std::ios::binary);
        if (in) bytes.assign(std::istreambuf_iterator<char>(in), {});
        else error = std::string("cannot read ") + file;
    }
    std::optional<RpgMakerSave> save;
    if (error.empty()) save = parseRpgMakerSave(bytes, &error);
    if (!save) { lua_pushnil(L); lua_pushstring(L, error.c_str()); }
    return save;
}

void pushCounts(lua_State* L, const std::vector<std::pair<int, int64_t>>& items, const char* field) {
    lua_newtable(L);
    for (const auto& [id, n] : items) { lua_pushinteger(L, n); lua_rawseti(L, -2, id); }
    lua_setfield(L, -2, field);
}

int l_rpgmakerSave(lua_State* L) {
    const char* file = luaL_checkstring(L, 1);
    checkLuaFileRead(L, file);
    auto save = loadSave(L, file);
    if (!save) return 2;
    const auto s = summarizeRpgMakerSave(*save);
    lua_newtable(L);
    lua_pushstring(L, rpgMakerFormatName(save->format, true).c_str()); lua_setfield(L, -2, "Format");
    if (s.gold) { lua_pushinteger(L, *s.gold); lua_setfield(L, -2, "Gold"); }
    if (s.mapId) { lua_pushinteger(L, *s.mapId); lua_setfield(L, -2, "MapId"); }
    lua_newtable(L);
    for (size_t i = 0; i < s.partyMembers.size(); ++i) { lua_pushinteger(L, s.partyMembers[i]); lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1)); }
    lua_setfield(L, -2, "Party");
    lua_newtable(L);
    for (const auto& a : s.actors) {
        lua_newtable(L);
        lua_pushinteger(L, a.id); lua_setfield(L, -2, "Id");
        lua_pushstring(L, a.name.c_str()); lua_setfield(L, -2, "Name");
        lua_pushinteger(L, a.level); lua_setfield(L, -2, "Level");
        lua_pushinteger(L, a.hp); lua_setfield(L, -2, "HP");
        lua_pushinteger(L, a.mp); lua_setfield(L, -2, "MP");
        lua_rawseti(L, -2, a.id);
    }
    lua_setfield(L, -2, "Actors");
    pushCounts(L, s.items, "Items");
    pushCounts(L, s.weapons, "Weapons");
    pushCounts(L, s.armors, "Armors");
    lua_newtable(L);
    for (const auto& [i, text] : s.variables) { lua_pushstring(L, text.c_str()); lua_rawseti(L, -2, i); }
    lua_setfield(L, -2, "Variables");
    lua_newtable(L);
    for (int i : s.switchesOn) { lua_pushboolean(L, 1); lua_rawseti(L, -2, i); }
    lua_setfield(L, -2, "Switches");
    return 1;
}

int l_rpgmakerSaveValue(lua_State* L) {
    const char* file = luaL_checkstring(L, 1);
    const char* path = luaL_checkstring(L, 2);
    checkLuaFileRead(L, file);
    auto save = loadSave(L, file);
    if (!save) return 2;
    const auto* v = rpgMakerValue(*save, path);
    if (!v) { lua_pushnil(L); return 1; }
    const std::string text = json::dump(*v);
    lua_pushlstring(L, text.data(), text.size());
    return 1;
}

// A list of the game's names by id (the id as the key; ids without a name left out).
void pushNamesById(lua_State* L, const std::vector<std::string>& names, const char* field) {
    lua_newtable(L);
    for (size_t i = 0; i < names.size(); ++i)
        if (!names[i].empty()) { lua_pushstring(L, names[i].c_str()); lua_rawseti(L, -2, static_cast<lua_Integer>(i)); }
    lua_setfield(L, -2, field);
}

int l_rpgmakerGameNames(lua_State* L) {
    const char* where = luaL_checkstring(L, 1);
    // The names are read beside the save: its folder and the one above (MV's www/data).
    std::error_code ec;
    std::filesystem::path dir = where;
    if (!std::filesystem::is_directory(dir, ec)) dir = dir.parent_path();
    checkLuaFileRead(L, dir.string().c_str());
    checkLuaFileRead(L, (dir.parent_path() / "data").string().c_str());
    std::string error;
    auto names = rpgMakerGameNames(where, &error);
    if (!names) { lua_pushnil(L); lua_pushstring(L, error.c_str()); return 2; }
    lua_newtable(L);
    lua_pushstring(L, names->title.c_str()); lua_setfield(L, -2, "Title");
    lua_pushstring(L, names->source.c_str()); lua_setfield(L, -2, "Source");
    pushNamesById(L, names->variables, "Variables");
    pushNamesById(L, names->switches, "Switches");
    pushNamesById(L, names->items, "Items");
    pushNamesById(L, names->weapons, "Weapons");
    pushNamesById(L, names->armors, "Armors");
    pushNamesById(L, names->actors, "Actors");
    return 1;
}

int l_rpgmakerArchive(lua_State* L) {
    const char* file = luaL_checkstring(L, 1);
    checkLuaFileRead(L, file);
    std::string error;
    auto archive = openRgssArchive(file, &error);
    if (!archive) { lua_pushnil(L); lua_pushstring(L, error.c_str()); return 2; }
    lua_createtable(L, static_cast<int>(archive->entries.size()), 0);
    for (size_t i = 0; i < archive->entries.size(); ++i) {
        lua_newtable(L);
        lua_pushstring(L, archive->entries[i].name.c_str()); lua_setfield(L, -2, "Name");
        lua_pushinteger(L, archive->entries[i].size); lua_setfield(L, -2, "Size");
        lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1));
    }
    lua_pushinteger(L, archive->version);
    return 2;
}

void pushNames(lua_State* L, const std::vector<std::string>& names, const char* field) {
    lua_createtable(L, static_cast<int>(names.size()), 0);
    for (size_t i = 0; i < names.size(); ++i) { lua_pushstring(L, names[i].c_str()); lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1)); }
    lua_setfield(L, -2, field);
}

int l_gamemakerData(lua_State* L) {
    const char* file = luaL_checkstring(L, 1);
    checkLuaFileRead(L, file);
    std::optional<GameMakerData> data;
    std::string error;
    {
        std::ifstream in(file, std::ios::binary);
        if (!in) error = std::string("cannot read ") + file;
        else {
            const std::string bytes((std::istreambuf_iterator<char>(in)), {});
            data = parseGameMakerData(bytes, &error);
        }
    }
    if (!data) { lua_pushnil(L); lua_pushstring(L, error.c_str()); return 2; }
    lua_newtable(L);
    lua_pushstring(L, data->name.c_str()); lua_setfield(L, -2, "Name");
    lua_pushstring(L, data->displayName.c_str()); lua_setfield(L, -2, "DisplayName");
    const std::string version = std::to_string(data->major) + "." + std::to_string(data->minor) + "." +
                                std::to_string(data->release) + "." + std::to_string(data->build);
    lua_pushstring(L, version.c_str()); lua_setfield(L, -2, "Version");
    pushNames(L, data->objects, "Objects");
    pushNames(L, data->rooms, "Rooms");
    pushNames(L, data->scripts, "Scripts");
    pushNames(L, gameMakerGlobals(*data), "Globals");
    pushNames(L, gameMakerInstanceVariables(*data), "InstanceVariables");
    return 1;
}

} // namespace

int l_gamemakerFindValue(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) return luaL_error(L, "no process is opened");
    const double value = luaL_checknumber(L, 1);
    const double tolerance = luaL_optnumber(L, 3, 0.0);
    std::vector<uintptr_t> found;
    if (lua_istable(L, 2)) {
        std::vector<uintptr_t> previous;
        const lua_Integer n = static_cast<lua_Integer>(lua_rawlen(L, 2));
        for (lua_Integer i = 1; i <= n; ++i) {
            lua_rawgeti(L, 2, i);
            if (lua_isinteger(L, -1)) previous.push_back(static_cast<uintptr_t>(lua_tointeger(L, -1)));
            lua_pop(L, 1);
        }
        found = refineGameMakerReals(*proc, previous, value, tolerance);
    } else {
        if (value == 0 && tolerance <= 0)
            return luaL_error(L, "search for a value other than 0 first (all zeroed memory matches 0)");
        found = findGameMakerReals(*proc, value, tolerance);
    }
    lua_createtable(L, static_cast<int>(std::min<size_t>(found.size(), 1u << 20)), 0);
    lua_Integer i = 0;
    for (uintptr_t address : found) {
        lua_pushinteger(L, static_cast<lua_Integer>(address));
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

// {Address, Layout} tables to places and back.
std::optional<V8SmiPlace> placeAt(lua_State* L, int index) {
    if (!lua_istable(L, index)) return std::nullopt;
    lua_getfield(L, index, "Address");
    lua_getfield(L, index, "Layout");
    std::optional<V8SmiPlace> place;
    if (lua_isinteger(L, -2) && lua_type(L, -1) == LUA_TSTRING) {
        const std::string layout = lua_tostring(L, -1);
        if (layout == "compressed" || layout == "full")
            place = V8SmiPlace{static_cast<uintptr_t>(lua_tointeger(L, -2)),
                               layout == "full" ? V8SmiLayout::Full : V8SmiLayout::Compressed};
    }
    lua_pop(L, 2);
    return place;
}

int l_rpgmakerFindValue(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) return luaL_error(L, "no process is opened");
    const lua_Integer value = luaL_checkinteger(L, 1);
    std::vector<V8SmiPlace> found;
    if (lua_istable(L, 2)) {
        std::vector<V8SmiPlace> previous;
        const lua_Integer n = static_cast<lua_Integer>(lua_rawlen(L, 2));
        for (lua_Integer i = 1; i <= n; ++i) {
            lua_rawgeti(L, 2, i);
            if (auto place = placeAt(L, lua_gettop(L))) previous.push_back(*place);
            lua_pop(L, 1);
        }
        found = refineV8Smis(*proc, previous, value);
    } else {
        if (value == 0) return luaL_error(L, "search for a value other than 0 first (all zeroed memory matches 0)");
        found = findV8Smis(*proc, value);
    }
    lua_createtable(L, static_cast<int>(std::min<size_t>(found.size(), 1u << 20)), 0);
    lua_Integer i = 0;
    for (const auto& place : found) {
        lua_createtable(L, 0, 2);
        lua_pushinteger(L, static_cast<lua_Integer>(place.address));
        lua_setfield(L, -2, "Address");
        lua_pushstring(L, place.layout == V8SmiLayout::Full ? "full" : "compressed");
        lua_setfield(L, -2, "Layout");
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

int l_rpgmakerWriteValue(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) return luaL_error(L, "no process is opened");
    auto place = placeAt(L, 1);
    if (!place) return luaL_argerror(L, 1, "a place from rpgmakerFindValue ({Address, Layout})");
    lua_pushboolean(L, writeV8Smi(*proc, *place, luaL_checkinteger(L, 2)));
    return 1;
}

int l_javaCommand(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) return luaL_error(L, "no process is opened");
    auto text = os::javaCommand(proc->pid(), luaL_checkstring(L, 1));
    if (!text) {
        lua_pushnil(L);
        lua_pushstring(L, text.error().c_str());
        return 2;
    }
    lua_pushlstring(L, text->data(), text->size());
    return 1;
}

int l_javaClasses(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) return luaL_error(L, "no process is opened");
    std::string wanted = luaL_optstring(L, 1, "");
    std::transform(wanted.begin(), wanted.end(), wanted.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    auto text = os::javaCommand(proc->pid(), "GC.class_histogram");
    if (!text) {
        lua_pushnil(L);
        lua_pushstring(L, text.error().c_str());
        return 2;
    }
    lua_newtable(L);
    lua_Integer i = 0;
    for (const auto& row : os::parseJavaClassHistogram(*text)) {
        std::string folded = row.name;
        std::transform(folded.begin(), folded.end(), folded.begin(), [](unsigned char c) { return char(std::tolower(c)); });
        if (!wanted.empty() && folded.find(wanted) == std::string::npos) continue;
        lua_createtable(L, 0, 3);
        lua_pushstring(L, row.name.c_str());
        lua_setfield(L, -2, "Name");
        lua_pushinteger(L, static_cast<lua_Integer>(row.instances));
        lua_setfield(L, -2, "Instances");
        lua_pushinteger(L, static_cast<lua_Integer>(row.bytes));
        lua_setfield(L, -2, "Bytes");
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

std::expected<std::string, std::string> javaHelper(lua_State* L, const std::vector<std::string>& words) {
    auto* proc = getProc(L);
    if (!proc) return std::unexpected(std::string("no process is opened"));
    return os::javaAgentRequest(proc->pid(), findCompanionLibrary("libwolfce_java_agent.so"), words);
}

// A field's value as Lua: booleans, whole numbers, numbers, else the text.
void pushJavaValue(lua_State* L, const os::JavaFieldValue& f) {
    const char kind = f.signature.size() == 1 ? f.signature[0] : 'L';
    if (kind == 'Z') { lua_pushboolean(L, f.value == "true"); return; }
    if (kind == 'F' || kind == 'D') { lua_pushnumber(L, std::strtod(f.value.c_str(), nullptr)); return; }
    if (kind == 'B' || kind == 'C' || kind == 'S' || kind == 'I' || kind == 'J') {
        lua_pushinteger(L, static_cast<lua_Integer>(std::strtoll(f.value.c_str(), nullptr, 10)));
        return;
    }
    if (f.value.size() >= 2 && f.value.front() == '"' && f.value.back() == '"') {
        lua_pushlstring(L, f.value.data() + 1, f.value.size() - 2);
        return;
    }
    if (f.value == "null") { lua_pushnil(L); return; }
    lua_pushstring(L, f.value.c_str());
}

int l_javaFields(lua_State* L) {
    auto text = javaHelper(L, {"fields", luaL_checkstring(L, 1)});
    if (!text) { lua_pushnil(L); lua_pushstring(L, text.error().c_str()); return 2; }
    const auto fields = os::parseJavaAgentFields(*text);
    lua_createtable(L, static_cast<int>(fields.size()), 0);
    lua_Integer i = 0;
    for (const auto& f : fields) {
        lua_createtable(L, 0, 4);
        lua_pushstring(L, f.name.c_str());
        lua_setfield(L, -2, "Name");
        lua_pushstring(L, os::javaTypeName(f.signature).c_str());
        lua_setfield(L, -2, "Type");
        lua_pushboolean(L, f.isStatic);
        lua_setfield(L, -2, "Static");
        lua_pushstring(L, f.owner.c_str());
        lua_setfield(L, -2, "Owner");
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

int l_javaObjects(lua_State* L) {
    const std::string cls = luaL_checkstring(L, 1);
    const lua_Integer limit = std::clamp<lua_Integer>(luaL_optinteger(L, 2, 64), 1, 4096);
    auto text = javaHelper(L, {"objects", cls, std::to_string(limit)});
    if (!text) { lua_pushnil(L); lua_pushstring(L, text.error().c_str()); return 2; }
    std::vector<os::JavaFieldValue> statics;
    const auto objects = os::parseJavaAgentObjects(*text, &statics);
    lua_createtable(L, static_cast<int>(objects.size()), 0);
    lua_Integer i = 0;
    for (const auto& o : objects) {
        lua_createtable(L, 0, 2);
        lua_pushinteger(L, static_cast<lua_Integer>(o.tag));
        lua_setfield(L, -2, "Tag");
        lua_createtable(L, 0, static_cast<int>(o.fields.size()));
        for (const auto& f : o.fields) {
            pushJavaValue(L, f);
            lua_setfield(L, -2, f.name.c_str());
        }
        lua_setfield(L, -2, "Fields");
        lua_rawseti(L, -2, ++i);
    }
    lua_createtable(L, 0, static_cast<int>(statics.size()));
    for (const auto& f : statics) {
        pushJavaValue(L, f);
        lua_setfield(L, -2, f.name.c_str());
    }
    return 2;
}

int l_javaSetField(lua_State* L) {
    const std::string cls = luaL_checkstring(L, 1);
    std::string target;
    if (lua_type(L, 2) == LUA_TSTRING && std::string(lua_tostring(L, 2)) == "static") target = "static";
    else target = std::to_string(luaL_checkinteger(L, 2));
    const std::string field = luaL_checkstring(L, 3);
    std::string value;
    if (lua_isboolean(L, 4)) value = lua_toboolean(L, 4) ? "true" : "false";
    else if (lua_isinteger(L, 4)) value = std::to_string(lua_tointeger(L, 4));
    else {
        char text[64];
        std::snprintf(text, sizeof text, "%.17g", luaL_checknumber(L, 4));
        value = text;
    }
    auto done = javaHelper(L, {"set", cls, target, field, value});
    if (!done) { lua_pushnil(L); lua_pushstring(L, done.error().c_str()); return 2; }
    lua_pushboolean(L, 1);
    return 1;
}

// A tag, "static" or "all" argument as the helper's word.
std::string javaTarget(lua_State* L, int index) {
    if (lua_type(L, index) == LUA_TSTRING) {
        const std::string word = lua_tostring(L, index);
        if (word == "static" || word == "all") return word;
    }
    return std::to_string(luaL_checkinteger(L, index));
}

std::string javaValueText(lua_State* L, int index) {
    if (lua_isboolean(L, index)) return lua_toboolean(L, index) ? "true" : "false";
    if (lua_isinteger(L, index)) return std::to_string(lua_tointeger(L, index));
    char text[64];
    std::snprintf(text, sizeof text, "%.17g", luaL_checknumber(L, index));
    return text;
}

int l_javaFreeze(lua_State* L) {
    auto done = javaHelper(L, {"freeze", luaL_checkstring(L, 1), javaTarget(L, 2), luaL_checkstring(L, 3), javaValueText(L, 4)});
    if (!done) { lua_pushnil(L); lua_pushstring(L, done.error().c_str()); return 2; }
    lua_pushboolean(L, 1);
    return 1;
}

int l_javaUnfreeze(lua_State* L) {
    auto done = javaHelper(L, {"unfreeze", luaL_checkstring(L, 1), javaTarget(L, 2), luaL_checkstring(L, 3)});
    if (!done) { lua_pushnil(L); lua_pushstring(L, done.error().c_str()); return 2; }
    lua_pushboolean(L, 1);
    return 1;
}

int l_reEngineTypeDatabases(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) return luaL_error(L, "no process is opened");
    const lua_Integer limit = std::clamp<lua_Integer>(luaL_optinteger(L, 1, 8), 1, 4096);
    const auto found = findReTypeDatabases(*proc, static_cast<size_t>(limit));
    lua_createtable(L, static_cast<int>(found.size()), 0);
    lua_Integer i = 0;
    for (const auto& c : found) {
        lua_createtable(L, 0, 4);
        lua_pushinteger(L, static_cast<lua_Integer>(c.address));
        lua_setfield(L, -2, "Address");
        lua_pushinteger(L, c.version);
        lua_setfield(L, -2, "Version");
        lua_createtable(L, static_cast<int>(c.counts.size()), 0);
        for (size_t k = 0; k < c.counts.size(); ++k) {
            lua_pushinteger(L, c.counts[k]);
            lua_rawseti(L, -2, static_cast<lua_Integer>(k + 1));
        }
        lua_setfield(L, -2, "Counts");
        lua_pushstring(L, c.region.c_str());
        lua_setfield(L, -2, "Region");
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

// The opened game's type database with its tables loaded, kept until another
// game or another database is asked for (25 MiB in Street Fighter 6).
const ReTypeDatabase* reDatabase(lua_State* L, std::string& error) {
    auto* proc = getProc(L);
    if (!proc) { error = "no process is opened"; return nullptr; }
    static std::mutex mutex;
    static std::optional<ReTypeDatabase> kept;
    static pid_t keptPid = 0;
    static uintptr_t keptAddress = 0;
    std::lock_guard lock(mutex);
    const auto found = findReTypeDatabases(*proc, 1);
    if (found.empty()) { error = "no RE Engine type database in this process"; return nullptr; }
    const uintptr_t address = found.front().address;
    if (!kept || keptPid != proc->pid() || keptAddress != address) {
        auto db = ReTypeDatabase::open([proc, address](uint64_t offset, void* out, size_t size) {
            auto got = proc->read(address + offset, out, size);
            return got && *got == size;
        }, address);
        if (!db) { error = db.error(); return nullptr; }
        kept = std::move(*db);
        keptPid = proc->pid();
        keptAddress = address;
    }
    return &*kept;
}

int l_reEngineTypes(lua_State* L) {
    const std::string text = luaL_checkstring(L, 1);
    const lua_Integer limit = std::clamp<lua_Integer>(luaL_optinteger(L, 2, 50), 1, 1000);
    std::string error;
    const ReTypeDatabase* db = reDatabase(L, error);
    if (!db) { lua_pushnil(L); lua_pushstring(L, error.c_str()); return 2; }
    const auto hits = db->find(text, static_cast<size_t>(limit));
    lua_createtable(L, static_cast<int>(hits.size()), 0);
    lua_Integer i = 0;
    for (uint32_t index : hits) {
        const auto type = db->type(index);
        if (!type) continue;
        lua_createtable(L, 0, 3);
        lua_pushinteger(L, type->index); lua_setfield(L, -2, "Index");
        lua_pushstring(L, type->name.c_str()); lua_setfield(L, -2, "Name");
        lua_pushinteger(L, type->fieldCount); lua_setfield(L, -2, "FieldCount");
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

int l_reEngineFields(lua_State* L) {
    std::string error;
    const ReTypeDatabase* db = reDatabase(L, error);
    if (!db) { lua_pushnil(L); lua_pushstring(L, error.c_str()); return 2; }
    uint32_t index = 0;
    if (lua_isinteger(L, 1)) index = static_cast<uint32_t>(std::clamp<lua_Integer>(lua_tointeger(L, 1), 0, UINT32_MAX));
    else if (auto hits = db->find(luaL_checkstring(L, 1), 1); !hits.empty()) index = hits.front();
    const auto type = db->type(index);
    if (!type) { lua_pushnil(L); lua_pushstring(L, "no such type"); return 2; }
    lua_createtable(L, 0, 5);
    lua_pushinteger(L, type->index); lua_setfield(L, -2, "Index");
    lua_pushstring(L, type->name.c_str()); lua_setfield(L, -2, "Name");
    if (auto parent = db->type(type->parent)) { lua_pushstring(L, parent->name.c_str()); lua_setfield(L, -2, "Parent"); }
    lua_pushinteger(L, type->fieldBytes); lua_setfield(L, -2, "FieldBytes");
    const auto fields = db->fields(index);
    lua_createtable(L, static_cast<int>(fields.size()), 0);
    lua_Integer i = 0;
    for (const auto& field : fields) {
        lua_createtable(L, 0, 4);
        lua_pushstring(L, field.name.c_str()); lua_setfield(L, -2, "Name");
        const auto fieldType = db->type(field.type);
        lua_pushstring(L, fieldType ? fieldType->name.c_str() : ""); lua_setfield(L, -2, "Type");
        lua_pushinteger(L, field.offset); lua_setfield(L, -2, "Offset");
        lua_pushboolean(L, field.isStatic); lua_setfield(L, -2, "Static");
        lua_rawseti(L, -2, ++i);
    }
    lua_setfield(L, -2, "Fields");
    // What an object of the class holds: its instance fields and its base classes', by offset.
    const auto held = db->objectFields(index);
    lua_createtable(L, static_cast<int>(held.size()), 0);
    i = 0;
    for (const auto& of : held) {
        lua_createtable(L, 0, 4);
        lua_pushstring(L, of.field.name.c_str()); lua_setfield(L, -2, "Name");
        const auto fieldType = db->type(of.field.type);
        lua_pushstring(L, fieldType ? fieldType->name.c_str() : ""); lua_setfield(L, -2, "Type");
        lua_pushinteger(L, of.field.offset); lua_setfield(L, -2, "Offset");
        const auto owner = db->type(of.owner);
        lua_pushstring(L, owner ? owner->name.c_str() : ""); lua_setfield(L, -2, "Class");
        lua_rawseti(L, -2, ++i);
    }
    lua_setfield(L, -2, "ObjectFields");
    return 1;
}

void registerRpgMakerBindings(lua_State* L) {
    lua_register(L, "reEngineTypeDatabases", l_reEngineTypeDatabases);
    lua_register(L, "reEngineTypes", l_reEngineTypes);
    lua_register(L, "reEngineFields", l_reEngineFields);
    lua_register(L, "rpgmakerFindValue", l_rpgmakerFindValue);
    lua_register(L, "javaCommand", l_javaCommand);
    lua_register(L, "javaClasses", l_javaClasses);
    lua_register(L, "javaFields", l_javaFields);
    lua_register(L, "javaObjects", l_javaObjects);
    lua_register(L, "javaSetField", l_javaSetField);
    lua_register(L, "javaFreeze", l_javaFreeze);
    lua_register(L, "javaUnfreeze", l_javaUnfreeze);
    lua_register(L, "rpgmakerWriteValue", l_rpgmakerWriteValue);
    lua_register(L, "gamemakerFindValue", l_gamemakerFindValue);
    lua_register(L, "gamemakerData", l_gamemakerData);
    lua_register(L, "rpgmakerSave", l_rpgmakerSave);
    lua_register(L, "rpgmakerSaveValue", l_rpgmakerSaveValue);
    lua_register(L, "rpgmakerGameNames", l_rpgmakerGameNames);
    lua_register(L, "rpgmakerArchive", l_rpgmakerArchive);
}

} // namespace ce::lua_detail

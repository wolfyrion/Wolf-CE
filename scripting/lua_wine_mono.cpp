// Cheat Engine's Mono Lua functions for Unity games: Mono under Wine and
// Proton (platform/linux/wine_mono.hpp, an agent in the game), and IL2CPP
// under Proton or native (analysis/il2cpp_bridge.hpp, from the game's
// files): LaunchMonoDataCollector, enumerating and finding classes, methods
// and fields, a method's code, static field data, and "Namespace.Class:Method"
// or "Namespace.Class.Method" names in getAddress and Auto Assembler scripts.
// The behavior follows CE 7.7.1's documented API; no CE code is used.
#include "scripting/lua_bindings_internal.hpp"
#include "scripting/lua_hotkeys.hpp"
#include "platform/linux/wine_mono.hpp"
#include "platform/linux/injector.hpp"
#include "platform/linux/native_il2cpp.hpp"
#include <array>
#include <climits>
#include "analysis/il2cpp_bridge.hpp"
#include "analysis/il2cpp_object.hpp"
#include "analysis/coreclr_dac.hpp"
#include "analysis/mono_dissector.hpp"

#include <lua.hpp>

#include <chrono>
#include <cctype>
#include <cstring>
#include <string>

namespace ce {
namespace {

using lua_detail::getProc;
using lua_detail::getResolver;


// The game's Unity runtime: Mono (through the agent) or IL2CPP (from files).
struct Runtime {
    std::shared_ptr<os::WineMono> mono;
    std::shared_ptr<Il2CppBridge> il2cpp;
    std::string error;
    pid_t pid = 0;
    explicit operator bool() const { return mono || il2cpp; }
};

// Symbol lookup for "Class:Method" and "Ns.Class.Method" names.
void installSymbolLookup(lua_State* L, pid_t pid, std::shared_ptr<Il2CppBridge> il2cpp) {
    if (auto* resolver = getResolver(L))
        resolver->setFallbackLookup([pid, il2cpp](const std::string& name) -> uintptr_t {
            std::string symbol = name;
            if (symbol.size() >= 2 && (symbol.front() == '"' || symbol.front() == '\'') && symbol.back() == symbol.front())
                symbol = symbol.substr(1, symbol.size() - 2);
            if (il2cpp) return il2cpp->resolveSymbol(symbol);
            auto mono = os::wineMonoFor(pid);
            if (!mono) return 0;
            auto address = mono->resolveSymbol(symbol);
            return address ? *address : 0;
        });
}

// The runtime of the opened process, attaching on first use (CE asks for
// LaunchMonoDataCollector first; doing it here is friendlier and the same).
Runtime runtime(lua_State* L) {
    Runtime rt;
    auto* p = getProc(L);
    if (!p) { rt.error = "no process is opened"; return rt; }
    rt.pid = p->pid();
    auto mono = os::wineMonoAttach(p->pid());
    if (mono) {
        rt.mono = *mono;
    } else {
        rt.error = mono.error();
        // No Mono: IL2CPP (GameAssembly), read from the game's files.
        if (rt.error.find("no Mono runtime") != std::string::npos) {
            auto il2cpp = il2cppBridgeFor(*p);
            if (il2cpp) { rt.il2cpp = *il2cpp; rt.error.clear(); }
            else if (il2cpp.error().find("no Mono or IL2CPP") == std::string::npos) rt.error = il2cpp.error();
            else rt.error = "no Mono or IL2CPP runtime in this process: it is not a Unity game, or the runtime has not loaded yet";
        }
    }
    if (!rt) return rt;
    installSymbolLookup(L, p->pid(), rt.il2cpp);
    lua_newtable(L);                       // tables test "if monopipe then"
    lua_setglobal(L, "monopipe");
    lua_pushinteger(L, p->pid());
    lua_setglobal(L, "mono_AttachedProcess");
    return rt;
}

void pushAddress(lua_State* L, uintptr_t address) {
    if (address) lua_pushinteger(L, static_cast<lua_Integer>(address));
    else lua_pushnil(L);
}

// nil and the reason, as a second result. The first reason in a script is
// also kept, and a failing {$lua} block adds it to its message
// (LuaEngine::evalToString): tables rarely read the second result, and
// later Mono failures are usually its consequences.
int fail(lua_State* L, const std::string& message) {
    lua_getfield(L, LUA_REGISTRYINDEX, "cecore.lastMonoError");
    const bool first = lua_isnil(L, -1);
    lua_pop(L, 1);
    if (first) {
        lua_pushstring(L, message.c_str());
        lua_setfield(L, LUA_REGISTRYINDEX, "cecore.lastMonoError");
    }
    lua_pushnil(L);
    lua_pushstring(L, message.c_str());
    return 2;
}

// IL2CPP statics come from the running runtime: the in-game agent asks
// GameAssembly.dll (il2cpp_class_get_static_field_data), so this works for a
// Windows build under Wine or Proton.
// A native Linux build (GameAssembly.so) gets the same calls through a
// borrowed game thread (os::nativeIl2CppStaticFieldData).
std::expected<uintptr_t, std::string> il2cppStaticData(lua_State* L, const Runtime& rt, uintptr_t klass) {
    const Il2CppClassLayout* c = rt.il2cpp->classOf(klass);
    if (!c) return std::unexpected("not a class of this game");
    std::string module = rt.il2cpp->moduleName();
    for (auto& ch : module) ch = (char)std::tolower((unsigned char)ch);
    std::string image = c->image;
    if (image.size() > 4 && image.ends_with(".dll")) image.resize(image.size() - 4);
    if (!module.ends_with(".dll")) {
        auto* p = getProc(L);
        if (!p) return std::unexpected("no process is opened");
        return os::nativeIl2CppStaticFieldData(*p, image, c->namespaceName, c->name);
    }
    auto agent = os::wineIl2CppAttach(rt.pid);
    if (!agent) return std::unexpected(agent.error());
    return (*agent)->il2cppStaticFieldData(image, c->namespaceName, c->name);
}

// LaunchMonoDataCollector() -> the runtime module's base, or nil and why.
int l_LaunchMonoDataCollector(lua_State* L) {
    auto rt = runtime(L);
    if (!rt) {
        // The table usually only checks the result: say why where it shows.
        reportLuaCallbackError("Mono: " + rt.error);
        return fail(L, rt.error);
    }
    lua_pushinteger(L, static_cast<lua_Integer>(rt.mono ? rt.mono->monoModuleBase() : rt.il2cpp->moduleBase()));
    return 1;
}

// mono_initialize(): CE's setup of its Mono menu and options; nothing to do.
int l_mono_initialize(lua_State* L) {
    lua_pushboolean(L, 1);
    return 1;
}

int l_mono_enumDomains(lua_State* L) {
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    lua_newtable(L);
    const uintptr_t root = rt.mono ? rt.mono->rootDomain() : 1;   // IL2CPP: one domain
    if (root) {
        lua_pushinteger(L, static_cast<lua_Integer>(root));
        lua_rawseti(L, -2, 1);
    }
    return 1;
}

// "Namespace.Class" -> namespace, class (the last '.' outside brackets).
void splitClassName(const std::string& full, std::string& ns, std::string& name) {
    int depth = 0;
    size_t dot = std::string::npos;
    for (size_t i = 0; i < full.size(); ++i) {
        if (full[i] == '[') ++depth;
        else if (full[i] == ']') depth = depth > 0 ? depth - 1 : 0;
        else if (full[i] == '.' && !depth) dot = i;
    }
    if (dot == std::string::npos) { ns.clear(); name = full; }
    else { ns = full.substr(0, dot); name = full.substr(dot + 1); }
}

std::expected<uintptr_t, std::string> findClassIn(const Runtime& rt, const std::string& ns, const std::string& name) {
    if (rt.il2cpp) return rt.il2cpp->findClass(ns, name);
    return rt.mono->findClass(ns, name);
}

std::expected<uintptr_t, std::string> findMethodIn(const Runtime& rt, uintptr_t klass, const std::string& name) {
    if (rt.il2cpp) return rt.il2cpp->findMethod(klass, name);
    return rt.mono->findMethod(klass, name);
}

// mono_findClass(namespace, classname) or mono_findClass("Namespace.Class")
int l_mono_findClass(lua_State* L) {
    std::string ns = luaL_optstring(L, 1, ""), name;
    if (lua_isnoneornil(L, 2)) splitClassName(std::string(ns), ns, name);
    else name = luaL_checkstring(L, 2);
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    auto klass = findClassIn(rt, ns, name);
    if (!klass) return fail(L, klass.error());
    if (!*klass) {
        std::string message = "mono_findClass: no class " + (ns.empty() ? name : ns + "." + name) +
                              (ns.empty() ? " without a namespace" : "") + " in the game";
        // A table made for an older version: the game may have moved the class.
        if (rt.mono) {
            const auto elsewhere = rt.mono->classesNamed(name);
            if (!elsewhere.empty()) {
                message += "; the game has ";
                for (size_t i = 0; i < elsewhere.size() && i < 5; ++i) message += (i ? ", " : "") + elsewhere[i];
                message += " (the table may be for an older version)";
            }
        }
        return fail(L, message);
    }
    pushAddress(L, *klass);
    return 1;
}

// mono_findMethod(namespace, classname, methodname), (classname, methodname)
// or ("Namespace.Class:Method") -> method, class; 0, class when the class
// has no such method; nil when there is no such class.
int l_mono_findMethod(lua_State* L) {
    std::string ns, klassName, method;
    const int n = lua_gettop(L);
    if (n >= 3 && !lua_isnil(L, 3)) {
        ns = luaL_optstring(L, 1, "");
        klassName = luaL_checkstring(L, 2);
        method = luaL_checkstring(L, 3);
    } else if (n >= 2 && !lua_isnil(L, 2)) {
        klassName = luaL_checkstring(L, 1);
        method = luaL_checkstring(L, 2);
    } else {
        auto split = os::WineMono::splitSymbol(luaL_checkstring(L, 1));
        ns = split.ns; klassName = split.klass; method = split.method;
    }
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    auto klass = findClassIn(rt, ns, klassName);
    if (!klass) return fail(L, klass.error());
    if (!*klass) return fail(L, "class " + (ns.empty() ? klassName : ns + "." + klassName) + " not found");
    auto found = findMethodIn(rt, *klass, method);
    if (!found) return fail(L, found.error());
    lua_pushinteger(L, static_cast<lua_Integer>(*found));
    lua_pushinteger(L, static_cast<lua_Integer>(*klass));
    return 2;
}

// mono_class_findMethod(class, methodname) -> method or nil
int l_mono_class_findMethod(lua_State* L) {
    const auto klass = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    const std::string name = luaL_checkstring(L, 2);
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    auto method = findMethodIn(rt, klass, name);
    if (!method) return fail(L, method.error());
    pushAddress(L, *method);
    return 1;
}

// mono_compile_method(method) -> the method's native code (IL2CPP: already compiled)
int l_mono_compile_method(lua_State* L) {
    const auto method = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    if (rt.il2cpp) { pushAddress(L, rt.il2cpp->methodAddress(method)); return 1; }
    auto code = rt.mono->compileMethod(method);
    if (!code) return fail(L, code.error());
    pushAddress(L, *code);
    return 1;
}

// mono_class_getStaticFieldAddress(domain, class) or (class)
// The form goes by the number of arguments: (domain, nil), as when
// mono_findClass found nothing, must not take the domain for the class
// (Mono would read a domain as a class inside the game, holding its loader
// lock: the game froze for good).
int l_mono_class_getStaticFieldAddress(lua_State* L) {
    uintptr_t domain = 0, klass = 0;
    if (lua_gettop(L) <= 1) {
        if (lua_isnoneornil(L, 1)) return fail(L, "mono_class_getStaticFieldAddress: no class (did mono_findClass find it?)");
        klass = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    } else {
        if (lua_isnil(L, 2)) return fail(L, "mono_class_getStaticFieldAddress: no class (did mono_findClass find it?)");
        domain = static_cast<uintptr_t>(luaL_optinteger(L, 1, 0));
        klass = static_cast<uintptr_t>(luaL_checkinteger(L, 2));
    }
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    if (rt.il2cpp) {
        auto data = il2cppStaticData(L, rt, klass);
        if (!data) return fail(L, data.error());
        pushAddress(L, *data);
        return 1;
    }
    auto data = rt.mono->staticFieldData(domain, klass);
    if (!data) return fail(L, data.error());
    pushAddress(L, *data);
    return 1;
}

// mono_enumImages(onImage) -> calls onImage(image) for each image; also
// returns them as a table.
int l_mono_enumImages(lua_State* L) {
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    std::vector<uintptr_t> handles;
    if (rt.il2cpp) for (const auto& i : rt.il2cpp->images()) handles.push_back(i.handle);
    else {
        auto images = rt.mono->enumImages();
        if (!images) return fail(L, images.error());
        for (const auto& i : *images) handles.push_back(i.handle);
    }
    const bool callback = lua_isfunction(L, 1);
    lua_newtable(L);
    int n = 0;
    for (uintptr_t handle : handles) {
        lua_pushinteger(L, static_cast<lua_Integer>(handle));
        lua_rawseti(L, -2, ++n);
        if (callback) {
            lua_pushvalue(L, 1);
            lua_pushinteger(L, static_cast<lua_Integer>(handle));
            lua_call(L, 1, 0);
        }
    }
    return 1;
}

// mono_image_get_name(image) -> "Assembly-CSharp"
int l_mono_image_get_name(lua_State* L) {
    const auto image = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    if (rt.il2cpp) {
        const std::string name = rt.il2cpp->imageName(image);
        if (name.empty()) return fail(L, "invalid image");
        lua_pushstring(L, name.c_str());
        return 1;
    }
    auto images = rt.mono->enumImages();
    if (!images) return fail(L, images.error());
    for (const auto& i : *images)
        if (i.handle == image) { lua_pushstring(L, i.name.c_str()); return 1; }
    return fail(L, "invalid image");
}

void pushNamedList(lua_State* L, const std::vector<os::WineMono::Named>& items, const char* handleKey, bool classes) {
    lua_createtable(L, static_cast<int>(items.size()), 0);
    int n = 0;
    for (const auto& c : items) {
        lua_createtable(L, 0, 3);
        lua_pushinteger(L, static_cast<lua_Integer>(c.handle)); lua_setfield(L, -2, handleKey);
        lua_pushstring(L, c.name.c_str()); lua_setfield(L, -2, classes ? "classname" : "name");
        if (classes) { lua_pushstring(L, c.ns.c_str()); lua_setfield(L, -2, "namespace"); }
        else { lua_pushinteger(L, 0); lua_setfield(L, -2, "flags"); }
        lua_rawseti(L, -2, ++n);
    }
}

std::vector<os::WineMono::Named> asMonoNamed(const std::vector<Il2CppBridge::Named>& items) {
    std::vector<os::WineMono::Named> out;
    for (const auto& i : items) out.push_back({i.handle, i.ns, i.name});
    return out;
}

// mono_image_enumClasses(image) -> {{class=, classname=, namespace=}, ...}
int l_mono_image_enumClasses(lua_State* L) {
    const auto image = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    if (rt.il2cpp) { pushNamedList(L, asMonoNamed(rt.il2cpp->classes(image)), "class", true); return 1; }
    auto classes = rt.mono->enumClasses(image);
    if (!classes) return fail(L, classes.error());
    pushNamedList(L, *classes, "class", true);
    return 1;
}

// mono_class_enumMethods(class) -> {{method=, name=, flags=0}, ...}
int l_mono_class_enumMethods(lua_State* L) {
    const auto klass = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    if (rt.il2cpp) { pushNamedList(L, asMonoNamed(rt.il2cpp->methods(klass)), "method", false); return 1; }
    auto methods = rt.mono->enumMethods(klass);
    if (!methods) return fail(L, methods.error());
    pushNamedList(L, *methods, "method", false);
    return 1;
}

// mono_class_enumFields(class, includeParents) ->
// {{field=, name=, offset=, monotype=, isStatic=, isConst=, staticAddress=}, ...}
int l_mono_class_enumFields(lua_State* L) {
    const auto klass = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    const bool parents = lua_toboolean(L, 2);
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    std::vector<os::WineMono::Field> fields;
    if (rt.il2cpp) {
        // The class and, when asked, its parents by name (IL2CPP offsets are
        // already absolute in the object).
        const Il2CppClassLayout* c = rt.il2cpp->classOf(klass);
        uintptr_t handle = klass;
        for (int depth = 0; c && depth < 32; ++depth) {
            uint32_t index = 0;
            for (const auto& f : c->fields) {
                os::WineMono::Field out;
                out.klass = handle;
                out.name = f.name;
                out.offset = static_cast<uint32_t>(f.offset);
                out.monotype = f.typeEnum;
                out.isStatic = f.isStatic;
                out.isConst = f.isConst;
                out.handle = (handle & 0xffffffffull) << 16 | index++;
                fields.push_back(std::move(out));
            }
            if (!parents || c->parentName.empty()) break;
            std::string ns, name;
            splitClassName(c->parentName, ns, name);
            handle = rt.il2cpp->findClass(ns, name);
            c = rt.il2cpp->classOf(handle);
        }
    } else {
        auto found = rt.mono->enumFields(klass, parents);
        if (!found) return fail(L, found.error());
        fields = std::move(*found);
    }
    lua_createtable(L, static_cast<int>(fields.size()), 0);
    int n = 0;
    for (const auto& f : fields) {
        lua_createtable(L, 0, 8);
        lua_pushinteger(L, static_cast<lua_Integer>(f.handle)); lua_setfield(L, -2, "field");
        lua_pushinteger(L, static_cast<lua_Integer>(f.klass)); lua_setfield(L, -2, "class");
        lua_pushstring(L, f.name.c_str()); lua_setfield(L, -2, "name");
        lua_pushinteger(L, f.offset); lua_setfield(L, -2, "offset");
        lua_pushinteger(L, f.monotype); lua_setfield(L, -2, "monotype");
        lua_pushinteger(L, f.flags); lua_setfield(L, -2, "flags");
        lua_pushboolean(L, f.isStatic); lua_setfield(L, -2, "isStatic");
        lua_pushboolean(L, f.isConst); lua_setfield(L, -2, "isConst");
        if (f.staticAddress) { lua_pushinteger(L, static_cast<lua_Integer>(f.staticAddress)); lua_setfield(L, -2, "staticAddress"); }
        lua_rawseti(L, -2, ++n);
    }
    return 1;
}

int l_mono_class_getName(lua_State* L) {
    const auto klass = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    if (rt.il2cpp) { auto* c = rt.il2cpp->classOf(klass); lua_pushstring(L, c ? c->name.c_str() : ""); return 1; }
    lua_pushstring(L, rt.mono->className(klass).c_str());
    return 1;
}

int l_mono_class_getNamespace(lua_State* L) {
    const auto klass = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    if (rt.il2cpp) { auto* c = rt.il2cpp->classOf(klass); lua_pushstring(L, c ? c->namespaceName.c_str() : ""); return 1; }
    lua_pushstring(L, rt.mono->classNamespace(klass).c_str());
    return 1;
}

// mono_object_getClass(address): the class of a live object. IL2CPP reads
// the object's class pointer (analysis/il2cpp_object.hpp), Mono its vtable's;
// the handle it returns works with mono_class_getName, mono_class_enumFields
// and the rest.
int l_mono_object_getClass(lua_State* L) {
    const auto object = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    if (!rt.il2cpp) {
        // Mono: MonoObject starts with its MonoVTable*, which starts with the
        // MonoClass* and holds the object's domain at +0x10 (+0x8 on 32-bit).
        // Only read here: nothing is passed to Mono unless the vtable names
        // the game's domain, so a wrong address cannot reach the game.
        auto* p = getProc(L);
        const size_t word = p && p->runs32BitCode() ? 4 : 8;
        auto readWord = [&](uintptr_t at) -> std::optional<uint64_t> {
            uint64_t v = 0;
            if (!p) return std::nullopt;
            auto r = p->read(at, &v, word);
            if (!r || *r != word) return std::nullopt;
            return v;
        };
        auto vtable = readWord(object);
        auto klass = vtable ? readWord(*vtable) : std::nullopt;
        auto domain = vtable ? readWord(*vtable + 2 * word) : std::nullopt;
        if (!klass || !domain || !*klass || *domain != rt.mono->rootDomain() || !readWord(static_cast<uintptr_t>(*klass)))
            return fail(L, "mono_object_getClass: not a Mono object (its vtable does not name the game's domain)");
        lua_pushinteger(L, static_cast<lua_Integer>(*klass));
        return 1;
    }
    auto* p = getProc(L);
    auto cls = p ? readIl2CppObjectClass(*p, object) : std::nullopt;
    if (!cls) { lua_pushnil(L); return 1; }
    const uintptr_t handle = rt.il2cpp->findClass(cls->namespaceName, cls->name);
    if (!handle) { lua_pushnil(L); return 1; }
    lua_pushinteger(L, static_cast<lua_Integer>(handle));
    return 1;
}

// il2cpp_viewObject(address) -> {address, class, namespace, name, fields =
// {{name, offset, type, value, reference, referenceClass}, ...}} or nil, error.
int l_il2cpp_viewObject(lua_State* L) {
    const auto object = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    if (!rt.il2cpp) return fail(L, "il2cpp_viewObject: this is not an IL2CPP game");
    auto* p = getProc(L);
    if (!p) return fail(L, "no process is opened");
    auto view = viewIl2CppObject(*p, rt.il2cpp->layout(), object);
    if (!view) return fail(L, view.error());
    lua_newtable(L);
    lua_pushinteger(L, static_cast<lua_Integer>(view->address)); lua_setfield(L, -2, "address");
    lua_pushstring(L, view->cls.fullName().c_str()); lua_setfield(L, -2, "class");
    lua_pushstring(L, view->cls.namespaceName.c_str()); lua_setfield(L, -2, "namespace");
    lua_pushstring(L, view->cls.name.c_str()); lua_setfield(L, -2, "name");
    lua_newtable(L);
    int n = 0;
    for (const auto& f : view->fields) {
        lua_newtable(L);
        lua_pushstring(L, f.name.c_str()); lua_setfield(L, -2, "name");
        lua_pushinteger(L, f.offset); lua_setfield(L, -2, "offset");
        lua_pushstring(L, f.typeName.c_str()); lua_setfield(L, -2, "type");
        lua_pushstring(L, f.value.c_str()); lua_setfield(L, -2, "value");
        if (f.reference) { lua_pushinteger(L, static_cast<lua_Integer>(f.reference)); lua_setfield(L, -2, "reference"); }
        if (!f.referenceClass.empty()) { lua_pushstring(L, f.referenceClass.c_str()); lua_setfield(L, -2, "referenceClass"); }
        lua_rawseti(L, -2, ++n);
    }
    lua_setfield(L, -2, "fields");
    return 1;
}

// executeCodeEx for a native Linux game: the call service runs the function
// on one of the game's threads (System V: integer, pointer and string
// parameters; float and double go in registers it does not set).
int executeNative(lua_State* L, ProcessHandle& proc, uintptr_t address, int args, lua_Integer timeoutMs) {
    if (args - 3 > 8) return fail(L, "executeCodeEx: at most 8 parameters are supported for native games");
    std::array<uint64_t, 8> values{};
    uint8_t dataArguments = 0;
    std::vector<uint8_t> data;
    for (int i = 4, slot = 0; i <= args; ++i, ++slot) {
        int type = -1;
        int valueAt = i;
        if (lua_istable(L, i)) {
            lua_getfield(L, i, "type");
            type = static_cast<int>(luaL_optinteger(L, -1, 0));
            lua_pop(L, 1);
            lua_getfield(L, i, "value");
            valueAt = lua_gettop(L);
        }
        const int luaType = lua_type(L, valueAt);
        if (type < 0) type = luaType == LUA_TSTRING ? 3 : luaType == LUA_TNUMBER && !lua_isinteger(L, valueAt) ? 2 : 0;
        if (type == 1 || type == 2) {
            if (valueAt != i) lua_pop(L, 1);
            return fail(L, "executeCodeEx: float and double parameters are supported for Wine/Proton games only");
        }
        if (type == 3 || type == 4) {
            size_t length = 0;
            const char* text = lua_tolstring(L, valueAt, &length);
            values[slot] = data.size();
            dataArguments |= static_cast<uint8_t>(1u << slot);
            if (type == 3) {
                data.insert(data.end(), text, text + length);
                data.push_back(0);
            } else {   // wide string: UTF-32 on Linux (wchar_t)
                for (size_t k = 0; k < length;) {
                    uint32_t c = static_cast<unsigned char>(text[k]);
                    int extra = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc0 ? 1 : 0;
                    if (extra) c &= (0x3f >> extra);
                    ++k;
                    for (int e = 0; e < extra && k < length; ++e, ++k) c = c << 6 | (static_cast<unsigned char>(text[k]) & 0x3f);
                    for (int b = 0; b < 4; ++b) data.push_back(static_cast<uint8_t>(c >> (8 * b)));
                }
                for (int b = 0; b < 4; ++b) data.push_back(0);
            }
            while (data.size() % 8) data.push_back(0);
        } else {
            values[slot] = luaType == LUA_TBOOLEAN ? (lua_toboolean(L, valueAt) ? 1 : 0)
                                                   : static_cast<uint64_t>(lua_isinteger(L, valueAt) ? lua_tointeger(L, valueAt)
                                                                                                    : static_cast<lua_Integer>(lua_tonumber(L, valueAt)));
        }
        if (valueAt != i) lua_pop(L, 1);
    }
    const int timeout = timeoutMs <= 0 ? 60000 : static_cast<int>(std::min<lua_Integer>(timeoutMs, INT_MAX));
    auto result = os::callFunction(proc, address, values, dataArguments, std::move(data), timeout);
    if (!result) return fail(L, "executeCodeEx: " + result.error());
    lua_pushinteger(L, static_cast<lua_Integer>(*result));
    return 1;
}

// executeCodeEx(callmethod, timeout, address, param...) for a Windows game
// under Wine or Proton: calls `address` on the agent's thread in the game and
// returns its result (rax). A parameter is a number, a string, or
// {type=0 integer | 1 float | 2 double | 3 ascii string | 4 wide string,
// value=...}; up to six. The calling convention is Windows x64 (callmethod
// only matters for 32-bit code).
int l_executeCodeEx(lua_State* L) {
    auto* p = getProc(L);
    if (!p) return fail(L, "no process is opened");
    const int args = lua_gettop(L);
    lua_Integer timeoutMs = lua_isnoneornil(L, 2) ? -1 : luaL_checkinteger(L, 2);
    uintptr_t address = 0;
    if (lua_type(L, 3) == LUA_TSTRING) {
        if (auto* resolver = getResolver(L)) address = resolver->lookup(lua_tostring(L, 3));
    } else {
        address = static_cast<uintptr_t>(luaL_checkinteger(L, 3));
    }
    if (!address) return fail(L, "executeCodeEx: no address to call");
    if (p->targetDescription().runtime != TargetRuntime::Wine) return executeNative(L, *p, address, args, timeoutMs);
    if (args - 3 > 6) return fail(L, "executeCodeEx: at most 6 parameters are supported");
    auto agent = os::wineAgentAttach(p->pid());
    if (!agent) return fail(L, "executeCodeEx: " + agent.error());
    os::WineMono::Call call;
    call.function = address;
    auto toUtf16 = [](const std::string& utf8) {
        std::u16string out;
        for (size_t i = 0; i < utf8.size();) {
            uint32_t c = static_cast<unsigned char>(utf8[i]);
            int extra = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc0 ? 1 : 0;
            if (extra) c &= (0x3f >> extra);
            ++i;
            for (int k = 0; k < extra && i < utf8.size(); ++k, ++i) c = c << 6 | (static_cast<unsigned char>(utf8[i]) & 0x3f);
            if (c >= 0x10000) { c -= 0x10000; out.push_back(char16_t(0xd800 + (c >> 10))); out.push_back(char16_t(0xdc00 + (c & 0x3ff))); }
            else out.push_back(char16_t(c));
        }
        out.push_back(0);
        return out;
    };
    for (int i = 4, slot = 0; i <= args; ++i, ++slot) {
        int type = -1;
        int valueAt = i;
        if (lua_istable(L, i)) {
            lua_getfield(L, i, "type");
            type = static_cast<int>(luaL_optinteger(L, -1, 0));
            lua_pop(L, 1);
            lua_getfield(L, i, "value");
            valueAt = lua_gettop(L);
        }
        uint64_t value = 0;
        const int luaType = lua_type(L, valueAt);
        if (type < 0)   // guess from the value, as CE does
            type = luaType == LUA_TSTRING ? 3 : luaType == LUA_TNUMBER && !lua_isinteger(L, valueAt) ? 2 : 0;
        switch (type) {
        case 1: { float f = static_cast<float>(lua_tonumber(L, valueAt)); uint32_t bits; std::memcpy(&bits, &f, 4); value = bits; break; }
        case 2: { double d = lua_tonumber(L, valueAt); std::memcpy(&value, &d, 8); break; }
        case 3: case 4: {
            size_t length = 0;
            const char* text = lua_tolstring(L, valueAt, &length);
            const std::string utf8 = text ? std::string(text, length) : std::string();
            if (type == 3) value = (*agent)->putString(utf8);
            else { const auto wide = toUtf16(utf8); value = (*agent)->putBytes(wide.data(), wide.size() * 2); }
            if (!value) return fail(L, "executeCodeEx: the strings do not fit in the call area (16 KiB)");
            break;
        }
        default:
            value = luaType == LUA_TBOOLEAN ? (lua_toboolean(L, valueAt) ? 1 : 0)
                                            : static_cast<uint64_t>(lua_isinteger(L, valueAt) ? lua_tointeger(L, valueAt)
                                                                                             : static_cast<lua_Integer>(lua_tonumber(L, valueAt)));
        }
        if (valueAt != i) lua_pop(L, 1);
        call.args[slot] = value;
    }
    // nil or -1: CE waits without limit; a minute keeps a stuck call from
    // freezing Wolf CE for good.
    const auto timeout = std::chrono::milliseconds(timeoutMs <= 0 ? 60000 : timeoutMs);
    auto result = (*agent)->run({call}, timeout);
    if (!result) return fail(L, "executeCodeEx: " + result.error());
    lua_pushinteger(L, static_cast<lua_Integer>((*result)[0]));
    return 1;
}

// wolfceMonoClassInfo(class) -> {parent=, token=, flags=} (for the .NET
// data collector). IL2CPP: the parent by name; no token or flags.
int l_wolfceMonoClassInfo(lua_State* L) {
    const auto klass = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    os::WineMono::ClassInfo info;
    if (rt.il2cpp) {
        if (const Il2CppClassLayout* c = rt.il2cpp->classOf(klass); c && !c->parentName.empty()) {
            std::string ns, name;
            splitClassName(c->parentName, ns, name);
            info.parent = rt.il2cpp->findClass(ns, name);
        }
    } else {
        auto got = rt.mono->classInfo(klass);
        if (!got) return fail(L, got.error());
        info = *got;
    }
    lua_createtable(L, 0, 3);
    lua_pushinteger(L, static_cast<lua_Integer>(info.parent)); lua_setfield(L, -2, "parent");
    lua_pushinteger(L, info.token); lua_setfield(L, -2, "token");
    lua_pushinteger(L, info.flags); lua_setfield(L, -2, "flags");
    return 1;
}

// wolfceMonoMethodInfo({methods}) -> {{token=, flags=}, ...}
int l_wolfceMonoMethodInfo(lua_State* L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    std::vector<uintptr_t> methods;
    for (lua_Integer i = 1, n = luaL_len(L, 1); i <= n && i <= 100000; ++i) {
        lua_rawgeti(L, 1, i);
        methods.push_back(static_cast<uintptr_t>(lua_tointeger(L, -1)));
        lua_pop(L, 1);
    }
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    std::vector<os::WineMono::MethodInfo> info(methods.size());
    if (!rt.il2cpp && !methods.empty()) {
        auto got = rt.mono->methodInfo(methods);
        if (!got) return fail(L, got.error());
        info = std::move(*got);
    }
    lua_createtable(L, static_cast<int>(info.size()), 0);
    for (size_t i = 0; i < info.size(); ++i) {
        lua_createtable(L, 0, 2);
        lua_pushinteger(L, info[i].token); lua_setfield(L, -2, "token");
        lua_pushinteger(L, info[i].flags); lua_setfield(L, -2, "flags");
        lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1));
    }
    return 1;
}

// injectDotNetDLL(dllpath, "Namespace.Class", method, parameter[, timeoutMs])
// -> the int that `public static int method(string)` returned, or nil and why.
// Mono games: the assembly is loaded into the game's root domain.
int l_injectDotNetDLL(lua_State* L) {
    const std::string path = luaL_checkstring(L, 1);
    const std::string full = luaL_checkstring(L, 2);
    const std::string method = luaL_checkstring(L, 3);
    const std::string parameter = luaL_optstring(L, 4, "");
    const lua_Integer timeout = luaL_optinteger(L, 5, 15000);
    auto rt = runtime(L);
    if (!rt) return fail(L, rt.error);
    if (rt.il2cpp || !rt.mono) return fail(L, "injectDotNetDLL: an IL2CPP game cannot load .NET assemblies");
    std::string ns, klass;
    splitClassName(full, ns, klass);
    auto result = rt.mono->runAssemblyMethod(path, ns, klass, method, parameter,
                                             std::chrono::milliseconds(std::clamp<lua_Integer>(timeout <= 0 ? 15000 : timeout, 100, 600000)));
    if (!result) return fail(L, "injectDotNetDLL: " + result.error());
    lua_pushinteger(L, *result);
    return 1;
}

// reinitializeDotNetSymbolhandler([module]): "Class:Method" names are looked
// up when a script asks for them, so there is nothing to reload.
int l_reinitializeDotNetSymbolhandler(lua_State* L) {
    lua_pushboolean(L, 1);
    return 1;
}

// ── .NET (CoreCLR) games: the runtime's own library in wolfce-dotnet-helper ──

struct DacBox { std::unique_ptr<CoreClrDac> dac; };
constexpr const char* kDacMeta = "wolfce.dac";
constexpr const char* kDacKey = "wolfce_dac";

int dacGc(lua_State* L) {
    auto* box = static_cast<DacBox*>(luaL_checkudata(L, 1, kDacMeta));
    box->~DacBox();
    return 0;
}

void pushJson(lua_State* L, const json::Value& v, int depth = 0) {
    if (depth > 32) { lua_pushnil(L); return; }
    switch (v.type) {
    case json::Value::Type::Number: {
        const std::string& t = v.stringValue;
        if (!t.empty() && t.find_first_of(".eE") == std::string::npos)
            lua_pushinteger(L, static_cast<lua_Integer>(t[0] == '-' ? std::strtoll(t.c_str(), nullptr, 10)
                                                                   : static_cast<long long>(std::strtoull(t.c_str(), nullptr, 10))));
        else lua_pushnumber(L, std::strtod(t.c_str(), nullptr));
        break;
    }
    case json::Value::Type::String: lua_pushlstring(L, v.stringValue.data(), v.stringValue.size()); break;
    case json::Value::Type::Bool: lua_pushboolean(L, v.boolValue); break;
    case json::Value::Type::Array:
        lua_createtable(L, static_cast<int>(v.arrayValue.size()), 0);
        for (size_t i = 0; i < v.arrayValue.size(); ++i) {
            pushJson(L, v.arrayValue[i], depth + 1);
            lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1));
        }
        break;
    case json::Value::Type::Object:
        lua_createtable(L, 0, static_cast<int>(v.objectValue.size()));
        for (const auto& [key, value] : v.objectValue) {
            pushJson(L, value, depth + 1);
            lua_setfield(L, -2, key.c_str());
        }
        break;
    default: lua_pushnil(L); break;
    }
}

// The helper for the opened game, started on first use and kept with the
// Lua state (one per game).
CoreClrDac* dacFor(lua_State* L, std::string& error) {
    auto* p = getProc(L);
    if (!p) { error = "no process is opened"; return nullptr; }
    lua_getfield(L, LUA_REGISTRYINDEX, kDacKey);
    auto* box = static_cast<DacBox*>(luaL_testudata(L, -1, kDacMeta));
    lua_pop(L, 1);
    if (box && box->dac && box->dac->alive() && box->dac->gamePid() == p->pid()) return box->dac.get();
    auto started = CoreClrDac::start(*p);
    if (!started) { error = started.error(); return nullptr; }
    box = static_cast<DacBox*>(lua_newuserdata(L, sizeof(DacBox)));
    new (box) DacBox{std::move(*started)};
    if (luaL_newmetatable(L, kDacMeta)) { lua_pushcfunction(L, dacGc); lua_setfield(L, -2, "__gc"); }
    lua_setmetatable(L, -2);
    lua_setfield(L, LUA_REGISTRYINDEX, kDacKey);   // the old one, if any, is collected
    return box->dac.get();
}

// wolfceIsCoreClr() -> the opened game runs on .NET (CoreCLR)
int l_wolfceIsCoreClr(lua_State* L) {
    auto* p = getProc(L);
    lua_pushboolean(L, p && !coreClrRuntimePath(p->pid()).empty());
    return 1;
}

// wolfceDac(command) -> its result as Lua values, or nil and why
int l_wolfceDac(lua_State* L) {
    const std::string command = luaL_checkstring(L, 1);
    std::string error;
    CoreClrDac* dac = dacFor(L, error);
    if (!dac) { lua_pushnil(L); lua_pushstring(L, error.c_str()); return 2; }
    auto result = dac->command(command);
    if (!result) { lua_pushnil(L); lua_pushstring(L, result.error().c_str()); return 2; }
    pushJson(L, *result);
    return 1;
}

// wolfceObjectsWithHeader(methodTable[, limit]) -> addresses of live objects
// that start with it (a .NET object starts with its MethodTable, as a Mono
// object with its vtable).
int l_wolfceObjectsWithHeader(lua_State* L) {
    const auto header = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    const lua_Integer limit = luaL_optinteger(L, 2, 10000);
    auto* p = getProc(L);
    lua_newtable(L);
    if (!p || !header || limit <= 0) return 1;
    const auto objects = findMonoInstances(*p, header, static_cast<size_t>(std::min<lua_Integer>(limit, 1000000)));
    for (size_t i = 0; i < objects.size(); ++i) {
        lua_pushinteger(L, static_cast<lua_Integer>(objects[i]));
        lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1));
    }
    return 1;
}

// CE's DotNetDataCollector over the Mono (and IL2CPP) functions above. CE's
// own collector reads .NET Framework and .NET Core games through Microsoft's
// debugging library; here a Unity or other Mono game answers. Handles are
// Mono's: a domain, an image (ModuleHandle) and a class (TypeDefToken).
const char* kDotNetLua = R"lua(
local collector
local function names(klass)
  local ns, name = mono_class_getNamespace(klass) or '', mono_class_getName(klass) or ''
  return ns ~= '' and (ns .. '.' .. name) or name
end
local function fieldsOf(klass)
  local fields = {}
  for _, f in ipairs(mono_class_enumFields(klass, true) or {}) do
    fields[#fields + 1] = {Offset = f.offset, FieldType = f.monotype, Name = f.name,
                           Address = f.isStatic and f.staticAddress or nil, IsStatic = f.isStatic}
  end
  return fields
end
local function typeData(klass, start)
  if not klass or klass == 0 then return nil end
  return {StartAddress = start, ObjectType = 0x12, ElementType = 0, CountOffset = 0, ElementSize = 0,
          FirstElementOffset = 0, ClassName = names(klass), Fields = fieldsOf(klass)}
end
-- .NET (CoreCLR) games: the runtime's own library answers (wolfceDac).
local function dac(fmt, ...)
  local r, why = wolfceDac(string.format(fmt, ...))
  if r == nil then error('.NET: ' .. tostring(why), 3) end
  return r
end
local function coreclrTypeData(t, start)
  if not t then return nil end
  local fields = {}
  for i, f in ipairs(t.fields or {}) do
    fields[i] = {Offset = f.offset, FieldType = f.type, Name = f.name, IsStatic = f.static,
                 Address = (f.static and f.address ~= 0) and f.address or nil}
  end
  local isArray = (t.componentSize or 0) ~= 0 and (t.objectType or 0) == 3
  return {StartAddress = start, ObjectType = t.objectType or 0, ElementType = t.elementType or 0,
          CountOffset = isArray and 8 or 0, ElementSize = t.elementSize or t.componentSize or 0,
          FirstElementOffset = (isArray and start and t.arrayData and t.arrayData ~= 0) and (t.arrayData - start) or 0,
          ClassName = t.name, MethodTable = t.mt, Fields = fields}
end
local function coreclrCollector()
  local self = {}
  setmetatable(self, {__index = function(t, k) if k == 'Attached' then return wolfceDac('domains') ~= nil end end})
  function self.enumDomains()
    local out = {}
    for i, d in ipairs(dac('domains')) do out[i] = {DomainHandle = d.handle, Name = d.name} end
    return out
  end
  function self.enumModuleList(_, domain)
    local out = {}
    for i, m in ipairs(dac('modules')) do out[i] = {ModuleHandle = m.handle, BaseAddress = m.base, Name = m.name, FileName = m.path} end
    return out
  end
  function self.enumTypeDefs(_, module)
    local out = {}
    for i, t in ipairs(dac('types %x', module)) do
      out[i] = {TypeDefToken = t.token, Name = t.name, Flags = t.flags, Extends = t.extends, MethodTable = t.mt}
    end
    return out
  end
  function self.getTypeDefMethods(_, module, token)
    local out = {}
    for i, m in ipairs(dac('methods %x %x', module, token)) do
      out[i] = {MethodToken = m.token, Name = m.name, Attributes = m.attributes, ImplementationFlags = m.implFlags,
                ILCode = 0, NativeCode = m.code, SecondaryNativeCode = {}, MethodDesc = m.desc}
    end
    return out
  end
  function self.getTypeDefParent(_, module, token)
    local p = dac('parent %x %x', module, token)
    return {ModuleHandle = p.module, TypedefToken = p.token}
  end
  function self.getTypeDefData(_, module, token) return coreclrTypeData(dac('fields %x %x', module, token), nil) end
  function self.getMethodParameters(_, module, method) return {} end
  function self.getAddressData(_, address)
    local t = wolfceDac(string.format('object %x', address))
    return coreclrTypeData(t, address)
  end
  function self.enumAllObjectsOfType(_, module, token)
    local mt = dac('mt %x %x', module, token)
    if mt == 0 then return {} end
    return wolfceObjectsWithHeader(mt)
  end
  function self.enumAllObjects()
    error('enumAllObjects: walking every object is not supported; use enumAllObjectsOfType for a class', 2)
  end
  return self
end
local coreclr
function getDotNetDataCollector()
  if wolfceIsCoreClr() then
    coreclr = coreclr or coreclrCollector()
    return coreclr
  end
  if collector then return collector end
  local self = {}
  setmetatable(self, {__index = function(t, k)
    if k == 'Attached' then return getOpenedProcessID and getOpenedProcessID() ~= 0 and LaunchMonoDataCollector() ~= nil end
  end})
  function self.enumDomains()
    local out = {}
    for i, d in ipairs(mono_enumDomains() or {}) do out[i] = {DomainHandle = d, Name = i == 1 and 'Root Domain' or ('Domain ' .. i)} end
    return out
  end
  function self.enumModuleList(_, domain)
    local out = {}
    for i, image in ipairs(mono_enumImages() or {}) do
      out[i] = {ModuleHandle = image, BaseAddress = image, Name = mono_image_get_name(image) or ''}
    end
    return out
  end
  function self.enumTypeDefs(_, image)
    local out = {}
    for i, c in ipairs(mono_image_enumClasses(image) or {}) do
      local info = wolfceMonoClassInfo(c.class) or {}
      out[i] = {TypeDefToken = c.class, Name = c.namespace ~= '' and (c.namespace .. '.' .. c.classname) or c.classname,
                Flags = info.flags or 0, Extends = info.parent or 0, Token = info.token or 0}
    end
    return out
  end
  function self.getTypeDefMethods(_, image, klass)
    local methods, handles = mono_class_enumMethods(klass) or {}, {}
    for i, m in ipairs(methods) do handles[i] = m.method end
    local info = wolfceMonoMethodInfo(handles) or {}
    local out = {}
    for i, m in ipairs(methods) do
      local extra = info[i] or {}
      -- NativeCode only once the game has compiled it: compiling here would
      -- change the game. mono_compile_method gives it on request.
      out[i] = {MethodToken = m.method, Name = m.name, Attributes = extra.flags or 0, ImplementationFlags = 0,
                ILCode = 0, NativeCode = 0, SecondaryNativeCode = {}, Token = extra.token or 0}
    end
    return out
  end
  function self.getTypeDefParent(_, image, klass)
    local info = wolfceMonoClassInfo(klass) or {}
    return {ModuleHandle = image, TypedefToken = info.parent or 0}
  end
  function self.getTypeDefData(_, image, klass) return typeData(klass, 0) end
  function self.getMethodParameters(_, image, method) return {} end
  function self.getAddressData(_, address)
    local klass = mono_object_getClass(address)
    return typeData(klass, address)
  end
  function self.enumAllObjectsOfType(_, image, klass)
    return unityInstances(names(klass)) or {}
  end
  function self.enumAllObjects()
    error('enumAllObjects: walking every object is not supported; use enumAllObjectsOfType for a class', 2)
  end
  collector = self
  return self
end
for _, name in ipairs({'enumDomains', 'enumModuleList', 'enumTypeDefs', 'getTypeDefMethods', 'getTypeDefParent',
                       'getTypeDefData', 'getMethodParameters', 'getAddressData', 'enumAllObjectsOfType', 'enumAllObjects'}) do
  if _G[name] == nil then _G[name] = function(...) local c = getDotNetDataCollector(); return c[name](c, ...) end end
end
)lua";

} // namespace

void registerWineMonoBindings(lua_State* L) {
    // Only where nothing else defines them (a table's own Lua may, too).
    static const luaL_Reg functions[] = {
        {"LaunchMonoDataCollector", l_LaunchMonoDataCollector},
        {"mono_initialize", l_mono_initialize},
        {"mono_enumDomains", l_mono_enumDomains},
        {"mono_findClass", l_mono_findClass},
        {"mono_findMethod", l_mono_findMethod},
        {"mono_class_findMethod", l_mono_class_findMethod},
        {"mono_compile_method", l_mono_compile_method},
        {"mono_class_getStaticFieldAddress", l_mono_class_getStaticFieldAddress},
        {"executeCodeEx", l_executeCodeEx},
        // executeMethod(callmethod, timeout, address, instance, param...):
        // the instance is the first argument (this, in rcx on Windows x64),
        // so it is executeCodeEx with the instance first.
        {"executeMethod", l_executeCodeEx},
        {"mono_enumImages", l_mono_enumImages},
        {"mono_image_get_name", l_mono_image_get_name},
        {"mono_image_enumClasses", l_mono_image_enumClasses},
        {"mono_class_enumMethods", l_mono_class_enumMethods},
        {"mono_class_enumFields", l_mono_class_enumFields},
        {"mono_class_getName", l_mono_class_getName},
        {"mono_class_getNamespace", l_mono_class_getNamespace},
        {"mono_object_getClass", l_mono_object_getClass},
        {"il2cpp_viewObject", l_il2cpp_viewObject},
        {"injectDotNetDLL", l_injectDotNetDLL},
        {"reinitializeDotNetSymbolhandler", l_reinitializeDotNetSymbolhandler},
        {nullptr, nullptr},
    };
    for (const auto* f = functions; f->name; ++f) {
        lua_getglobal(L, f->name);
        const bool exists = !lua_isnil(L, -1);
        lua_pop(L, 1);
        if (exists) continue;
        lua_pushcfunction(L, f->func);
        lua_setglobal(L, f->name);
    }
    lua_register(L, "wolfceMonoClassInfo", l_wolfceMonoClassInfo);
    lua_register(L, "wolfceMonoMethodInfo", l_wolfceMonoMethodInfo);
    lua_register(L, "wolfceIsCoreClr", l_wolfceIsCoreClr);
    lua_register(L, "wolfceDac", l_wolfceDac);
    lua_register(L, "wolfceObjectsWithHeader", l_wolfceObjectsWithHeader);
    if (luaL_dostring(L, kDotNetLua) != LUA_OK) {
        std::fprintf(stderr, "dotnet lua: %s\n", lua_tostring(L, -1));
        lua_pop(L, 1);
    }
}

} // namespace ce

// More of Cheat Engine's global Lua functions (celua.txt), Qt-free:
//
//   getNextAllocNumber(script)       the next unused N in alloc(newmemN, ...)
//   loadLuaScriptsFromPath(path[, skipLoadOrder])
//                                    runs every .lua file of a folder (only
//                                    where dofile is allowed: it runs files)
//   createRipRelativeScanner(start, stop[, jumpsAndCalls])
//   createRipRelativeScanner(module[, jumpsAndCalls])
//                                    Count and Address[0..Count-1], each the
//                                    address of a rel32 field in an instruction
//   loadNewSymbols()                 reads the symbols of the modules again
//   detachIfPossible()               detaches the Lua debugger, when attached
//   debug_removeBreakpointByID(id)   CE's name for removing by the id that
//                                    debug_setBreakpoint returned
//   speak(text[, wait]), speakEnglish(text[, wait])
//                                    through speech-dispatcher (spd-say)
//   runCommand(program, args[, folder])
//                                    its output and exit code; it runs a
//                                    program, so only with unsafe Lua allowed
//   symbolHandlerAddModule(path, base)
//                                    the ELF symbols of a file at an address
//   getFunctionRange(address), isJumpDestination(address)
//                                    from symbol sizes, the x64 PE exception
//                                    table, or else a guess from the code
//   autoGuess(address[, nostring[, nodouble]]), onAutoGuess(function)
//                                    the value type the bytes there look
//                                    like; a registered function may change it
//   getHandleList([filter])          open file descriptors (Linux's handles)
//                                    from /proc, as CE's handle entries
//   getXBox360ControllerState([id]), getControllerState([id])
//                                    a controller's buttons, triggers and sticks
//                                    from evdev (core/gamepad), nil without one
//   setXBox360ControllerVibration(id, left, right)
//                                    its rumble motors (0..65535, 0 stops)
//   openFileAsProcess(file[, is64bit[, start]]), getOpenedFileSize(),
//   saveOpenedFile([file])           a file as the opened process (scans,
//                                    reads, writes), saved with unsafe Lua only
//   createThreadNewState(script)     the script in a new Lua state (no access to
//                                    this one's functions), as function(t);
//                                    its return value is the thread's Result
//   encodeFunction(f), encodeFunctionEx(script), decodeFunction(text)
//                                    a function as text (Lua bytecode, deflate,
//                                    CE's Base85) and back; decoding loads
//                                    bytecode, so only with unsafe Lua allowed
//   getPixel(x, y)                   the screen's colour there (X11), 0x00BBGGRR
//   keyDown(vk), keyUp(vk), doKeyPress(vk), setMousePos(x, y),
//   mouse_event(flags[, x, y, data])  simulated input through X11's XTEST
//                                    (core/x11_input), for X11 windows such as
//                                    Wine and Proton games
//   createRemoteThread(address[, parameter])
//                                    runs address(parameter) on one of the game's
//                                    threads; Result is its 32-bit return value
//                                    and waitForThread() returns at once (the call
//                                    has finished when this returns)
//   allocateSharedMemory(name[, size]), allocateSharedMemoryLocal(name[, size])
//                                    a named shared block (/dev/shm/wolfce-<name>,
//                                    4096 bytes unless given) mapped into the game
//                                    or into Wolf CE; the address there
//   createPipe(name), connectToPipe(name[, timeout])
//                                    CE's named pipes as local Unix sockets (an abstract
//                                    name, "wolfce-pipe-<name>", this user's processes
//                                    only): acceptConnection, read*/write* of bytes,
//                                    numbers and strings, Connected, Timeout, destroy
//   reinitializeSelfSymbolhandler()  Wolf CE's own symbols are read on demand: true
//   getCEServerPath()                where wolfce-cli (which serves ceserver) is
//   findWindow([class[, caption]]), getWindowCaption(w), getWindowClassName(w),
//   getWindowProcessID(w), getForegroundWindow(), getWindowlist([strings])
//                                    X11 top-level windows (core/x11_windows):
//                                    Wine and Proton games are X11 windows, also
//                                    on Wayland; native Wayland windows are not
#include "scripting/lua_bindings_internal.hpp"
#include "scripting/lua_engine.hpp"
#include "scripting/lua_safe.hpp"
#include "platform/linux/injector.hpp"
#include "core/target_capabilities.hpp"
#include "analysis/code_analysis.hpp"
#include "arch/disassembler.hpp"
#include "symbols/elf_symbols.hpp"
#include "core/gamepad.hpp"
#include "core/x11_windows.hpp"
#include "core/file_process.hpp"
#include "core/x11_input.hpp"
#include "core/table_files.hpp"
#include "core/write_log.hpp"

extern "C" {
#include <lua.h>
#include <lauxlib.h>
}

#include <algorithm>
#include <cctype>
#include <cmath>
#include <charconv>
#include <cerrno>
#include <fcntl.h>
#include <chrono>
#include <cstddef>
#include <climits>
#include <poll.h>
#include <dlfcn.h>
#include <sys/un.h>
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <array>
#include <sys/stat.h>
#include <sys/mman.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cstring>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <regex>
#include <set>
#include <sstream>
#include <optional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

extern char** environ;   // the process environment, for posix_spawnp

namespace ce::lua_detail {

namespace {

// A script given as a string, or as an object with a Text property (CE's
// TStrings, a memo's Lines).
std::string scriptText(lua_State* L, int index) {
    if (lua_type(L, index) == LUA_TSTRING) return lua_tostring(L, index);
    if (lua_istable(L, index) || lua_isuserdata(L, index)) {
        lua_getfield(L, index, "Text");
        std::string text = lua_isstring(L, -1) ? lua_tostring(L, -1) : "";
        lua_pop(L, 1);
        return text;
    }
    luaL_argerror(L, index, "a script (string or Strings object) expected");
    return {};
}

int l_getNextAllocNumber(lua_State* L) {
    const std::string script = scriptText(L, 1);
    static const std::regex allocName(R"(alloc\s*\(\s*newmem(\d+)\b)", std::regex::icase);
    std::set<long> used;
    for (auto it = std::sregex_iterator(script.begin(), script.end(), allocName); it != std::sregex_iterator(); ++it) {
        const std::string digits = (*it)[1].str();
        if (digits.size() <= 9) used.insert(std::stol(digits));
    }
    long next = 0;
    while (used.count(next)) ++next;
    lua_pushinteger(L, next);
    return 1;
}

int l_loadLuaScriptsFromPath(lua_State* L) {
    // It runs files from disk like dofile, so it follows dofile's rule.
    if (!luaUnsafeAllowed(L))
        return luaL_error(L, "loadLuaScriptsFromPath runs files from disk, which is off for tables; launch with "
                             "WOLFCE_LUA_ALLOW_UNSAFE=1 to allow it (see SECURITY.md)");
    namespace fs = std::filesystem;
    const fs::path folder = luaL_checkstring(L, 1);
    const bool skipLoadOrder = lua_toboolean(L, 2);
    std::error_code ec;
    if (!fs::is_directory(folder, ec)) return luaL_error(L, "loadLuaScriptsFromPath: '%s' is not a folder", folder.c_str());
    std::vector<fs::path> files;
    // loadOrder.txt lists the files to run first, one per line.
    if (!skipLoadOrder) {
        std::ifstream order(folder / "loadOrder.txt");
        for (std::string line; std::getline(order, line);) {
            while (!line.empty() && (line.back() == '\r' || std::isspace(static_cast<unsigned char>(line.back())))) line.pop_back();
            if (line.empty()) continue;
            const fs::path file = folder / line;
            if (fs::is_regular_file(file, ec)) files.push_back(file);
        }
    }
    std::vector<fs::path> rest;
    for (const auto& entry : fs::directory_iterator(folder, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        std::string extension = entry.path().extension().string();
        std::transform(extension.begin(), extension.end(), extension.begin(), [](unsigned char c) { return char(std::tolower(c)); });
        if (extension == ".lua" && std::find(files.begin(), files.end(), entry.path()) == files.end()) rest.push_back(entry.path());
    }
    std::sort(rest.begin(), rest.end());
    files.insert(files.end(), rest.begin(), rest.end());
    for (const auto& file : files) {
        if (luaL_loadfile(L, file.c_str()) != LUA_OK || lua_pcall(L, 0, 0, 0) != LUA_OK)
            return luaL_error(L, "%s", lua_tostring(L, -1));
    }
    lua_pushinteger(L, static_cast<lua_Integer>(files.size()));
    return 1;
}

int l_createRipRelativeScanner(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) return luaL_error(L, "createRipRelativeScanner: no process is opened");
    // The code is analysed by module (its data references must stay inside
    // it); a range keeps only the instructions in [start, stop).
    ModuleInfo range;
    uintptr_t start = 0, stop = UINTPTR_MAX;
    int flagIndex = 2;
    auto modules = proc->modules();
    if (lua_type(L, 1) == LUA_TSTRING) {
        const std::string name = lua_tostring(L, 1);
        bool found = false;
        for (const auto& module : modules) {
            const std::string base = std::filesystem::path(module.path.empty() ? module.name : module.path).filename().string();
            if (module.name == name || base == name) { range = module; found = true; break; }
        }
        if (!found) {
            // luaL_error does not return (longjmp): free the module list first.
            std::vector<ModuleInfo>().swap(modules);
            return luaL_error(L, "createRipRelativeScanner: no module named '%s'", lua_tostring(L, 1));
        }
    } else {
        start = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
        stop = static_cast<uintptr_t>(luaL_checkinteger(L, 2));
        if (stop <= start) return luaL_error(L, "createRipRelativeScanner: the stop address must be after the start");
        flagIndex = 3;
        bool found = false;
        for (const auto& module : modules)
            if (start >= module.base && start - module.base < module.size) { range = module; found = true; break; }
        if (!found) {   // not in a module: the region it is in
            auto region = proc->queryRegion(start);
            if (!region) return luaL_error(L, "createRipRelativeScanner: 0x%llx is not mapped", (unsigned long long)start);
            range.base = region->base;
            range.size = region->size;
            range.name = "range";
        }
    }
    const bool jumpsAndCalls = lua_toboolean(L, flagIndex);
    const auto machineArch = disassemblerArchFor(*proc, range.base);
    if (!machineArch) return luaL_error(L, "createRipRelativeScanner: %s", machineArch.error().c_str());
    const Arch arch = *machineArch;
    CodeAnalyzer analyzer(arch);
    Disassembler disassembler(arch);
    std::vector<uintptr_t> fields;
    for (const auto& ref : analyzer.dissectModule(*proc, range)) {
        if (ref.address < start || ref.address >= stop) continue;
        const bool rip = ref.type == RefType::RipRelative;
        if (!rip && !(jumpsAndCalls && (ref.type == RefType::Call || ref.type == RefType::Jump))) continue;
        uint8_t bytes[16] = {};
        auto read = proc->read(ref.address, bytes, sizeof(bytes));
        if (!read || !*read) continue;
        auto decoded = disassembler.disassemble(ref.address, {bytes, *read}, 1);
        if (decoded.empty()) continue;
        const auto& in = decoded.front();
        // The rel32 field: a rip-relative displacement, or a branch's 4-byte immediate.
        if (rip && in.dispSize == 4) fields.push_back(ref.address + in.dispOffset);
        else if (!rip && in.immSize == 4) fields.push_back(ref.address + in.immOffset);
    }
    std::sort(fields.begin(), fields.end());
    fields.erase(std::unique(fields.begin(), fields.end()), fields.end());
    lua_newtable(L);
    lua_pushinteger(L, static_cast<lua_Integer>(fields.size()));
    lua_setfield(L, -2, "Count");
    lua_createtable(L, 0, static_cast<int>(fields.size()));
    for (size_t i = 0; i < fields.size(); ++i) {
        lua_pushinteger(L, static_cast<lua_Integer>(fields[i]));
        lua_rawseti(L, -2, static_cast<lua_Integer>(i));   // CE's arrays start at 0
    }
    lua_setfield(L, -2, "Address");
    lua_pushcfunction(L, [](lua_State*) -> int { return 0; });   // CE objects have destroy()
    lua_setfield(L, -2, "destroy");
    return 1;
}

// dissectCodeReferences(module) or dissectCodeReferences(base, size): the
// calls, jumps, string and rip-relative references of the code there, as
// {from, to, kind ("call", "jump", "string", "riprel", ...), text}; nil and
// why when there is no process, module or mapping. getDissectCode is built
// on it.
int l_dissectCodeReferences(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) { lua_pushnil(L); lua_pushliteral(L, "no process is opened"); return 2; }
    ModuleInfo range;
    uintptr_t start = 0, stop = UINTPTR_MAX;
    const auto modules = proc->modules();
    bool found = false;
    if (lua_type(L, 1) == LUA_TSTRING) {
        const char* wanted = lua_tostring(L, 1);
        for (const auto& module : modules) {
            const std::string base = std::filesystem::path(module.path.empty() ? module.name : module.path).filename().string();
            if (module.name == wanted || base == wanted) { range = module; found = true; break; }
        }
        if (!found) { lua_pushnil(L); lua_pushliteral(L, "no module with that name"); return 2; }
    } else {
        start = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
        const lua_Integer size = luaL_checkinteger(L, 2);
        if (size <= 0) { lua_pushnil(L); lua_pushliteral(L, "the size must be positive"); return 2; }
        stop = start + static_cast<uintptr_t>(size);
        for (const auto& module : modules)
            if (start >= module.base && start - module.base < module.size) { range = module; found = true; break; }
        if (!found) {
            auto region = proc->queryRegion(start);
            if (!region) { lua_pushnil(L); lua_pushliteral(L, "that address is not mapped"); return 2; }
            range.base = region->base;
            range.size = region->size;
            range.name = "range";
        }
    }
    std::vector<CodeRef> refs;
    try {
        CodeAnalyzer analyzer(analyzerArchFor(*proc, range.base));
        refs = analyzer.dissectModule(*proc, range);
    } catch (const std::exception&) {
        lua_pushnil(L);
        lua_pushliteral(L, "the code there cannot be analysed");
        return 2;
    }
    lua_newtable(L);
    lua_Integer n = 0;
    for (const auto& ref : refs) {
        if (ref.address < start || ref.address >= stop) continue;
        const char* kind = ref.type == RefType::Call ? "call" : ref.type == RefType::Jump ? "jump" :
                           ref.type == RefType::String ? "string" : ref.type == RefType::Function ? "function" :
                           ref.type == RefType::RipRelative ? "riprel" : "pattern";
        lua_createtable(L, 0, 4);
        lua_pushinteger(L, static_cast<lua_Integer>(ref.address)); lua_setfield(L, -2, "from");
        lua_pushinteger(L, static_cast<lua_Integer>(ref.target)); lua_setfield(L, -2, "to");
        lua_pushstring(L, kind); lua_setfield(L, -2, "kind");
        lua_pushlstring(L, ref.text.data(), ref.text.size()); lua_setfield(L, -2, "text");
        lua_rawseti(L, -2, ++n);
    }
    return 1;
}

int l_loadNewSymbols(lua_State* L) {
    auto* resolver = getResolver(L);
    auto* proc = getProc(L);
    if (resolver && proc) {
        resolver->clear();
        resolver->loadProcess(*proc);
    }
    return 0;
}

int l_detachIfPossible(lua_State* L) {
    auto* engine = LuaEngine::instanceFromState(L);
    const bool detached = engine && engine->detachDebugger();
    lua_pushboolean(L, detached);
    return 1;
}

int l_debug_removeBreakpointByID(lua_State* L) {
    luaL_checkinteger(L, 1);
    return l_debug_removeBreakpoint(L);
}

// Runs `argv` without a shell. With `output`, its stdout and stderr are
// collected (up to 16 MiB) and it is waited for; without, it runs on its own
// unless `wait`. Returns the exit code, or -1 when it could not start.
int runProgram(const std::vector<std::string>& args, const char* folder, std::string* output, bool wait) {
    std::vector<char*> argv;
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    int pipeFds[2] = {-1, -1};
    if (output && ::pipe2(pipeFds, O_CLOEXEC) != 0) return -1;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    if (output) {
        posix_spawn_file_actions_adddup2(&actions, pipeFds[1], 1);
        posix_spawn_file_actions_adddup2(&actions, pipeFds[1], 2);
    } else {
        posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0);
        posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0);
    }
    if (folder && *folder) posix_spawn_file_actions_addchdir_np(&actions, folder);
    pid_t pid = -1;
    const int spawned = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    if (output) ::close(pipeFds[1]);
    if (spawned != 0) { if (output) ::close(pipeFds[0]); return -1; }
    if (output) {
        char buffer[4096];
        for (ssize_t n; (n = ::read(pipeFds[0], buffer, sizeof(buffer))) != 0;) {
            if (n < 0) { if (errno == EINTR) continue; break; }
            if (output->size() < (size_t(16) << 20)) output->append(buffer, static_cast<size_t>(n));
        }
        ::close(pipeFds[0]);
    }
    if (!output && !wait) {
        // Reaped in the background so no zombie is left.
        std::thread([pid] { int status; while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {} }).detach();
        return 0;
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

// ── compile(): C code as a library loaded into the game ─────────────────────
// CE compiles C with its own TinyCC into the game's memory. Wolf CE builds a
// shared library with the system's C compiler (CC, cc, gcc, clang or tcc,
// started without a shell) and loads it into the game as Inject Library
// does; the result is CE's table of symbol addresses. Include paths come
// from addCIncludePath; setCustomTCCParameters adds compiler options, which
// can run a compiler plugin, so only with unsafe Lua allowed.

constexpr const char* kIncludeKey = "wolfce_c_includes";
constexpr const char* kParamsKey = "wolfce_c_params";

std::vector<std::string> registryList(lua_State* L, const char* key) {
    std::vector<std::string> out;
    lua_getfield(L, LUA_REGISTRYINDEX, key);
    if (lua_istable(L, -1))
        for (lua_Integer i = 1, n = luaL_len(L, -1); i <= n; ++i) {
            lua_rawgeti(L, -1, i);
            if (lua_isstring(L, -1)) out.push_back(lua_tostring(L, -1));
            lua_pop(L, 1);
        }
    lua_pop(L, 1);
    return out;
}

void setRegistryList(lua_State* L, const char* key, const std::vector<std::string>& items) {
    lua_createtable(L, static_cast<int>(items.size()), 0);
    for (size_t i = 0; i < items.size(); ++i) {
        lua_pushstring(L, items[i].c_str());
        lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1));
    }
    lua_setfield(L, LUA_REGISTRYINDEX, key);
}

int l_addCIncludePath(lua_State* L) {
    auto list = registryList(L, kIncludeKey);
    const std::string path = luaL_checkstring(L, 1);
    if (std::find(list.begin(), list.end(), path) == list.end()) list.push_back(path);
    setRegistryList(L, kIncludeKey, list);
    return 0;
}

int l_removeCIncludePath(lua_State* L) {
    auto list = registryList(L, kIncludeKey);
    const std::string path = luaL_checkstring(L, 1);
    list.erase(std::remove(list.begin(), list.end(), path), list.end());
    setRegistryList(L, kIncludeKey, list);
    return 0;
}

int l_setCustomTCCParameters(lua_State* L) {
    const std::string text = luaL_checkstring(L, 1);
    if (!text.empty() && !luaUnsafeAllowed(L))
        return luaL_error(L, "setCustomTCCParameters: compiler options can load a compiler plugin. Only enable for "
                             "tables you trust by launching with WOLFCE_LUA_ALLOW_UNSAFE=1 (see SECURITY.md).");
    std::vector<std::string> params;
    std::istringstream in(text);
    for (std::string word; in >> word;) params.push_back(word);
    setRegistryList(L, kParamsKey, params);
    return 0;
}

int l_compileTCCLib(lua_State* L) {
    lua_pushboolean(L, 1);   // the system compiler brings its own runtime library
    return 1;
}

std::string findCompiler() {
    std::vector<std::string> names;
    if (const char* cc = std::getenv("CC"); cc && *cc && !std::strchr(cc, ' ')) names.push_back(cc);
    for (const char* n : {"cc", "gcc", "clang", "tcc"}) names.push_back(n);
    const char* path = std::getenv("PATH");
    std::istringstream dirs(path ? path : "/usr/bin:/bin");
    std::vector<std::string> folders;
    for (std::string dir; std::getline(dirs, dir, ':');) if (!dir.empty()) folders.push_back(dir);
    for (const auto& name : names) {
        if (name.find('/') != std::string::npos) { if (::access(name.c_str(), X_OK) == 0) return name; continue; }
        for (const auto& dir : folders)
            if (::access((dir + "/" + name).c_str(), X_OK) == 0) return dir + "/" + name;
    }
    return {};
}

// Builds the sources (each a C file path) into a shared library in `folder`;
// the library's path, or "" and the compiler's messages in `error`.
std::string buildLibrary(lua_State* L, const std::vector<std::string>& files, const std::string& folder, bool bits32,
                         std::string& error) {
    const std::string compiler = findCompiler();
    if (compiler.empty()) { error = "no C compiler found (install gcc, clang or tcc, or set CC)"; return {}; }
    const std::string out = folder + "/wolfce-c.so";
    std::vector<std::string> args{compiler, "-shared", "-fPIC", "-O2", "-w", "-o", out};
    if (bits32) args.push_back("-m32");
    for (const auto& include : registryList(L, kIncludeKey)) args.push_back("-I" + include);
    for (const auto& param : registryList(L, kParamsKey)) args.push_back(param);
    for (const auto& f : files) args.push_back(f);
    std::string output;
    const int code = runProgram(args, folder.c_str(), &output, true);
    if (code != 0 || ::access(out.c_str(), R_OK) != 0) {
        error = output.empty() ? "the compiler failed (" + compiler + ")" : output;
        if (error.size() > 4000) error.resize(4000);
        return {};
    }
    return out;
}

// name -> address of every symbol the library defines, at `base`.
void pushLibrarySymbols(lua_State* L, const std::string& path, uintptr_t base) {
    SymbolResolver symbols;
    symbols.loadModule(path, std::filesystem::path(path).filename().string(), base);
    lua_newtable(L);
    for (const auto& symbol : symbols.symbols()) {
        if (symbol.name.empty() || symbol.address < base) continue;
        lua_pushinteger(L, static_cast<lua_Integer>(symbol.address));
        lua_setfield(L, -2, symbol.name.c_str());
    }
}

// compile(text or {texts}, address, targetself) / compileFiles({files}, ...)
int compileWith(lua_State* L, bool files) {
    std::vector<std::string> sources;   // file contents or paths
    if (lua_istable(L, 1)) {
        for (lua_Integer i = 1, n = luaL_len(L, 1); i <= n; ++i) {
            lua_rawgeti(L, 1, i);
            if (!lua_isstring(L, -1)) { lua_pop(L, 1); lua_pushnil(L); lua_pushstring(L, "the list holds something that is not text"); return 2; }
            sources.push_back(lua_tostring(L, -1));
            lua_pop(L, 1);
        }
    } else {
        sources.push_back(luaL_checkstring(L, 1));
    }
    if (sources.empty()) { lua_pushnil(L); lua_pushstring(L, "nothing to compile"); return 2; }
    const bool self = lua_toboolean(L, 3);
    if (!lua_isnoneornil(L, 2) && lua_tointeger(L, 2) != 0) {
        lua_pushnil(L);
        lua_pushstring(L, "compile: compiling for a fixed address is not supported here; the code is loaded as a "
                          "library and the result gives where each symbol is");
        return 2;
    }
    if (self && !luaUnsafeAllowed(L))
        return luaL_error(L, "compile with targetself runs the code inside Wolf CE. Only enable for tables you trust "
                             "by launching with WOLFCE_LUA_ALLOW_UNSAFE=1 (see SECURITY.md).");
    auto* p = self ? nullptr : getProc(L);
    if (!self && !p) { lua_pushnil(L); lua_pushstring(L, "no process is opened"); return 2; }
    if (p && p->targetDescription().runtime == TargetRuntime::Wine) {
        lua_pushnil(L);
        lua_pushstring(L, "compile builds Linux libraries; a Windows game under Wine cannot load them");
        return 2;
    }
    char folderTemplate[] = "/tmp/wolfce-c-XXXXXX";
    if (!::mkdtemp(folderTemplate)) { lua_pushnil(L); lua_pushstring(L, "cannot make a folder in /tmp"); return 2; }
    const std::string folder = folderTemplate;
    std::vector<std::string> paths;
    size_t total = 0;
    for (size_t i = 0; i < sources.size(); ++i) {
        if (files) {
            checkLuaFileRead(L, sources[i].c_str());
            std::error_code ec;
            paths.push_back(std::filesystem::absolute(sources[i], ec).string());
            continue;
        }
        total += sources[i].size();
        if (total > (size_t(4) << 20)) { lua_pushnil(L); lua_pushstring(L, "the C code is larger than 4 MiB"); return 2; }
        const std::string file = folder + "/source" + std::to_string(i) + ".c";
        std::ofstream(file, std::ios::binary) << sources[i];
        paths.push_back(file);
    }
    std::string error;
    const bool bits32 = p && p->pointerWidth() == 4;
    const std::string library = buildLibrary(L, paths, folder, bits32, error);
    if (library.empty()) { lua_pushnil(L); lua_pushstring(L, error.c_str()); return 2; }
    if (self) {
        void* handle = ::dlopen(library.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!handle) { lua_pushnil(L); lua_pushstring(L, ::dlerror()); return 2; }
        SymbolResolver names;
        names.loadModule(library, "wolfce-c.so", 0);
        lua_newtable(L);
        for (const auto& symbol : names.symbols())
            if (void* at = ::dlsym(handle, symbol.name.c_str())) {
                lua_pushinteger(L, static_cast<lua_Integer>(reinterpret_cast<uintptr_t>(at)));
                lua_setfield(L, -2, symbol.name.c_str());
            }
        return 1;
    }
    // Into the game, as injectLibrary does; then where the loader put it.
    lua_pushcfunction(L, l_injectLibrary);
    lua_pushstring(L, library.c_str());
    lua_call(L, 1, 2);
    if (lua_isnil(L, -2)) {
        lua_pushfstring(L, "compile: the library did not load in the game: %s", lua_tostring(L, -1));
        lua_pushnil(L);
        lua_insert(L, -2);
        return 2;
    }
    lua_pop(L, 2);
    uintptr_t base = 0;
    for (const auto& m : p->modules())
        if (m.path.ends_with(library) && (!base || m.base < base)) base = m.base;   // a container's path ends the same
    if (!base) { lua_pushnil(L); lua_pushstring(L, "compile: the library loaded but its address was not found"); return 2; }
    pushLibrarySymbols(L, library, base);
    return 1;
}
int l_compile(lua_State* L) { return compileWith(L, false); }
int l_compileFiles(lua_State* L) { return compileWith(L, true); }

// getWriteLog(): CE's write log over core/write_log (status, logsize,
// getLog()). wolfceWriteLog(status, size) sets and reads it.
int l_wolfceWriteLog(lua_State* L) {
    if (lua_isboolean(L, 1)) writelog::setEnabled(lua_toboolean(L, 1));
    if (lua_isinteger(L, 2)) writelog::setSize(static_cast<size_t>(std::max<lua_Integer>(1, lua_tointeger(L, 2))));
    lua_pushboolean(L, writelog::enabled());
    lua_pushinteger(L, static_cast<lua_Integer>(writelog::size()));
    return 2;
}

int l_wolfceWriteLogEntries(lua_State* L) {
    const auto entries = writelog::entries();
    lua_createtable(L, static_cast<int>(entries.size()), 0);
    auto bytes = [&](const std::vector<uint8_t>& data) {
        lua_createtable(L, static_cast<int>(data.size()), 0);
        for (size_t i = 0; i < data.size(); ++i) { lua_pushinteger(L, data[i]); lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1)); }
    };
    for (size_t i = 0; i < entries.size(); ++i) {
        lua_createtable(L, 0, 3);
        lua_pushinteger(L, static_cast<lua_Integer>(entries[i].address)); lua_setfield(L, -2, "address");
        bytes(entries[i].original); lua_setfield(L, -2, "original");
        bytes(entries[i].written); lua_setfield(L, -2, "new");
        lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1));
    }
    return 1;
}

const char* kWriteLogLua = R"lua(
local set, entries = wolfceWriteLog, wolfceWriteLogEntries
local log = setmetatable({}, {
  __index = function(t, k)
    if k == 'status' or k == 'Status' then return (set()) end
    if k == 'logsize' or k == 'LogSize' then local _, n = set(); return n end
    if k == 'getLog' then return function() return entries() end end
  end,
  __newindex = function(t, k, v)
    if k == 'status' or k == 'Status' then set(v and true or false)
    elseif k == 'logsize' or k == 'LogSize' then set(nil, math.tointeger(v) or 250) end
  end})
function getWriteLog() return log end
)lua";

int speakWith(lua_State* L, bool english) {
    const char* text = luaL_checkstring(L, 1);
    const bool wait = lua_toboolean(L, 2);
    std::vector<std::string> args{"spd-say"};
    if (wait) args.push_back("--wait");
    if (english) { args.push_back("-l"); args.push_back("en"); }
    args.push_back("--");
    args.push_back(text);
    lua_pushboolean(L, runProgram(args, nullptr, nullptr, wait) == 0);
    return 1;
}
int l_speak(lua_State* L) { return speakWith(L, false); }
int l_speakEnglish(lua_State* L) { return speakWith(L, true); }

// The program (argument 1) and its arguments (argument 2: a table, or one
// string split at spaces with "double quotes" keeping one argument).
std::vector<std::string> commandArguments(lua_State* L) {
    std::vector<std::string> args{luaL_checkstring(L, 1)};
    if (lua_istable(L, 2)) {
        for (lua_Integer i = 1;; ++i) {
            lua_rawgeti(L, 2, i);
            if (lua_isnil(L, -1)) { lua_pop(L, 1); break; }
            args.push_back(luaL_checkstring(L, -1));
            lua_pop(L, 1);
        }
    } else if (lua_isstring(L, 2)) {
        std::string text = lua_tostring(L, 2), current;
        bool quoted = false, any = false;
        for (char c : text) {
            if (c == '"') { quoted = !quoted; any = true; continue; }
            if (c == ' ' && !quoted) { if (any) args.push_back(current); current.clear(); any = false; continue; }
            current += c; any = true;
        }
        if (any) args.push_back(current);
    }
    return args;
}

// createProcess(path, parameters, debug, breakOnEntry): starts a program and
// opens it, as CE does; it runs a program, so only with unsafe Lua allowed.
// The program is started from a short-lived child, so it is not Wolf CE's
// child (nothing here waits for it, and the debugger's waits see only it as
// a tracee). debug starts the Lua debugger on it; breakOnEntry is not
// supported (the program is already running when it is opened).
int l_createProcess(lua_State* L) {
    if (!luaUnsafeAllowed(L))
        return luaL_error(L, "createProcess runs programs, which is off for tables; launch with "
                             "WOLFCE_LUA_ALLOW_UNSAFE=1 to allow it (see SECURITY.md)");
    const std::vector<std::string> args = commandArguments(L);
    const bool debug = lua_toboolean(L, 3);
    std::vector<char*> argv;
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    // fds: the program's pid from the helper. failed: errno from a failed
    // exec (close-on-exec, so end of file means the program started).
    int fds[2], failed[2];
    if (::pipe2(fds, O_CLOEXEC) != 0) return luaL_error(L, "createProcess: no pipe");
    if (::pipe2(failed, O_CLOEXEC) != 0) { ::close(fds[0]); ::close(fds[1]); return luaL_error(L, "createProcess: no pipe"); }
    // Only async-signal-safe calls after fork: Wolf CE has many threads.
    const pid_t helper = ::fork();
    if (helper == 0) {
        const pid_t pid = ::fork();
        if (pid == 0) {
            const int null = ::open("/dev/null", O_WRONLY);
            if (null >= 0) { ::dup2(null, 1); ::dup2(null, 2); }
            ::execvp(argv[0], argv.data());
            const int error = errno;
            (void)!::write(failed[1], &error, sizeof(error));
            ::_exit(127);
        }
        (void)!::write(fds[1], &pid, sizeof(pid));
        ::_exit(0);
    }
    ::close(fds[1]);
    ::close(failed[1]);
    pid_t pid = -1;
    if (helper > 0) {
        if (::read(fds[0], &pid, sizeof(pid)) != static_cast<ssize_t>(sizeof(pid))) pid = -1;
        while (::waitpid(helper, nullptr, 0) < 0 && errno == EINTR) {}
        int error = 0;
        ssize_t n;
        while ((n = ::read(failed[0], &error, sizeof(error))) < 0 && errno == EINTR) {}
        if (n > 0) pid = -1;
    }
    ::close(fds[0]);
    ::close(failed[0]);
    if (pid <= 0) { lua_pushnil(L); lua_pushfstring(L, "createProcess: '%s' could not be started", args[0].c_str()); return 2; }
    lua_getglobal(L, "openProcess");
    if (lua_isfunction(L, -1)) {
        lua_pushinteger(L, pid);
        lua_call(L, 1, 0);
    } else {
        lua_pop(L, 1);
    }
    if (debug) {
        lua_getglobal(L, "debugProcess");
        if (lua_isfunction(L, -1)) lua_call(L, 0, 0); else lua_pop(L, 1);
    }
    lua_pushinteger(L, pid);
    return 1;
}

// debugProcess(interface): starts the Lua debugger on the opened process
// (the interface number is not needed: there is one, over ptrace).
int l_debugProcess(lua_State* L) {
    auto* eng = ce::LuaEngine::instanceFromState(L);
    if (!eng || !getProc(L)) { lua_pushboolean(L, 0); lua_pushstring(L, "no process is opened"); return 2; }
    if (!eng->debugSession()) {
        lua_pushboolean(L, 0);
        lua_pushstring(L, ce::targetOperationError(*getProc(L), ce::TargetFeature::Debugger).c_str());
        return 2;
    }
    lua_pushboolean(L, 1);
    return 1;
}

int l_runCommand(lua_State* L) {
    if (!luaUnsafeAllowed(L))
        return luaL_error(L, "runCommand runs programs, which is off for tables; launch with WOLFCE_LUA_ALLOW_UNSAFE=1 "
                             "to allow it (see SECURITY.md)");
    const std::vector<std::string> args = commandArguments(L);
    std::string output;
    const int code = runProgram(args, luaL_optstring(L, 3, nullptr), &output, true);
    if (code < 0 && output.empty()) return luaL_error(L, "runCommand: '%s' could not be started", args[0].c_str());
    lua_pushlstring(L, output.data(), output.size());
    lua_pushinteger(L, code);
    return 2;
}

int l_symbolHandlerAddModule(lua_State* L) {
    const char* path = luaL_checkstring(L, 1);
    const auto base = static_cast<uintptr_t>(luaL_checkinteger(L, 2));
    checkLuaFileRead(L, path);
    auto* resolver = getResolver(L);
    if (!resolver) { lua_pushboolean(L, false); return 1; }
    resolver->loadModule(path, std::filesystem::path(path).filename().string(), base);
    lua_pushboolean(L, true);
    return 1;
}

// Where a function starts and ends, best source first:
// 1. a symbol with a size (ELF .symtab/.dynsym) that covers the address;
// 2. the x64 PE exception table (.pdata: RUNTIME_FUNCTION Begin/End), which
//    every Windows x64 game has, also under Wine and Proton;
// 3. a guess for x86: a start is a 16-byte boundary right after int3/nop
//    padding or a ret, from which the code decodes into `address`, and the
//    end the first ret or jmp followed by padding.
struct FunctionGuess { uintptr_t start = 0, stop = 0; };   // stop: the last byte

std::optional<FunctionGuess> fromSymbols(const SymbolResolver* resolver, uintptr_t address) {
    if (!resolver) return std::nullopt;
    std::optional<FunctionGuess> best;
    for (const auto& symbol : resolver->symbols()) {
        if (!symbol.size || address < symbol.address || address - symbol.address >= symbol.size) continue;
        if (!best || symbol.size < best->stop - best->start + 1) best = FunctionGuess{symbol.address, symbol.address + symbol.size - 1};
    }
    return best;
}

std::optional<FunctionGuess> fromPdata(ProcessHandle& proc, uintptr_t address) {
    for (const auto& module : proc.modules()) {
        if (address < module.base || address - module.base >= module.size) continue;
        auto read32 = [&](uintptr_t at) -> std::optional<uint32_t> {
            uint32_t v = 0;
            auto r = proc.read(at, &v, 4);
            return r && *r == 4 ? std::optional<uint32_t>(v) : std::nullopt;
        };
        uint16_t mz = 0, magic = 0;
        if (auto r = proc.read(module.base, &mz, 2); !r || *r != 2 || mz != 0x5A4D) continue;
        auto peOffset = read32(module.base + 0x3C);
        if (!peOffset || *peOffset > 0x1000 || read32(module.base + *peOffset) != std::optional<uint32_t>(0x4550)) continue;
        const uintptr_t optional = module.base + *peOffset + 24;
        if (auto r = proc.read(optional, &magic, 2); !r || *r != 2 || magic != 0x20B) continue;   // PE32+ only
        auto rva = read32(optional + 112 + 3 * 8), size = read32(optional + 112 + 3 * 8 + 4);  // IMAGE_DIRECTORY_ENTRY_EXCEPTION
        if (!rva || !size || !*rva || *size < 12 || *size > (64u << 20)) continue;
        const uint32_t target = static_cast<uint32_t>(address - module.base);
        size_t lo = 0, hi = *size / 12;
        while (lo < hi) {   // the table is sorted by BeginAddress
            const size_t mid = (lo + hi) / 2;
            uint32_t entry[2] = {};
            auto r = proc.read(module.base + *rva + mid * 12, entry, sizeof(entry));
            if (!r || *r != sizeof(entry)) return std::nullopt;
            if (target < entry[0]) hi = mid;
            else if (target >= entry[1]) lo = mid + 1;
            else return FunctionGuess{module.base + entry[0], module.base + entry[1] - 1};
        }
        return std::nullopt;
    }
    return std::nullopt;
}

std::optional<FunctionGuess> fromCode(ProcessHandle& proc, uintptr_t address) {
    const auto machineArch = disassemblerArchFor(proc, address);
    if (!machineArch) return std::nullopt;   // a machine with no disassembler
    const Arch arch = *machineArch;
    if (arch != Arch::X86_64 && arch != Arch::X86_32) return std::nullopt;
    constexpr size_t kBack = 0x10000, kForward = 0x10000;
    const uintptr_t from = address > kBack ? address - kBack : 0;
    std::vector<uint8_t> code(kBack + kForward);
    auto read = proc.read(from, code.data(), code.size());
    if (!read || *read <= address - from) return std::nullopt;
    code.resize(*read);
    const size_t at = address - from;
    Disassembler disassembler(arch);
    auto padding = [](uint8_t b) { return b == 0xCC || b == 0x90; };
    std::optional<FunctionGuess> guess;
    for (size_t candidate = at & ~size_t(15); candidate >= 16 && at - candidate < kBack; candidate -= 16) {
        const uint8_t before = code[candidate - 1];
        if (!(padding(before) || before == 0xC3) || padding(code[candidate])) continue;
        size_t offset = candidate;   // decode from the candidate: `address` must start an instruction
        while (offset < at) {
            auto in = disassembler.disassemble(from + offset, {code.data() + offset, std::min<size_t>(16, code.size() - offset)}, 1);
            if (in.empty() || !in.front().size) break;
            offset += in.front().size;
        }
        if (offset != at) continue;
        guess = FunctionGuess{from + candidate, 0};
        break;
    }
    if (!guess) return std::nullopt;
    for (size_t offset = at; offset < code.size();) {
        auto in = disassembler.disassemble(from + offset, {code.data() + offset, std::min<size_t>(16, code.size() - offset)}, 1);
        if (in.empty() || !in.front().size) break;
        const auto& i = in.front();
        offset += i.size;
        const bool leaves = i.mnemonic == "ret" || i.mnemonic == "retn" || i.mnemonic == "jmp";
        if (leaves && (offset >= code.size() || padding(code[offset]))) { guess->stop = from + offset - 1; break; }
    }
    if (!guess->stop) return std::nullopt;
    return guess;
}

std::optional<FunctionGuess> guessFunction(lua_State* L, ProcessHandle& proc, uintptr_t address) {
    if (auto exact = fromSymbols(getResolver(L), address)) return exact;
    if (auto exact = fromPdata(proc, address)) return exact;
    return fromCode(proc, address);
}

int l_getFunctionRange(lua_State* L) {
    auto* proc = getProc(L);
    const auto address = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    auto guess = proc ? guessFunction(L, *proc, address) : std::nullopt;
    if (!guess) { lua_pushnil(L); return 1; }
    lua_pushinteger(L, static_cast<lua_Integer>(guess->start));
    lua_pushinteger(L, static_cast<lua_Integer>(guess->stop));
    return 2;
}

int l_isJumpDestination(lua_State* L) {
    auto* proc = getProc(L);
    const auto address = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    auto guess = proc ? guessFunction(L, *proc, address) : std::nullopt;
    const auto machineArch = guess ? disassemblerArchFor(*proc, address) : std::expected<Arch, std::string>(std::unexpected(std::string()));
    if (!guess || !machineArch) { lua_pushboolean(L, false); return 1; }
    const Arch arch = *machineArch;
    std::vector<uint8_t> code(guess->stop - guess->start + 1);
    auto read = proc->read(guess->start, code.data(), code.size());
    bool jumpedTo = false;
    if (read && *read == code.size()) {
        Disassembler disassembler(arch);
        for (const auto& in : disassembler.disassemble(guess->start, {code.data(), code.size()})) {
            if (in.mnemonic.empty() || in.mnemonic[0] != 'j' || !in.immSize) continue;
            // A direct jump's target: the end of the instruction plus its relative immediate.
            int64_t rel = 0;
            if (in.immSize == 1) rel = static_cast<int8_t>(in.bytes[in.immOffset]);
            else if (in.immSize == 4) { int32_t v; std::memcpy(&v, in.bytes.data() + in.immOffset, 4); rel = v; }
            else continue;
            if (in.address + in.size + rel == address) { jumpedTo = true; break; }
        }
    }
    lua_pushboolean(L, jumpedTo);
    return 1;
}

// getModulePreference() and setModulePreference(module or {modules}): which
// modules' symbols win when a name is in several. One name goes first in the
// list; a table replaces it.
int l_getModulePreference(lua_State* L) {
    auto* resolver = getResolver(L);
    lua_newtable(L);
    if (!resolver) return 1;
    lua_Integer i = 0;
    for (const auto& module : resolver->modulePreference()) {
        lua_pushstring(L, module.c_str());
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}
int l_setModulePreference(lua_State* L) {
    auto* resolver = getResolver(L);
    if (!resolver) return 0;
    std::vector<std::string> modules;
    if (lua_istable(L, 1)) {
        for (lua_Integer i = 1;; ++i) {
            lua_rawgeti(L, 1, i);
            if (lua_isnil(L, -1)) { lua_pop(L, 1); break; }
            modules.push_back(luaL_checkstring(L, -1));
            lua_pop(L, 1);
        }
    } else {
        std::string first = luaL_checkstring(L, 1);
        modules = resolver->modulePreference();
        std::string key = first;
        for (auto& c : key) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        key = key.substr(0, key.find('.'));
        modules.erase(std::remove(modules.begin(), modules.end(), key), modules.end());
        modules.insert(modules.begin(), first);
    }
    resolver->setModulePreference(std::move(modules));
    return 0;
}

// ── autoGuess ──

constexpr int kVtDword = 2, kVtQword = 3, kVtSingle = 4, kVtDouble = 5, kVtString = 6;
constexpr int kVtPointer = 12;   // CE's vtPointer

bool plausibleReal(double value) {
    const double magnitude = std::fabs(value);
    return std::isfinite(value) && magnitude >= 1e-4 && magnitude < 1e8;
}

}   // namespace

// The type the bytes at an address look like, as CE's autoGuess: text, a
// pointer into the target's memory, a float or double with a plausible
// magnitude, or else a whole number. A guess, as CE says.
int guessValueType(ProcessHandle* process, uintptr_t address, bool noString, bool noDouble) {
    uint8_t bytes[16] = {};
    if (!process || !readExact(process, address, bytes, 8)) return kVtDword;
    if (!noString) {
        // Four printable characters in a row, then more text or the end.
        size_t printable = 0;
        while (printable < 8 && bytes[printable] >= 0x20 && bytes[printable] < 0x7F) ++printable;
        if (printable >= 4 && (printable == 8 || bytes[printable] == 0)) return kVtString;
    }
    uint32_t dword;
    uint64_t qword;
    std::memcpy(&dword, bytes, 4);
    std::memcpy(&qword, bytes, 8);
    const size_t width = process->pointerWidth(address);
    const uint64_t pointer = width == 4 ? dword : qword;
    if (pointer >= 0x10000) {
        auto region = process->queryRegion(static_cast<uintptr_t>(pointer));
        if (region && region->base <= pointer && pointer - region->base < region->size &&
            (static_cast<uint32_t>(region->protection) & static_cast<uint32_t>(MemProt::Read)))
            return kVtPointer;
    }
    if (dword < 0x100000) return kVtDword;   // a small whole number, also as a float bit pattern
    float single;
    double real;
    std::memcpy(&single, bytes, 4);
    std::memcpy(&real, bytes, 8);
    if (plausibleReal(single)) return kVtSingle;
    if (!noDouble && plausibleReal(real)) return kVtDouble;
    if (width == 8 && (qword >> 32) != 0 && (qword >> 32) < 0x100000) return kVtQword;
    return kVtDword;
}

namespace {

constexpr const char* kAutoGuessHook = "cecore.onAutoGuess";

int l_autoGuess(lua_State* L) {
    const uintptr_t address = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    const bool noString = lua_toboolean(L, 2), noDouble = lua_toboolean(L, 3);
    int type = guessValueType(getProc(L), address, noString, noDouble);
    // onAutoGuess(function(address, ceguess) return vartype end) may change it.
    lua_getfield(L, LUA_REGISTRYINDEX, kAutoGuessHook);
    if (lua_isfunction(L, -1)) {
        lua_pushinteger(L, static_cast<lua_Integer>(address));
        lua_pushinteger(L, type);
        lua_call(L, 2, 1);
        if (lua_isinteger(L, -1)) type = static_cast<int>(lua_tointeger(L, -1));
    }
    lua_pop(L, 1);
    lua_pushinteger(L, type);
    return 1;
}

int l_onAutoGuess(lua_State* L) {
    if (!lua_isnoneornil(L, 1)) luaL_checktype(L, 1, LUA_TFUNCTION);
    lua_settop(L, 1);
    lua_setfield(L, LUA_REGISTRYINDEX, kAutoGuessHook);
    return 0;
}

// ── getHandleList ──

struct HandleEntry {
    pid_t pid;
    int fd;
    std::string target;
    int access;   // O_RDONLY, O_WRONLY or O_RDWR
};

void collectHandles(pid_t pid, std::vector<HandleEntry>& out, size_t cap) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path folder = fs::path("/proc") / std::to_string(pid) / "fd";
    for (fs::directory_iterator it(folder, ec), end; !ec && it != end && out.size() < cap; it.increment(ec)) {
        const std::string name = it->path().filename().string();
        int fd = -1;
        if (std::from_chars(name.data(), name.data() + name.size(), fd).ec != std::errc{}) continue;
        std::error_code linkError;
        const std::string target = fs::read_symlink(it->path(), linkError).string();
        int access = 0;
        std::ifstream info(fs::path("/proc") / std::to_string(pid) / "fdinfo" / name);
        for (std::string line; std::getline(info, line);)
            if (line.rfind("flags:", 0) == 0) { access = static_cast<int>(std::strtol(line.c_str() + 6, nullptr, 8) & O_ACCMODE); break; }
        out.push_back({pid, fd, linkError ? std::string() : target, access});
    }
}

// getHandleList(filter OPTIONAL): 0 every process this user may read, 1 the
// target's, 2 the ones (in any process) that open the target's /proc files,
// 3 Wolf CE's own. Each entry: ProcessID, HandleValue (the descriptor),
// Name (what it refers to), GrantedAccess (0 read, 1 write, 2 both),
// ObjectTypeIndex, HandleAttributes and Object (0, Windows only).
int l_getHandleList(lua_State* L) {
    const lua_Integer filter = luaL_optinteger(L, 1, 0);
    if (filter < 0 || filter > 3) return luaL_argerror(L, 1, "0 to 3");
    const pid_t target = getProc(L) ? getProc(L)->pid() : 0;
    if ((filter == 1 || filter == 2) && target <= 0) { lua_newtable(L); return 1; }
    constexpr size_t kCap = 1u << 16;
    std::vector<HandleEntry> handles;
    std::vector<pid_t> pids;
    if (filter == 1) pids.push_back(target);
    else if (filter == 3) pids.push_back(getpid());
    else {
        std::error_code ec;
        for (std::filesystem::directory_iterator it("/proc", ec), end; !ec && it != end; it.increment(ec)) {
            const std::string name = it->path().filename().string();
            pid_t pid = 0;
            if (std::from_chars(name.data(), name.data() + name.size(), pid).ec == std::errc{} && pid > 0) pids.push_back(pid);
        }
    }
    for (pid_t pid : pids) collectHandles(pid, handles, kCap);
    if (filter == 2) {
        const std::string prefix = "/proc/" + std::to_string(target) + "/";
        handles.erase(std::remove_if(handles.begin(), handles.end(),
                                     [&](const HandleEntry& h) { return h.target.rfind(prefix, 0) != 0; }),
                      handles.end());
    }
    lua_createtable(L, static_cast<int>(std::min<size_t>(handles.size(), 1u << 20)), 0);
    lua_Integer index = 1;
    for (const auto& h : handles) {
        lua_createtable(L, 0, 7);
        lua_pushinteger(L, h.pid); lua_setfield(L, -2, "ProcessID");
        lua_pushinteger(L, h.fd); lua_setfield(L, -2, "HandleValue");
        lua_pushlstring(L, h.target.data(), h.target.size()); lua_setfield(L, -2, "Name");
        lua_pushinteger(L, h.access); lua_setfield(L, -2, "GrantedAccess");
        lua_pushinteger(L, 0); lua_setfield(L, -2, "ObjectTypeIndex");
        lua_pushinteger(L, 0); lua_setfield(L, -2, "HandleAttributes");
        lua_pushinteger(L, 0); lua_setfield(L, -2, "Object");
        lua_rawseti(L, -2, index++);
    }
    return 1;
}

// ── Controllers ──

// The table CE's getXBox360ControllerState returns, from a snapshot.
void pushControllerState(lua_State* L, int id, const ControllerSnapshot& snap, lua_Integer packet) {
    lua_createtable(L, 0, 32);
    lua_pushinteger(L, id); lua_setfield(L, -2, "ControllerID");
    lua_pushinteger(L, packet); lua_setfield(L, -2, "PacketNumber");
    struct Named { const char* name; PadButton button; };
    static const Named buttons[] = {
        {"GAMEPAD_DPAD_UP", PadButton::Up}, {"GAMEPAD_DPAD_DOWN", PadButton::Down}, {"GAMEPAD_DPAD_LEFT", PadButton::Left},
        {"GAMEPAD_DPAD_RIGHT", PadButton::Right}, {"GAMEPAD_START", PadButton::Start}, {"GAMEPAD_BACK", PadButton::Back},
        {"GAMEPAD_LEFT_THUMB", PadButton::LStick}, {"GAMEPAD_RIGHT_THUMB", PadButton::RStick},
        {"GAMEPAD_LEFT_SHOULDER", PadButton::LB}, {"GAMEPAD_RIGHT_SHOULDER", PadButton::RB},
        {"GAMEPAD_A", PadButton::A}, {"GAMEPAD_B", PadButton::B}, {"GAMEPAD_X", PadButton::X}, {"GAMEPAD_Y", PadButton::Y},
        {"GAMEPAD_GUIDE", PadButton::Guide}};
    for (const auto& b : buttons) { lua_pushboolean(L, snap.held[static_cast<int>(b.button)]); lua_setfield(L, -2, b.name); }
    // Not read from evdev yet: present, and false, as on a pad without them.
    for (const char* name : {"GAMEPAD_MISC1", "GAMEPAD_PADDLE1", "GAMEPAD_PADDLE2", "GAMEPAD_PADDLE3", "GAMEPAD_PADDLE4"}) {
        lua_pushboolean(L, 0); lua_setfield(L, -2, name);
    }
    lua_pushinteger(L, snap.leftTrigger); lua_setfield(L, -2, "LeftTrigger");
    lua_pushinteger(L, snap.rightTrigger); lua_setfield(L, -2, "RightTrigger");
    lua_pushinteger(L, snap.thumbLeftX); lua_setfield(L, -2, "ThumbLeftX");
    lua_pushinteger(L, snap.thumbLeftY); lua_setfield(L, -2, "ThumbLeftY");
    lua_pushinteger(L, snap.thumbRightX); lua_setfield(L, -2, "ThumbRightX");
    lua_pushinteger(L, snap.thumbRightY); lua_setfield(L, -2, "ThumbRightY");
}

// getXBox360ControllerState(ControllerID OPTIONAL): nil when there is no such
// controller. PacketNumber grows when the state changes, as CE's.
int l_getXBox360ControllerState(lua_State* L) {
    const lua_Integer id = luaL_optinteger(L, 1, 0);
    if (id < 0 || id > 3) { lua_pushnil(L); return 1; }
    auto snap = readController(static_cast<int>(id));
    if (!snap) { lua_pushnil(L); return 1; }
    static std::mutex packetsMutex;
    static ControllerSnapshot last[4];
    static lua_Integer packets[4] = {};
    lua_Integer packet;
    {
        std::lock_guard lock(packetsMutex);
        if (!(last[id] == *snap)) { last[id] = *snap; ++packets[id]; }
        packet = packets[id];
    }
    pushControllerState(L, static_cast<int>(id), *snap, packet);
    return 1;
}

// setXBox360ControllerVibration(ControllerID, leftMotor, rightMotor): 0..65535.
int l_setXBox360ControllerVibration(lua_State* L) {
    const lua_Integer id = luaL_checkinteger(L, 1);
    const lua_Integer left = std::clamp<lua_Integer>(luaL_checkinteger(L, 2), 0, 65535);
    const lua_Integer right = std::clamp<lua_Integer>(luaL_checkinteger(L, 3), 0, 65535);
    lua_pushboolean(L, id >= 0 && id <= 3 && setControllerRumble(static_cast<int>(id), static_cast<uint16_t>(left),
                                                                static_cast<uint16_t>(right)));
    return 1;
}

// ── A script in a new Lua state ──

// A basic value (nil, boolean, number, string) from one state to another;
// anything else arrives as nil, as CE's new-state threads allow.
void copyBasicValue(lua_State* from, int index, lua_State* to) {
    switch (lua_type(from, index)) {
    case LUA_TBOOLEAN: lua_pushboolean(to, lua_toboolean(from, index)); break;
    case LUA_TNUMBER:
        if (lua_isinteger(from, index)) lua_pushinteger(to, lua_tointeger(from, index));
        else lua_pushnumber(to, lua_tonumber(from, index));
        break;
    case LUA_TSTRING: {
        size_t length = 0;
        const char* text = lua_tolstring(from, index, &length);
        lua_pushlstring(to, text, length);
        break;
    }
    default: lua_pushnil(to);
    }
}

int threadDone(lua_State* L) { lua_pushboolean(L, 1); return 1; }
int threadNothing(lua_State*) { return 0; }

// createThreadNewState(scripttext): CE runs the script as function(t) in a
// new Lua state, which sees CE's functions but none of this state's. Thread
// callbacks run on the main thread here, so it has finished on return; the
// thread object keeps the script's return value as Result.
int l_createThreadNewState(lua_State* L) {
    size_t length = 0;
    const char* script = luaL_checklstring(L, 1, &length);
    auto* engine = LuaEngine::instanceFromState(L);
    std::string error;
    bool finished = false;
    lua_createtable(L, 0, 8);   // the thread object
    const int object = lua_gettop(L);
    {
        LuaEngine fresh;
        if (engine) fresh.setProcess(engine->process());
        lua_State* N = fresh.state();
        const std::string chunk = "local t = ...\n" + std::string(script, length);
        if (luaL_loadbuffer(N, chunk.data(), chunk.size(), "=createThreadNewState") != LUA_OK) {
            error = lua_tostring(N, -1) ? lua_tostring(N, -1) : "the script does not compile";
        } else {
            // t in the new state: Terminated and Name, as scripts check them.
            lua_createtable(N, 0, 2);
            lua_pushboolean(N, 0);
            lua_setfield(N, -2, "Terminated");
            lua_pushstring(N, "");
            lua_setfield(N, -2, "Name");
            if (lua_pcall(N, 1, 1, 0) != LUA_OK) {
                error = lua_tostring(N, -1) ? lua_tostring(N, -1) : "the script failed";
            } else {
                copyBasicValue(N, -1, L);
                lua_setfield(L, object, "Result");
                finished = true;
            }
        }
    }
    lua_pushboolean(L, 1);
    lua_setfield(L, object, "Finished");
    lua_pushboolean(L, 0);
    lua_setfield(L, object, "Terminated");
    lua_pushstring(L, error.c_str());
    lua_setfield(L, object, "LastError");
    lua_pushstring(L, "");
    lua_setfield(L, object, "Name");
    lua_pushcfunction(L, threadDone);
    lua_setfield(L, object, "waitfor");
    lua_pushcfunction(L, threadNothing);
    lua_setfield(L, object, "terminate");
    lua_pushcfunction(L, threadNothing);
    lua_setfield(L, object, "freeOnTerminate");
    lua_pushcfunction(L, threadNothing);
    lua_setfield(L, object, "destroy");
    (void)finished;
    return 1;
}

// ── Functions as text ──

int dumpWriter(lua_State*, const void* data, size_t size, void* out) {
    static_cast<std::string*>(out)->append(static_cast<const char*>(data), size);
    return 0;
}

// The function on top of the stack as CE's encoded text, pushed; or nil and
// the reason.
int pushEncodedFunction(lua_State* L) {
    bool ok = false;
    {
        std::string bytecode;
        if (lua_dump(L, dumpWriter, &bytecode, 0) == 0 && !bytecode.empty())
            if (auto text = encodeTableFile(bytecode)) {
                lua_pushlstring(L, text->data(), text->size());
                ok = true;
            }
    }
    if (ok) return 1;
    lua_pushnil(L);
    lua_pushstring(L, "the function cannot be encoded");
    return 2;
}

// encodeFunction(function): text decodeFunction turns back into it. A Lua
// function only (a C function has no bytecode); upvalues are not kept.
int l_encodeFunction(lua_State* L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    if (lua_iscfunction(L, 1)) return luaL_argerror(L, 1, "a Lua function (not a built-in one)");
    lua_settop(L, 1);
    return pushEncodedFunction(L);
}

// encodeFunctionEx(script, pathtodll OPTIONAL): the script compiled as a
// function, encoded; the Lua library path is CE's (one Lua here).
int l_encodeFunctionEx(lua_State* L) {
    size_t length = 0;
    const char* script = luaL_checklstring(L, 1, &length);
    if (luaL_loadbuffer(L, script, length, "=encodeFunctionEx") != LUA_OK) {
        lua_pushnil(L);
        lua_insert(L, -2);
        return 2;
    }
    return pushEncodedFunction(L);
}

// decodeFunction(text): the function back. Lua does not check bytecode, so a
// crafted text could corrupt memory: tables need unsafe Lua for this.
int l_decodeFunction(lua_State* L) {
    size_t length = 0;
    const char* text = luaL_checklstring(L, 1, &length);
    if (!ce::luaUnsafeAllowed(L))
        return luaL_error(L, "decodeFunction is blocked: it loads Lua bytecode, which Lua does not check, so a table could "
                             "corrupt Wolf CE's memory with it. Enable it only for tables you trust by launching with "
                             "WOLFCE_LUA_ALLOW_UNSAFE=1 (see SECURITY.md).");
    int status = -1;
    {
        auto bytecode = decodeEncodedText(std::string(text, length), 16u << 20);
        if (bytecode && bytecode->size() > 4 && bytecode->compare(0, 4, LUA_SIGNATURE) == 0)
            status = luaL_loadbufferx(L, bytecode->data(), bytecode->size(), "=decodeFunction", "b");
    }
    if (status == LUA_OK) return 1;
    if (status > 0) { lua_pushnil(L); lua_insert(L, -2); return 2; }   // Lua's own reason
    lua_pushnil(L);
    lua_pushstring(L, "not an encoded function");
    return 2;
}

// getPixel(x, y): the screen's colour there as 0x00BBGGRR (X11), nil without a display.
int l_getPixel(lua_State* L) {
    auto pixel = x11Pixel(static_cast<int>(luaL_checkinteger(L, 1)), static_cast<int>(luaL_checkinteger(L, 2)));
    if (pixel) lua_pushinteger(L, *pixel); else lua_pushnil(L);
    return 1;
}

// ── Simulated input (X11) ──

int virtualKeyArg(lua_State* L, int index) {
    // CE takes a VK_ code; a one-letter string is that key too ('A').
    if (lua_type(L, index) == LUA_TSTRING) {
        size_t length = 0;
        const char* text = lua_tolstring(L, index, &length);
        if (length == 1) return std::toupper(static_cast<unsigned char>(text[0]));
        luaL_argerror(L, index, "a VK_ key code or one character");
    }
    return static_cast<int>(luaL_checkinteger(L, index));
}

int l_keyDown(lua_State* L) { lua_pushboolean(L, x11Key(virtualKeyArg(L, 1), true)); return 1; }
int l_keyUp(lua_State* L) { lua_pushboolean(L, x11Key(virtualKeyArg(L, 1), false)); return 1; }

int l_doKeyPress(lua_State* L) {
    const int vk = virtualKeyArg(L, 1);
    const bool ok = x11Key(vk, true);
    lua_pushboolean(L, ok && x11Key(vk, false));
    return 1;
}

int l_setMousePos(lua_State* L) {
    lua_pushboolean(L, x11MovePointer(static_cast<int>(luaL_checkinteger(L, 1)), static_cast<int>(luaL_checkinteger(L, 2))));
    return 1;
}

// mouse_event(flags, x OPTIONAL, y OPTIONAL, data OPTIONAL, extra OPTIONAL):
// Windows' MOUSEEVENTF_ flags (move, absolute, buttons, wheel).
int l_mouse_event(lua_State* L) {
    const auto flags = static_cast<uint32_t>(luaL_checkinteger(L, 1));
    lua_pushboolean(L, x11MouseEvent(flags, static_cast<int>(luaL_optinteger(L, 2, 0)), static_cast<int>(luaL_optinteger(L, 3, 0)),
                                     static_cast<int>(luaL_optinteger(L, 4, 0))));
    return 1;
}

// ── A file as the process ──

// openFileAsProcess(filename, is64bit OPTIONAL, startaddress OPTIONAL): the
// file's bytes become the opened process at startaddress (0 by default, so
// addresses are file offsets) until another process is opened.
int l_openFileAsProcess(lua_State* L) {
    const char* path = luaL_checkstring(L, 1);
    const bool is64 = lua_isnoneornil(L, 2) ? true : lua_toboolean(L, 2) != 0;
    const lua_Integer start = luaL_optinteger(L, 3, 0);
    if (start < 0) return luaL_argerror(L, 3, "a start address");
    ce::checkLuaFileRead(L, path);
    auto* engine = LuaEngine::instanceFromState(L);
    if (!engine) return luaL_error(L, "openFileAsProcess: no Lua engine");
    std::string error;
    {
        auto handle = FileProcessHandle::open(path, is64, static_cast<uintptr_t>(start));
        if (handle) engine->setOwnedProcess(std::move(*handle));
        else error = handle.error();
    }
    if (!error.empty()) { lua_pushboolean(L, 0); lua_pushstring(L, error.c_str()); return 2; }
    lua_pushboolean(L, 1);
    return 1;
}

int l_getOpenedFileSize(lua_State* L) {
    auto* file = dynamic_cast<FileProcessHandle*>(getProc(L));
    if (file) lua_pushinteger(L, static_cast<lua_Integer>(file->size())); else lua_pushnil(L);
    return 1;
}

// saveOpenedFile(filename OPTIONAL): writes the changed bytes (a file write,
// so only with unsafe Lua allowed, as other file writes).
int l_saveOpenedFile(lua_State* L) {
    auto* file = dynamic_cast<FileProcessHandle*>(getProc(L));
    if (!file) return luaL_error(L, "saveOpenedFile: the opened process is not a file (openFileAsProcess)");
    std::string error;
    {
        auto saved = file->save(luaL_optstring(L, 1, ""));
        if (!saved) error = saved.error();
    }
    if (!error.empty()) { lua_pushboolean(L, 0); lua_pushstring(L, error.c_str()); return 2; }
    lua_pushboolean(L, 1);
    return 1;
}

// ── Windows (X11) ──

uint32_t windowArg(lua_State* L, int index) {
    const lua_Integer id = luaL_checkinteger(L, index);
    return id > 0 && id <= 0xFFFFFFFF ? static_cast<uint32_t>(id) : 0;
}

// findWindow(classname OPTIONAL, caption OPTIONAL): the first top-level
// window that matches (case ignored), or nil.
int l_findWindow(lua_State* L) {
    const std::string klass = luaL_optstring(L, 1, ""), caption = luaL_optstring(L, 2, "");
    const uint32_t id = x11FindWindow(klass, caption);
    if (id) lua_pushinteger(L, id); else lua_pushnil(L);
    return 1;
}

// getWindow(window, command): Windows' GetWindow over the window manager's
// list of top-level windows: GW_HWNDFIRST (0), GW_HWNDLAST (1), GW_HWNDNEXT
// (2) and GW_HWNDPREV (3) in its order; GW_OWNER (4), GW_CHILD (5) and the
// others are 0, as the list has top-level windows only. 0 when none.
int l_getWindow(lua_State* L) {
    const uint32_t id = windowArg(L, 1);
    const lua_Integer command = luaL_checkinteger(L, 2);
    const auto windows = x11Windows();
    uint32_t result = 0;
    if (!windows.empty()) {
        auto at = std::find_if(windows.begin(), windows.end(), [&](const X11Window& w) { return w.id == id; });
        if (command == 0) result = windows.front().id;
        else if (command == 1) result = windows.back().id;
        else if (at != windows.end()) {
            if (command == 2 && at + 1 != windows.end()) result = (at + 1)->id;
            else if (command == 3 && at != windows.begin()) result = (at - 1)->id;
        }
    }
    lua_pushinteger(L, result);
    return 1;
}

int l_getWindowCaption(lua_State* L) {
    auto w = x11Window(windowArg(L, 1));
    if (w) lua_pushlstring(L, w->caption.data(), w->caption.size()); else lua_pushnil(L);
    return 1;
}

int l_getWindowClassName(lua_State* L) {
    auto w = x11Window(windowArg(L, 1));
    if (w) lua_pushlstring(L, w->className.data(), w->className.size()); else lua_pushnil(L);
    return 1;
}

// The Linux process id (for a Wine or Proton game, the game's own process).
int l_getWindowProcessID(lua_State* L) {
    auto w = x11Window(windowArg(L, 1));
    if (w && w->pid) lua_pushinteger(L, w->pid); else lua_pushnil(L);
    return 1;
}

int l_getForegroundWindow(lua_State* L) {
    const uint32_t id = x11ActiveWindow();
    if (id) lua_pushinteger(L, id); else lua_pushnil(L);
    return 1;
}

// getWindowlist(): t[pid][window] = caption. getWindowlist(strings): adds
// "pid in hex-caption" lines to a Strings object, as CE's.
int l_getWindowlist(lua_State* L) {
    const auto windows = x11Windows();
    if (!lua_isnoneornil(L, 1)) {
        lua_getfield(L, 1, "add");
        if (!lua_isfunction(L, -1)) { lua_pop(L, 1); lua_getfield(L, 1, "Add"); }
        if (!lua_isfunction(L, -1)) return luaL_argerror(L, 1, "a Strings object expected");
        const int add = lua_gettop(L);
        for (const auto& w : windows) {
            char pid[16];
            std::snprintf(pid, sizeof pid, "%x", w.pid);
            const std::string line = std::string(pid) + "-" + w.caption;
            lua_pushvalue(L, add);
            lua_pushvalue(L, 1);
            lua_pushlstring(L, line.data(), line.size());
            lua_call(L, 2, 0);
        }
        return 0;
    }
    lua_newtable(L);
    for (const auto& w : windows) {
        lua_rawgeti(L, -1, w.pid);
        if (!lua_istable(L, -1)) {
            lua_pop(L, 1);
            lua_newtable(L);
            lua_pushvalue(L, -1);
            lua_rawseti(L, -3, w.pid);
        }
        lua_pushlstring(L, w.caption.data(), w.caption.size());
        lua_rawseti(L, -2, w.id);
        lua_pop(L, 1);
    }
    return 1;
}

// ── Batch 20 ─────────────────────────────────────────────────────────────────

int l_createRemoteThread(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) return luaL_error(L, "createRemoteThread: no process is opened");
    if (auto reason = unsupportedTargetOperation(*proc, TargetFeature::RemoteThread))
        return luaL_error(L, "createRemoteThread: %s", reason->c_str());
    const uintptr_t address = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    std::array<uint64_t, 8> arguments{};
    arguments[0] = static_cast<uint64_t>(luaL_optinteger(L, 2, 0));
    auto result = os::callFunction(*proc, address, arguments, 0, {}, 60000);
    if (!result) return luaL_error(L, "createRemoteThread: %s", result.error().c_str());
    lua_createtable(L, 0, 2);
    lua_pushinteger(L, static_cast<lua_Integer>(static_cast<uint32_t>(*result)));
    lua_setfield(L, -2, "Result");
    lua_pushcfunction(L, [](lua_State* S) -> int { lua_pushboolean(S, 1); return 1; });
    lua_setfield(L, -2, "waitForThread");
    return 1;
}

// /dev/shm/wolfce-<name>: letters, digits, '.', '_' and '-' only.
std::optional<std::string> sharedMemoryName(const std::string& name) {
    if (name.empty() || name.size() > 100) return std::nullopt;
    for (unsigned char c : name)
        if (!std::isalnum(c) && c != '.' && c != '_' && c != '-') return std::nullopt;
    if (name[0] == '.') return std::nullopt;
    return "/wolfce-" + name;
}

// Opens (creating it at `size` when new) the named block; its fd and size.
std::optional<std::pair<int, size_t>> openSharedMemory(const std::string& object, size_t size) {
    const int fd = ::shm_open(object.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return std::nullopt;
    struct stat st{};
    if (::fstat(fd, &st) != 0) { ::close(fd); return std::nullopt; }
    if (st.st_size == 0 && ::ftruncate(fd, static_cast<off_t>(size)) != 0) { ::close(fd); return std::nullopt; }
    return std::make_pair(fd, st.st_size ? static_cast<size_t>(st.st_size) : size);
}

int l_allocateSharedMemoryLocal(lua_State* L) {
    auto object = sharedMemoryName(luaL_checkstring(L, 1));
    if (!object) return luaL_argerror(L, 1, "a name of letters, digits, '.', '_' and '-'");
    const lua_Integer wanted = luaL_optinteger(L, 2, 4096);
    if (wanted <= 0 || wanted > (lua_Integer(1) << 30)) return luaL_argerror(L, 2, "size must be 1 byte to 1 GiB");
    auto opened = openSharedMemory(*object, static_cast<size_t>(wanted));
    if (!opened) { lua_pushnil(L); lua_pushstring(L, std::strerror(errno)); return 2; }
    void* mapped = ::mmap(nullptr, opened->second, PROT_READ | PROT_WRITE, MAP_SHARED, opened->first, 0);
    ::close(opened->first);
    if (mapped == MAP_FAILED) { lua_pushnil(L); lua_pushstring(L, std::strerror(errno)); return 2; }
    lua_pushinteger(L, static_cast<lua_Integer>(reinterpret_cast<uintptr_t>(mapped)));
    return 1;
}

int l_allocateSharedMemory(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) return luaL_error(L, "allocateSharedMemory: no process is opened");
    if (auto reason = unsupportedTargetOperation(*proc, TargetFeature::RemoteThread))
        return luaL_error(L, "allocateSharedMemory: %s", reason->c_str());
    auto object = sharedMemoryName(luaL_checkstring(L, 1));
    if (!object) return luaL_argerror(L, 1, "a name of letters, digits, '.', '_' and '-'");
    const lua_Integer wanted = luaL_optinteger(L, 2, 4096);
    if (wanted <= 0 || wanted > (lua_Integer(1) << 30)) return luaL_argerror(L, 2, "size must be 1 byte to 1 GiB");
    auto opened = openSharedMemory(*object, static_cast<size_t>(wanted));
    if (!opened) { lua_pushnil(L); lua_pushstring(L, std::strerror(errno)); return 2; }
    struct stat ours{};
    ::fstat(opened->first, &ours);
    ::close(opened->first);
    // The game must see the same file (a Steam runtime container may have
    // its own /dev/shm).
    const std::string path = "/dev/shm" + *object;
    struct stat theirs{};
    if (::stat(("/proc/" + std::to_string(proc->pid()) + "/root" + path).c_str(), &theirs) != 0 ||
        theirs.st_dev != ours.st_dev || theirs.st_ino != ours.st_ino) {
        lua_pushnil(L);
        lua_pushstring(L, "the game does not see Wolf CE's /dev/shm (it runs in its own container)");
        return 2;
    }
    SymbolResolver fallback;
    SymbolResolver* resolver = getResolver(L);
    if (!resolver || !resolver->lookup("mmap")) { fallback.loadProcess(*proc); resolver = &fallback; }
    const uintptr_t openFn = resolver->lookup("open"), mmapFn = resolver->lookup("mmap"), closeFn = resolver->lookup("close");
    if (!openFn || !mmapFn || !closeFn) { lua_pushnil(L); lua_pushstring(L, "the game's libc functions (open, mmap) were not found"); return 2; }
    std::vector<uint8_t> text(path.begin(), path.end());
    text.push_back(0);
    std::array<uint64_t, 8> openArgs{};
    openArgs[0] = 0;   // offset of the path in `text`
    openArgs[1] = O_RDWR | O_CLOEXEC;
    auto fd = os::callFunction(*proc, openFn, openArgs, 1, text, 10000);
    if (!fd || static_cast<int64_t>(static_cast<int32_t>(*fd)) < 0) {
        lua_pushnil(L);
        lua_pushstring(L, fd ? "the game could not open the shared block" : fd.error().c_str());
        return 2;
    }
    std::array<uint64_t, 8> mapArgs{0, opened->second, PROT_READ | PROT_WRITE, MAP_SHARED, *fd, 0, 0, 0};
    auto mapped = os::callFunction(*proc, mmapFn, mapArgs, 0, {}, 10000);
    std::array<uint64_t, 8> closeArgs{*fd};
    (void)os::callFunction(*proc, closeFn, closeArgs, 0, {}, 10000);
    if (!mapped || *mapped == static_cast<uint64_t>(-1) || *mapped == 0) {
        lua_pushnil(L);
        lua_pushstring(L, mapped ? "the game could not map the shared block" : mapped.error().c_str());
        return 2;
    }
    lua_pushinteger(L, static_cast<lua_Integer>(*mapped));
    return 1;
}

// ── Pipes: local Unix sockets in the abstract namespace ─────────────────────

bool pipeAddress(const std::string& name, sockaddr_un& address, socklen_t& length) {
    if (name.empty() || name.size() > 80) return false;
    for (unsigned char c : name) if (c < 0x20 || c == 0x7f) return false;
    const std::string path = std::string(1, '\0') + "wolfce-pipe-" + name;
    std::memset(&address, 0, sizeof address);
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.data(), path.size());
    length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size());
    return true;
}

// Only processes of this user (the peer's uid) may talk through a pipe.
bool samePeerUser(int fd) {
    ucred peer{};
    socklen_t size = sizeof peer;
    return ::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 && peer.uid == ::getuid();
}

// The sockets this Lua state made (pipes and TCP): the socket functions act
// only on those. They take a file descriptor number from the script, and any
// other number would reach Wolf CE's own connections: its D-Bus session (and
// through it the user's services), the display, a ceserver, files.
constexpr const char* kOwnSocketsKey = "wolfce.ownSockets";
void ownSocket(lua_State* L, int fd) {
    lua_getfield(L, LUA_REGISTRYINDEX, kOwnSocketsKey);
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_pushvalue(L, -1);
        lua_setfield(L, LUA_REGISTRYINDEX, kOwnSocketsKey);
    }
    lua_pushboolean(L, 1);
    lua_rawseti(L, -2, fd);
    lua_pop(L, 1);
}
bool isOwnSocket(lua_State* L, int fd) {
    lua_getfield(L, LUA_REGISTRYINDEX, kOwnSocketsKey);
    bool own = false;
    if (lua_istable(L, -1)) { lua_rawgeti(L, -1, fd); own = lua_toboolean(L, -1); lua_pop(L, 1); }
    lua_pop(L, 1);
    return own;
}
void disownSocket(lua_State* L, int fd) {
    lua_getfield(L, LUA_REGISTRYINDEX, kOwnSocketsKey);
    if (lua_istable(L, -1)) { lua_pushnil(L); lua_rawseti(L, -2, fd); }
    lua_pop(L, 1);
}
// The socket at argument `index`, or an error when this script did not make it.
int checkOwnSocket(lua_State* L, int index) {
    const lua_Integer fd = luaL_checkinteger(L, index);
    if (fd < 0 || fd > INT_MAX || !isOwnSocket(L, static_cast<int>(fd)))
        luaL_error(L, "%d is not a pipe or socket this script opened", static_cast<int>(fd));
    return static_cast<int>(fd);
}

int l_wolfcePipeCreate(lua_State* L) {
    sockaddr_un address;
    socklen_t length;
    if (!pipeAddress(luaL_checkstring(L, 1), address, length)) { lua_pushnil(L); return 1; }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || ::bind(fd, reinterpret_cast<sockaddr*>(&address), length) != 0 ||
        ::listen(fd, static_cast<int>(std::clamp<lua_Integer>(luaL_optinteger(L, 2, 1), 1, 64))) != 0) {
        if (fd >= 0) ::close(fd);
        lua_pushnil(L);
        return 1;
    }
    ownSocket(L, fd);
    lua_pushinteger(L, fd);
    return 1;
}

int l_wolfcePipeAccept(lua_State* L) {
    const int server = checkOwnSocket(L, 1);
    const lua_Integer timeoutMs = luaL_optinteger(L, 2, -1);
    pollfd wait{server, POLLIN, 0};
    if (::poll(&wait, 1, timeoutMs < 0 ? -1 : static_cast<int>(std::min<lua_Integer>(timeoutMs, INT_MAX))) <= 0) {
        lua_pushnil(L);
        return 1;
    }
    const int fd = ::accept4(server, nullptr, nullptr, SOCK_CLOEXEC);
    if (fd >= 0 && !samePeerUser(fd)) { ::close(fd); lua_pushnil(L); return 1; }
    if (fd >= 0) ownSocket(L, fd);
    if (fd < 0) lua_pushnil(L); else lua_pushinteger(L, fd);
    return 1;
}

int l_wolfcePipeConnect(lua_State* L) {
    sockaddr_un address;
    socklen_t length;
    if (!pipeAddress(luaL_checkstring(L, 1), address, length)) { lua_pushnil(L); return 1; }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || ::connect(fd, reinterpret_cast<sockaddr*>(&address), length) != 0 || !samePeerUser(fd)) {
        if (fd >= 0) ::close(fd);
        lua_pushnil(L);
        return 1;
    }
    ownSocket(L, fd);
    lua_pushinteger(L, fd);
    return 1;
}

int l_wolfcePipeSend(lua_State* L) {
    const int fd = checkOwnSocket(L, 1);
    size_t size = 0;
    const char* data = luaL_checklstring(L, 2, &size);
    size_t sent = 0;
    while (sent < size) {
        const ssize_t n = ::send(fd, data + sent, size - sent, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { lua_pushnil(L); return 1; }
        sent += static_cast<size_t>(n);
    }
    lua_pushinteger(L, static_cast<lua_Integer>(sent));
    return 1;
}

// wolfcePipeRecv(fd, min, max, timeoutMs): at least min bytes (all of them
// or nil), up to max; timeout 0 or less waits as long as it takes.
int l_wolfcePipeRecv(lua_State* L) {
    const int fd = checkOwnSocket(L, 1);
    const size_t minimum = static_cast<size_t>(std::clamp<lua_Integer>(luaL_checkinteger(L, 2), 0, 64 << 20));
    const size_t maximum = static_cast<size_t>(std::clamp<lua_Integer>(luaL_optinteger(L, 3, static_cast<lua_Integer>(minimum)),
                                                                     static_cast<lua_Integer>(minimum), 64 << 20));
    const lua_Integer timeoutMs = luaL_optinteger(L, 4, 0);
    std::string data;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs > 0 ? timeoutMs : 0);
    while (data.size() < maximum) {
        int wait = -1;
        if (data.size() >= minimum) wait = 0;   // what is there already, no waiting
        else if (timeoutMs > 0) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
            if (left <= 0) break;
            wait = static_cast<int>(std::min<long long>(left, INT_MAX));
        }
        pollfd ready{fd, POLLIN, 0};
        const int r = ::poll(&ready, 1, wait);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        char buffer[65536];
        const ssize_t n = ::recv(fd, buffer, std::min(sizeof buffer, maximum - data.size()), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        data.append(buffer, static_cast<size_t>(n));
    }
    if (data.size() < minimum) { lua_pushnil(L); return 1; }
    lua_pushlstring(L, data.data(), data.size());
    return 1;
}

int l_wolfcePipeClose(lua_State* L) {
    const lua_Integer fd = luaL_checkinteger(L, 1);
    // Closing a number this script did not open would close Wolf CE's own file.
    if (fd > 2 && fd <= INT_MAX && isOwnSocket(L, static_cast<int>(fd))) {
        disownSocket(L, static_cast<int>(fd));
        ::close(static_cast<int>(fd));
    }
    return 0;
}

// ── TCP sockets (createServerSocket, connectToTCPServer) ────────────────────
// Loopback always works. Listening on every interface, or connecting to
// another machine, lets a table send what it reads out of the PC, so both
// need WOLFCE_LUA_ALLOW_UNSAFE=1 like file writes.

bool loopbackAddress(const sockaddr* address) {
    if (address->sa_family == AF_INET)
        return (ntohl(reinterpret_cast<const sockaddr_in*>(address)->sin_addr.s_addr) >> 24) == 127;
    if (address->sa_family == AF_INET6) {
        const in6_addr& a = reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr;
        if (IN6_IS_ADDR_LOOPBACK(&a)) return true;
        return IN6_IS_ADDR_V4MAPPED(&a) && a.s6_addr[12] == 127;
    }
    return false;
}

lua_Integer checkPort(lua_State* L, int index, bool allowZero) {
    const lua_Integer port = luaL_checkinteger(L, index);
    if (port < (allowZero ? 0 : 1) || port > 65535) luaL_error(L, "port %d is not between 1 and 65535", static_cast<int>(port));
    return port;
}

// wolfceTcpListen(port, localhostOnly) -> fd, the port it got (0 picks a free one)
int l_wolfceTcpListen(lua_State* L) {
    const lua_Integer port = checkPort(L, 1, true);
    const bool localOnly = lua_toboolean(L, 2);
    if (!localOnly && !luaUnsafeAllowed(L))
        return luaL_error(L, "createServerSocket: listening on every network interface is blocked (a table could "
                             "share your game's memory with other machines). Pass localhostOnly=true, or launch "
                             "with WOLFCE_LUA_ALLOW_UNSAFE=1 for tables you trust (see SECURITY.md).");
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { lua_pushnil(L); return 1; }
    const int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<uint16_t>(port));
    address.sin_addr.s_addr = htonl(localOnly ? INADDR_LOOPBACK : INADDR_ANY);
    socklen_t length = sizeof address;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof address) != 0 || ::listen(fd, 16) != 0 ||
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
        ::close(fd);
        lua_pushnil(L);
        return 1;
    }
    ownSocket(L, fd);
    lua_pushinteger(L, fd);
    lua_pushinteger(L, ntohs(address.sin_port));
    return 2;
}

int l_wolfceTcpAccept(lua_State* L) {
    const int server = checkOwnSocket(L, 1);
    const lua_Integer timeoutMs = luaL_optinteger(L, 2, -1);
    pollfd wait{server, POLLIN, 0};
    if (::poll(&wait, 1, timeoutMs < 0 ? -1 : static_cast<int>(std::min<lua_Integer>(timeoutMs, INT_MAX))) <= 0) {
        lua_pushnil(L);
        return 1;
    }
    const int fd = ::accept4(server, nullptr, nullptr, SOCK_CLOEXEC);
    if (fd < 0) { lua_pushnil(L); return 1; }
    const int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    ownSocket(L, fd);
    lua_pushinteger(L, fd);
    return 1;
}

// One address with a deadline: a non-blocking connect, then back to blocking.
int connectWithin(const addrinfo* ai, int timeoutMs) {
    const int fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, ai->ai_protocol);
    if (fd < 0) return -1;
    if (::connect(fd, ai->ai_addr, ai->ai_addrlen) != 0) {
        if (errno != EINPROGRESS) { ::close(fd); return -1; }
        pollfd wait{fd, POLLOUT, 0};
        int error = 0;
        socklen_t size = sizeof error;
        if (::poll(&wait, 1, timeoutMs) <= 0 || ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) != 0 || error) {
            ::close(fd);
            return -1;
        }
    }
    ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) & ~O_NONBLOCK);
    const int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    return fd;
}

// wolfceTcpConnect(host, port, timeoutMs) -> fd or nil, error
int l_wolfceTcpConnect(lua_State* L) {
    const char* host = luaL_checkstring(L, 1);
    const lua_Integer port = checkPort(L, 2, false);
    const int timeoutMs = static_cast<int>(std::clamp<lua_Integer>(luaL_optinteger(L, 3, 5000), 1, 120000));
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* list = nullptr;
    const std::string service = std::to_string(port);
    if (::getaddrinfo(host, service.c_str(), &hints, &list) != 0 || !list) {
        lua_pushnil(L);
        lua_pushfstring(L, "cannot find the host '%s'", host);
        return 2;
    }
    bool blocked = false;
    int fd = -1;
    for (const addrinfo* ai = list; ai && fd < 0; ai = ai->ai_next) {
        if (!loopbackAddress(ai->ai_addr) && !luaUnsafeAllowed(L)) { blocked = true; continue; }
        fd = connectWithin(ai, timeoutMs);
    }
    ::freeaddrinfo(list);
    if (fd >= 0) { ownSocket(L, fd); lua_pushinteger(L, fd); return 1; }
    if (blocked)
        return luaL_error(L, "connectToTCPServer: connecting to another machine ('%s') is blocked (a table could "
                             "send your game's memory out). Use 127.0.0.1, or launch with WOLFCE_LUA_ALLOW_UNSAFE=1 "
                             "for tables you trust (see SECURITY.md).", host);
    lua_pushnil(L);
    lua_pushfstring(L, "cannot connect to %s:%d", host, static_cast<int>(port));
    return 2;
}

// loadModuleLocal(path): loads a library into Wolf CE itself. That runs its
// code here, so it is default-deny like executeCodeLocal.
int l_loadModuleLocal(lua_State* L) {
    const char* path = luaL_checkstring(L, 1);
    if (!luaUnsafeAllowed(L))
        return luaL_error(L, "loadModuleLocal blocked: it runs a library's code inside Wolf CE. Only enable for "
                             "tables you trust by launching with WOLFCE_LUA_ALLOW_UNSAFE=1 (see SECURITY.md).");
    void* handle = ::dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) { lua_pushboolean(L, 0); lua_pushstring(L, ::dlerror()); return 2; }
    lua_pushboolean(L, 1);
    return 1;
}

// Thin CE names over executeCodeEx: executeCode_ptrace(address, ...) is CE's
// Linux call through ptrace; the *Thread forms take a thread id first. Wolf CE
// picks the thread that runs the call itself, so that id only has to be one of
// the game's threads.
const char* kExecuteLua = R"lua(
function executeCode_ptrace(address, ...) return executeCodeEx(0, nil, address, ...) end
local function gameThread(tid)
  for _, t in ipairs(getThreadlist and getThreadlist({}) or {}) do
    if tonumber(t, 16) == tid or t == tid then return true end
  end
  return false
end
function executeCodeExThread(threadid, callmethod, timeout, address, ...)
  if not gameThread(threadid) then return nil, 'thread ' .. tostring(threadid) .. ' is not one of the game\'s' end
  return executeCodeEx(callmethod, timeout, address, ...)
end
function executeMethodThread(threadid, callmethod, timeout, address, ...)
  if not gameThread(threadid) then return nil, 'thread ' .. tostring(threadid) .. ' is not one of the game\'s' end
  return executeMethod(callmethod, timeout, address, ...)
end
)lua";

// CE's LuaPipe objects over those primitives.
const char* kPipeLua = R"lua(
local send, recv, close = wolfcePipeSend, wolfcePipeRecv, wolfcePipeClose
local function pipeObject(fd)
  local p = {valid = fd ~= nil, handle = fd, Connected = fd ~= nil, Timeout = 0}
  local function ms() return (p.Timeout or 0) * 1000 end
  local function failed(self)
    p.Connected = false
    if type(p.OnError) == 'function' then pcall(p.OnError, self) end
    return nil
  end
  local function get(self, n)
    if not p.handle then return nil end
    local data = recv(p.handle, n, n, ms())
    if not data then return failed(self) end
    return data
  end
  local function put(self, data)
    if not p.handle then return nil end
    local n = send(p.handle, data)
    if not n then return failed(self) end
    return n
  end
  local function numbers(fmt, size) return function(self, count)
    local out = {}
    for i = 1, count do local s = get(self, size); if not s then return nil end; out[i] = string.unpack(fmt, s) end
    return out
  end end
  function p.lock() end
  function p.unlock() end
  function p.readBytes(self, n) local s = get(self, n); if not s then return nil end; return {s:byte(1, -1)} end
  function p.readBytesMin(self, min, max)
    local s = p.handle and recv(p.handle, min, max or 65536, ms()); if not s then return failed(self) end; return {s:byte(1, -1)} end
  function p.readString(self, n) return get(self, n) end
  function p.readStringMin(self, min, max)
    local s = p.handle and recv(p.handle, min, max or 65536, ms()); if not s then return failed(self) end; return s end
  function p.readWideString(self, n)
    local s = get(self, n); if not s then return nil end
    local out = {}
    for i = 1, #s - 1, 2 do local unit = string.unpack('<I2', s, i); out[#out + 1] = utf8.char(unit) end
    return table.concat(out)
  end
  for name, spec in pairs({Byte = {'<I1', 1}, Word = {'<I2', 2}, Dword = {'<I4', 4}, Qword = {'<i8', 8},
                           Float = {'<f', 4}, Double = {'<d', 8}}) do
    p['read' .. name] = function(self) local s = get(self, spec[2]); if not s then return nil end; return (string.unpack(spec[1], s)) end
    p['write' .. name] = function(self, v) return put(self, string.pack(spec[1], v)) end
  end
  p.readWords, p.readDwords, p.readQwords = numbers('<I2', 2), numbers('<I4', 4), numbers('<i8', 8)
  function p.writeBytes(self, bytes, size)
    local n = size or #bytes
    local chars = {}
    for i = 1, n do chars[i] = string.char(bytes[i] & 0xff) end
    return put(self, table.concat(chars))
  end
  function p.writeString(self, s, zero) return put(self, s .. (zero and '\0' or '')) end
  -- readIntoStream(stream, size): size bytes from the pipe written into the
  -- stream at its position; writeFromStream(stream[, size]): the stream's
  -- bytes from its position (all that is left without a size) into the pipe.
  function p.readIntoStream(self, stream, size)
    local s = get(self, size); if not s then return nil end
    stream:writeString(s)
    return #s
  end
  function p.writeFromStream(self, stream, size)
    size = size or (stream.Size - stream.Position)
    if size <= 0 then return 0 end
    return put(self, stream:readString(size))
  end
  function p.writeWideString(self, s, zero)
    local out = {}
    for _, c in utf8.codes(s) do out[#out + 1] = string.pack('<I2', c & 0xffff) end
    if zero then out[#out + 1] = '\0\0' end
    return put(self, table.concat(out))
  end
  function p.destroy() if p.handle then close(p.handle); p.handle = nil; p.Connected = false end end
  p.Destroy = p.destroy
  return p
end
function createPipe(name, inputSize, outputSize, maxInstances)
  local server = wolfcePipeCreate(name, maxInstances or 1)
  local p = pipeObject(nil)
  p.valid, p.serverHandle = server ~= nil, server
  function p.acceptConnection(self, split)
    if not server then return nil end
    local fd = wolfcePipeAccept(server)
    if not fd then return nil end
    if split then return pipeObject(fd) end
    p.handle, p.Connected = fd, true
    return true
  end
  local destroy = p.destroy
  function p.destroy() destroy(); if server then close(server); server = nil end end
  p.Destroy = p.destroy
  return p
end
function connectToPipe(name, timeout)
  local fd = wolfcePipeConnect(name)
  if not fd then return nil end
  local p = pipeObject(fd)
  if timeout then p.Timeout = timeout / 1000 end
  return p
end
function createServerSocket(port, localhostOnly)
  local server, bound = wolfceTcpListen(port, localhostOnly)
  if not server then return nil end
  local p = pipeObject(nil)
  p.valid, p.serverHandle, p.Port = true, server, bound
  function p.acceptConnection(self, split)
    if not server then return nil end
    local fd = wolfceTcpAccept(server)
    if not fd then return nil end
    if split then return pipeObject(fd) end
    if p.handle then close(p.handle) end
    p.handle, p.Connected = fd, true
    return true
  end
  local destroy = p.destroy
  function p.destroy() destroy(); if server then close(server); server = nil end end
  p.Destroy = p.destroy
  return p
end
function connectToTCPServer(hostname, port, timeout)
  local fd, err = wolfceTcpConnect(hostname, port, timeout)
  if not fd then return nil, err end
  return pipeObject(fd)
end
)lua";

int l_reinitializeSelfSymbolhandler(lua_State* L) {
    lua_pushboolean(L, 1);   // Wolf CE's own symbols are looked up when asked for
    return 1;
}

int l_getCEServerPath(lua_State* L) {
    std::error_code error;
    const auto self = std::filesystem::read_symlink("/proc/self/exe", error);
    std::filesystem::path cli = self.parent_path() / "wolfce-cli";
    if (error || !std::filesystem::exists(cli)) cli = self.parent_path() / "cescan";
    lua_pushstring(L, error ? "" : cli.string().c_str());
    return 1;
}

// ── getInternet: CE's Internet object, over the system's curl ────────────────
// __wolfce_http(url, postData|nil, header|nil, timeoutMs) -> body, or nil and
// why. Like the sockets: only this computer (localhost) unless unsafe Lua is
// allowed, so a table cannot reach out on its own; then redirects stay on
// http and https. curl runs without a shell and the body is capped.

// The host of an http(s) URL, lower case; empty when it is not one.
std::string urlHost(const std::string& url) {
    std::string rest;
    if (url.rfind("http://", 0) == 0) rest = url.substr(7);
    else if (url.rfind("https://", 0) == 0) rest = url.substr(8);
    else return {};
    const size_t end = rest.find_first_of("/?#");
    std::string authority = rest.substr(0, end);
    if (const size_t at = authority.rfind('@'); at != std::string::npos) authority = authority.substr(at + 1);
    std::string host;
    if (!authority.empty() && authority[0] == '[') host = authority.substr(0, authority.find(']') + 1);
    else host = authority.substr(0, authority.find(':'));
    for (auto& c : host) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return host;
}

bool localHost(const std::string& host) {
    return host == "localhost" || host == "[::1]" || host.rfind("127.", 0) == 0;
}

int l_wolfceHttp(lua_State* L) {
    const std::string url = luaL_checkstring(L, 1);
    const bool post = !lua_isnoneornil(L, 2);
    const std::string data = post ? luaL_checkstring(L, 2) : "";
    const std::string header = luaL_optstring(L, 3, "");
    const lua_Integer timeoutMs = std::clamp<lua_Integer>(luaL_optinteger(L, 4, 120000), 1000, 600000);
    const std::string host = urlHost(url);
    if (host.empty() || url.find_first_of(" \t\r\n") != std::string::npos) {
        lua_pushnil(L);
        lua_pushstring(L, "only http:// and https:// addresses");
        return 2;
    }
    const bool unsafe = luaUnsafeAllowed(L);
    if (!unsafe && !localHost(host)) {
        lua_pushnil(L);
        lua_pushstring(L, "network access is blocked: a table could send your data anywhere. Enable it only for "
                          "tables you trust by launching with WOLFCE_LUA_ALLOW_UNSAFE=1 (see SECURITY.md)");
        return 2;
    }
    std::vector<std::string> args{"curl", "-sS", "--proto", "=http,https", "--max-filesize", "67108864",
                                  "--max-time", std::to_string(std::max<lua_Integer>(1, timeoutMs / 1000))};
    if (unsafe) { args.push_back("-L"); args.push_back("--proto-redir"); args.push_back("=http,https"); }
    std::string postFile;
    if (post) {
        char name[] = "/tmp/wolfce-post-XXXXXX";
        const int fd = ::mkstemp(name);
        if (fd < 0) { lua_pushnil(L); lua_pushstring(L, "could not stage the post data"); return 2; }
        bool written = true;
        for (size_t at = 0; at < data.size();) {
            const ssize_t n = ::write(fd, data.data() + at, data.size() - at);
            if (n <= 0) { if (n < 0 && errno == EINTR) continue; written = false; break; }
            at += static_cast<size_t>(n);
        }
        ::close(fd);
        postFile = name;
        if (!written) { ::unlink(name); lua_pushnil(L); lua_pushstring(L, "could not stage the post data"); return 2; }
        args.push_back("--data-binary");
        args.push_back("@" + postFile);
        if (header.find("Content-Type") == std::string::npos && header.find("content-type") == std::string::npos) {
            args.push_back("-H");
            args.push_back("Content-Type: application/x-www-form-urlencoded");
        }
    }
    // Header: one or more "Name: value" lines.
    for (size_t start = 0; start < header.size();) {
        size_t end = header.find('\n', start);
        if (end == std::string::npos) end = header.size();
        std::string line = header.substr(start, end - start);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (!line.empty() && line.find(':') != std::string::npos) { args.push_back("-H"); args.push_back(line); }
        start = end + 1;
    }
    args.push_back("--");
    args.push_back(url);

    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(a.data());
    argv.push_back(nullptr);
    int pipeFds[2] = {-1, -1};
    if (::pipe2(pipeFds, O_CLOEXEC) != 0) { if (!postFile.empty()) ::unlink(postFile.c_str()); lua_pushnil(L); lua_pushstring(L, "no pipe"); return 2; }
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, pipeFds[1], 1);
    posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
    pid_t pid = -1;
    const int spawned = posix_spawnp(&pid, "curl", &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    ::close(pipeFds[1]);
    std::string body;
    bool tooLarge = false;
    if (spawned == 0) {
        char buffer[16384];
        for (ssize_t n; (n = ::read(pipeFds[0], buffer, sizeof(buffer))) != 0;) {
            if (n < 0) { if (errno == EINTR) continue; break; }
            if (body.size() + static_cast<size_t>(n) > (size_t(64) << 20)) { tooLarge = true; ::kill(pid, SIGKILL); break; }
            body.append(buffer, static_cast<size_t>(n));
        }
    }
    ::close(pipeFds[0]);
    int status = 0;
    if (spawned == 0) while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (!postFile.empty()) ::unlink(postFile.c_str());
    if (spawned != 0) { lua_pushnil(L); lua_pushstring(L, "getURL needs the curl program"); return 2; }
    if (tooLarge) { lua_pushnil(L); lua_pushstring(L, "the answer is larger than 64 MiB"); return 2; }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        lua_pushnil(L);
        lua_pushfstring(L, "the request failed (curl exit %d)", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        return 2;
    }
    lua_pushlstring(L, body.data(), body.size());
    return 1;
}

} // namespace

void registerTier4Bindings(lua_State* L) {
    lua_register(L, "__wolfce_http", l_wolfceHttp);
    lua_register(L, "createRemoteThread", l_createRemoteThread);
    lua_register(L, "allocateSharedMemory", l_allocateSharedMemory);
    lua_register(L, "allocateSharedMemoryLocal", l_allocateSharedMemoryLocal);
    lua_register(L, "reinitializeSelfSymbolhandler", l_reinitializeSelfSymbolhandler);
    lua_register(L, "getCEServerPath", l_getCEServerPath);
    lua_register(L, "wolfcePipeCreate", l_wolfcePipeCreate);
    lua_register(L, "wolfcePipeAccept", l_wolfcePipeAccept);
    lua_register(L, "wolfcePipeConnect", l_wolfcePipeConnect);
    lua_register(L, "wolfcePipeSend", l_wolfcePipeSend);
    lua_register(L, "wolfcePipeRecv", l_wolfcePipeRecv);
    lua_register(L, "wolfcePipeClose", l_wolfcePipeClose);
    lua_register(L, "wolfceTcpListen", l_wolfceTcpListen);
    lua_register(L, "wolfceTcpAccept", l_wolfceTcpAccept);
    lua_register(L, "wolfceTcpConnect", l_wolfceTcpConnect);
    if (luaL_dostring(L, kPipeLua) != LUA_OK) { std::fprintf(stderr, "pipe lua: %s\n", lua_tostring(L, -1)); lua_pop(L, 1); }
    lua_register(L, "loadModuleLocal", l_loadModuleLocal);
    lua_register(L, "compile", l_compile);
    lua_register(L, "wolfceWriteLog", l_wolfceWriteLog);
    lua_register(L, "wolfceWriteLogEntries", l_wolfceWriteLogEntries);
    if (luaL_dostring(L, kWriteLogLua) != LUA_OK) { std::fprintf(stderr, "write log lua: %s\n", lua_tostring(L, -1)); lua_pop(L, 1); }
    lua_register(L, "compileFiles", l_compileFiles);
    lua_register(L, "compileTCCLib", l_compileTCCLib);
    lua_register(L, "addCIncludePath", l_addCIncludePath);
    lua_register(L, "removeCIncludePath", l_removeCIncludePath);
    lua_register(L, "setCustomTCCParameters", l_setCustomTCCParameters);
    if (luaL_dostring(L, kExecuteLua) != LUA_OK) { std::fprintf(stderr, "execute lua: %s\n", lua_tostring(L, -1)); lua_pop(L, 1); }
    lua_register(L, "getModulePreference", l_getModulePreference);
    lua_register(L, "setModulePreference", l_setModulePreference);
    lua_register(L, "speak", l_speak);
    lua_register(L, "speakEnglish", l_speakEnglish);
    lua_register(L, "runCommand", l_runCommand);
    lua_register(L, "createProcess", l_createProcess);
    lua_register(L, "debugProcess", l_debugProcess);
    lua_register(L, "symbolHandlerAddModule", l_symbolHandlerAddModule);
    lua_register(L, "getFunctionRange", l_getFunctionRange);
    lua_register(L, "isJumpDestination", l_isJumpDestination);
    lua_register(L, "getNextAllocNumber", l_getNextAllocNumber);
    lua_register(L, "loadLuaScriptsFromPath", l_loadLuaScriptsFromPath);
    lua_register(L, "createRipRelativeScanner", l_createRipRelativeScanner);
    lua_register(L, "loadNewSymbols", l_loadNewSymbols);
    lua_register(L, "dissectCodeReferences", l_dissectCodeReferences);
    lua_register(L, "detachIfPossible", l_detachIfPossible);
    lua_register(L, "debug_removeBreakpointByID", l_debug_removeBreakpointByID);
    lua_register(L, "autoGuess", l_autoGuess);
    lua_register(L, "onAutoGuess", l_onAutoGuess);
    lua_register(L, "getHandleList", l_getHandleList);
    lua_register(L, "getXBox360ControllerState", l_getXBox360ControllerState);
    lua_register(L, "getControllerState", l_getXBox360ControllerState);
    lua_register(L, "setXBox360ControllerVibration", l_setXBox360ControllerVibration);
    lua_register(L, "createThreadNewState", l_createThreadNewState);
    lua_register(L, "encodeFunction", l_encodeFunction);
    lua_register(L, "encodeFunctionEx", l_encodeFunctionEx);
    lua_register(L, "decodeFunction", l_decodeFunction);
    lua_register(L, "getPixel", l_getPixel);
    lua_register(L, "keyDown", l_keyDown);
    lua_register(L, "keyUp", l_keyUp);
    lua_register(L, "doKeyPress", l_doKeyPress);
    lua_register(L, "setMousePos", l_setMousePos);
    lua_register(L, "mouse_event", l_mouse_event);
    // Windows' mouse_event flags, for scripts that use the names.
    static const std::pair<const char*, lua_Integer> mouseFlags[] = {
        {"MOUSEEVENTF_MOVE", 0x1}, {"MOUSEEVENTF_LEFTDOWN", 0x2}, {"MOUSEEVENTF_LEFTUP", 0x4},
        {"MOUSEEVENTF_RIGHTDOWN", 0x8}, {"MOUSEEVENTF_RIGHTUP", 0x10}, {"MOUSEEVENTF_MIDDLEDOWN", 0x20},
        {"MOUSEEVENTF_MIDDLEUP", 0x40}, {"MOUSEEVENTF_XDOWN", 0x80}, {"MOUSEEVENTF_XUP", 0x100},
        {"MOUSEEVENTF_WHEEL", 0x800}, {"MOUSEEVENTF_HWHEEL", 0x1000}, {"MOUSEEVENTF_ABSOLUTE", 0x8000}};
    for (const auto& [name, value] : mouseFlags) {
        lua_getglobal(L, name);
        const bool defined = !lua_isnil(L, -1);
        lua_pop(L, 1);
        if (!defined) { lua_pushinteger(L, value); lua_setglobal(L, name); }
    }
    lua_register(L, "openFileAsProcess", l_openFileAsProcess);
    lua_register(L, "getOpenedFileSize", l_getOpenedFileSize);
    lua_register(L, "saveOpenedFile", ce::guardFileWrite<l_saveOpenedFile>);
    lua_register(L, "findWindow", l_findWindow);
    lua_register(L, "getWindow", l_getWindow);
    lua_register(L, "getWindowCaption", l_getWindowCaption);
    lua_register(L, "getWindowClassName", l_getWindowClassName);
    lua_register(L, "getWindowProcessID", l_getWindowProcessID);
    lua_register(L, "getForegroundWindow", l_getForegroundWindow);
    lua_register(L, "getWindowlist", l_getWindowlist);
}

} // namespace ce::lua_detail

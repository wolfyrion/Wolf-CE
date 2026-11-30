#include "scripting/lua_debugger.hpp"

extern "C" {
#include <lauxlib.h>
#include <lua.h>
}

#include <algorithm>
#include <cstdio>
#include <map>
#include <mutex>

namespace ce {

namespace {

// The debugger of a Lua state, kept in its registry (shared by its
// coroutines) for the static hook. A registry lookup takes no lock: the hook
// runs on every line, and a process-wide mutex there made it slow. The entry
// is a small userdata whose __gc tells the debugger that the state closed,
// so a debugger that outlives its state never touches it.
char g_debuggerKey;
constexpr const char* kAnchorType = "wolfce.LuaDebuggerAnchor";
struct Anchor { LuaDebugger* debugger; };

LuaDebugger* debuggerOf(lua_State* L) {
    lua_rawgetp(L, LUA_REGISTRYINDEX, &g_debuggerKey);
    auto* anchor = static_cast<Anchor*>(lua_touserdata(L, -1));
    lua_pop(L, 1);
    return anchor ? anchor->debugger : nullptr;
}

lua_State* mainThread(lua_State* L) {
    lua_rawgeti(L, LUA_REGISTRYINDEX, LUA_RIDX_MAINTHREAD);
    lua_State* main = lua_tothread(L, -1);
    lua_pop(L, 1);
    return main;
}

std::string stripped(const std::string& source) {
    if (!source.empty() && (source[0] == '@' || source[0] == '=')) return source.substr(1);
    return source;
}

}  // namespace

int luaDebuggerAnchorGc(lua_State* L) {
    auto* anchor = static_cast<Anchor*>(lua_touserdata(L, 1));
    if (anchor && anchor->debugger) {
        anchor->debugger->L_ = nullptr;
        anchor->debugger->anchor_ = nullptr;
        anchor->debugger = nullptr;
    }
    return 0;
}

std::string luaDebugValueText(lua_State* L, int index) {
    switch (lua_type(L, index)) {
        case LUA_TNIL: return "nil";
        case LUA_TBOOLEAN: return lua_toboolean(L, index) ? "true" : "false";
        case LUA_TNUMBER: {
            if (lua_isinteger(L, index)) return std::to_string(lua_tointeger(L, index));
            char text[64];
            std::snprintf(text, sizeof text, "%.14g", lua_tonumber(L, index));
            return text;
        }
        case LUA_TSTRING: {
            size_t length = 0;
            const char* s = lua_tolstring(L, index, &length);
            std::string out = "\"" + std::string(s, std::min<size_t>(length, 200)) + "\"";
            if (length > 200) out += "...";
            return out;
        }
        default: {
            char text[96];
            std::snprintf(text, sizeof text, "%s: %p", lua_typename(L, lua_type(L, index)), lua_topointer(L, index));
            return text;
        }
    }
}

LuaDebugger::LuaDebugger(lua_State* L) : L_(mainThread(L)) {
    auto* anchor = static_cast<Anchor*>(lua_newuserdata(L, sizeof(Anchor)));
    anchor->debugger = this;
    if (luaL_newmetatable(L, kAnchorType)) {
        lua_pushcfunction(L, luaDebuggerAnchorGc);
        lua_setfield(L, -2, "__gc");
    }
    lua_setmetatable(L, -2);
    // A debugger made before on this state lets go of it (it no longer
    // touches the state, and the old anchor no longer points to it).
    if (auto* earlier = debuggerOf(L)) {
        if (earlier->anchor_) static_cast<Anchor*>(earlier->anchor_)->debugger = nullptr;
        earlier->anchor_ = nullptr;
    }
    anchor_ = anchor;
    lua_rawsetp(L, LUA_REGISTRYINDEX, &g_debuggerKey);
}

LuaDebugger::~LuaDebugger() {
    // Nothing to undo when the state is closed or another debugger took it.
    if (!L_ || !anchor_) return;
    static_cast<Anchor*>(anchor_)->debugger = nullptr;
    lua_sethook(L_, nullptr, 0, 0);
    lua_pushnil(L_);
    lua_rawsetp(L_, LUA_REGISTRYINDEX, &g_debuggerKey);
}

void LuaDebugger::setBreakpoint(const std::string& source, int line) {
    const std::pair<std::string, int> bp{stripped(source), line};
    if (std::find(breakpoints_.begin(), breakpoints_.end(), bp) == breakpoints_.end()) breakpoints_.push_back(bp);
    rearm();
}

void LuaDebugger::removeBreakpoint(const std::string& source, int line) {
    breakpoints_.erase(std::remove(breakpoints_.begin(), breakpoints_.end(), std::make_pair(stripped(source), line)),
                       breakpoints_.end());
    rearm();
}

void LuaDebugger::clearBreakpoints() {
    breakpoints_.clear();
    conditions_.clear();
    rearm();
}

void LuaDebugger::pauseAtNextLine() {
    step_ = Step::Into;
    rearm();
}

bool LuaDebugger::armed() const { return L_ && anchor_ && lua_gethook(L_) != nullptr; }

void LuaDebugger::rearm() {
    if (!L_ || !anchor_) return;
    const bool lines = !breakpoints_.empty() || step_ != Step::None;
    if (!lines && !profiling_) lua_sethook(L_, nullptr, 0, 0);
    else lua_sethook(L_, &LuaDebugger::hook, (lines ? LUA_MASKLINE : 0) | LUA_MASKCALL | LUA_MASKRET, 0);
}

void LuaDebugger::startProfiling() {
    profile_.clear();
    profileStacks_.clear();
    profiling_ = true;
    rearm();
}

std::vector<LuaProfileEntry> LuaDebugger::stopProfiling() {
    profiling_ = false;
    rearm();
    std::vector<LuaProfileEntry> out;
    for (auto& [key, entry] : profile_) out.push_back(entry);
    std::sort(out.begin(), out.end(), [](const LuaProfileEntry& a, const LuaProfileEntry& b) { return a.selfMs > b.selfMs; });
    profileStacks_.clear();
    return out;
}

void LuaDebugger::profileCall(lua_State* L, lua_Debug* ar) {
    if (!lua_getinfo(L, "Sn", ar)) return;
    const std::string source = ar->source ? ar->source : "";
    const std::string name = ar->name ? ar->name : "";
    // A Lua function by where it is defined (a tail call has no name, so the
    // name is taken from any call that has one); a C function by its name.
    const bool c = ar->what && std::string(ar->what) == "C";
    const std::string key = c ? "C " + name : source + ":" + std::to_string(ar->linedefined);
    auto& entry = profile_[key];
    if (entry.calls == 0) {
        entry.source = source;
        entry.line = ar->linedefined > 0 ? ar->linedefined : 0;
    }
    if (entry.function.empty() || entry.function == "function")
        entry.function = !name.empty() ? name : (ar->what && std::string(ar->what) == "main" ? "(main chunk)" : "function");
    ++entry.calls;
    profileStacks_[L].push_back({key, std::chrono::steady_clock::now(), 0});
}

void LuaDebugger::profileReturn(lua_State* L) {
    auto it = profileStacks_.find(L);
    if (it == profileStacks_.end() || it->second.empty()) return;   // called before profiling started
    ProfileFrame frame = std::move(it->second.back());
    it->second.pop_back();
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - frame.start).count();
    auto& entry = profile_[frame.key];
    entry.totalMs += ms;
    entry.selfMs += std::max(0.0, ms - frame.childMs);
    if (!it->second.empty()) it->second.back().childMs += ms;
}

const std::pair<std::string, int>* LuaDebugger::matches(const std::string& source, int line) const {
    const std::string s = stripped(source);
    for (const auto& bp : breakpoints_) {
        const auto& [file, at] = bp;
        if (at != line) continue;
        if (s == file) return &bp;
        if (s.size() > file.size() && s.compare(s.size() - file.size(), file.size(), file) == 0 &&
            s[s.size() - file.size() - 1] == '/')
            return &bp;
    }
    return nullptr;
}

void LuaDebugger::setBreakpointCondition(const std::string& source, int line, const std::string& condition) {
    const auto key = std::make_pair(stripped(source), line);
    if (condition.empty()) conditions_.erase(key); else conditions_[key] = condition;
}

std::string LuaDebugger::breakpointCondition(const std::string& source, int line) const {
    auto it = conditions_.find(std::make_pair(stripped(source), line));
    return it == conditions_.end() ? std::string() : it->second;
}

void LuaDebugger::hook(lua_State* L, lua_Debug* ar) {
    if (LuaDebugger* debugger = debuggerOf(L)) debugger->onHook(L, ar);
}

void LuaDebugger::onHook(lua_State* L, lua_Debug* ar) {
    if (profiling_) {
        if (ar->event == LUA_HOOKCALL) profileCall(L, ar);
        else if (ar->event == LUA_HOOKTAILCALL) { profileReturn(L); profileCall(L, ar); }
        else if (ar->event == LUA_HOOKRET) profileReturn(L);
    }
    if (inHandler_) return;
    if (ar->event == LUA_HOOKCALL) { ++depth_; return; }
    if (ar->event == LUA_HOOKTAILCALL) return;
    if (ar->event == LUA_HOOKRET) { --depth_; return; }
    if (ar->event != LUA_HOOKLINE) return;
    if (!lua_getinfo(L, "Sl", ar)) return;
    const std::string source = ar->source ? ar->source : "";
    LuaDebugStop stop;
    bool stopHere = false;
    switch (step_) {
        case Step::Into: stopHere = true; stop.reason = LuaDebugStop::Reason::Step; break;
        case Step::Over: stopHere = depth_ <= stepDepth_; stop.reason = LuaDebugStop::Reason::Step; break;
        case Step::Out: stopHere = depth_ < stepDepth_; stop.reason = LuaDebugStop::Reason::Step; break;
        case Step::None: break;
    }
    if (const auto* bp = stopHere ? nullptr : matches(source, ar->currentline)) {
        // The line event fires once each time the line is reached (again
        // in a loop), not for each of its instructions. A condition is
        // read in the frame: a false one goes on; one that fails stops,
        // with its error, so a typo is seen.
        stopHere = true;
        stop.reason = LuaDebugStop::Reason::Breakpoint;
        if (auto c = conditions_.find(*bp); c != conditions_.end()) {
            bool truthy = false;
            auto [ok, text] = evaluateIn(L, c->second, 0, &truthy);
            if (ok && !truthy) return;
            if (!ok) stop.conditionError = c->second + ": " + text;
        }
    }
    if (!stopHere) return;
    // The stack, innermost first, with each Lua frame's locals and upvalues.
    for (int level = 0; level < 64; ++level) {
        lua_Debug frame;
        if (!lua_getstack(L, level, &frame)) break;
        if (!lua_getinfo(L, "Slnu", &frame)) break;
        LuaDebugFrame f;
        f.source = frame.source ? frame.source : "";
        f.line = frame.currentline > 0 ? frame.currentline : 0;
        f.function = frame.name ? frame.name : "";
        f.what = frame.what ? frame.what : "";
        for (int i = 1; i < 256; ++i) {
            const char* name = lua_getlocal(L, &frame, i);
            if (!name) break;
            if (name[0] != '(') f.locals.emplace_back(name, luaDebugValueText(L, -1));
            lua_pop(L, 1);
        }
        lua_getinfo(L, "f", &frame);   // the function, for its upvalues
        for (int i = 1; i < 256; ++i) {
            const char* name = lua_getupvalue(L, -1, i);
            if (!name) break;
            if (name[0] && std::string(name) != "_ENV") f.upvalues.emplace_back(name, luaDebugValueText(L, -1));
            lua_pop(L, 1);
        }
        lua_pop(L, 1);
        stop.frames.push_back(std::move(f));
    }
    LuaDebugAction action = LuaDebugAction::Continue;
    stoppedIn_ = L;
    inHandler_ = true;
    if (handler_) action = handler_(stop);
    inHandler_ = false;
    stoppedIn_ = nullptr;
    switch (action) {
        case LuaDebugAction::Continue: step_ = Step::None; break;
        case LuaDebugAction::StepInto: step_ = Step::Into; break;
        case LuaDebugAction::StepOver: step_ = Step::Over; stepDepth_ = depth_; break;
        case LuaDebugAction::StepOut: step_ = Step::Out; stepDepth_ = depth_; break;
        case LuaDebugAction::Stop: {
            step_ = Step::None;
            rearm();
            // luaL_error does not return (longjmp): free what the stop holds first.
            LuaDebugStop empty;
            std::swap(stop, empty);
        }
            luaL_error(L, "stopped in the Lua debugger");
            return;
    }
    rearm();
}

std::pair<bool, std::string> LuaDebugger::evaluate(const std::string& expression, int level) {
    if (!stoppedIn_) return {false, "the script is not stopped"};
    return evaluateIn(stoppedIn_, expression, level, nullptr);
}

std::pair<bool, std::string> LuaDebugger::evaluateIn(lua_State* L, const std::string& expression, int level, bool* truthy) {
    lua_Debug frame;
    if (!lua_getstack(L, level, &frame)) return {false, "no such frame"};
    const int top = lua_gettop(L);
    // An environment with the frame's locals and upvalues, then the globals.
    lua_newtable(L);
    const int env = lua_gettop(L);
    lua_getinfo(L, "f", &frame);
    for (int i = 1; i < 256; ++i) {
        const char* name = lua_getupvalue(L, -1, i);
        if (!name) break;
        if (name[0] && std::string(name) != "_ENV") lua_setfield(L, env, name);
        else lua_pop(L, 1);
    }
    lua_pop(L, 1);
    for (int i = 1; i < 256; ++i) {
        const char* name = lua_getlocal(L, &frame, i);
        if (!name) break;
        if (name[0] != '(') lua_setfield(L, env, name);   // later locals hide earlier ones and upvalues
        else lua_pop(L, 1);
    }
    lua_newtable(L);
    lua_pushglobaltable(L);
    lua_setfield(L, -2, "__index");
    lua_setmetatable(L, env);
    const std::string code = "return " + expression;
    if (luaL_loadbuffer(L, code.data(), code.size(), "=evaluate") != LUA_OK) {
        std::string error = lua_tostring(L, -1) ? lua_tostring(L, -1) : "syntax error";
        lua_settop(L, top);
        return {false, error};
    }
    lua_pushvalue(L, env);
    lua_setupvalue(L, -2, 1);   // its _ENV
    const bool ok = lua_pcall(L, 0, 1, 0) == LUA_OK;
    if (truthy) *truthy = ok && lua_toboolean(L, -1);
    std::string text = ok ? luaDebugValueText(L, -1) : (lua_tostring(L, -1) ? lua_tostring(L, -1) : "error");
    lua_settop(L, top);
    return {ok, text};
}

}  // namespace ce

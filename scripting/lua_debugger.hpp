#pragma once
/// The core of a Lua debugger for table and extension scripts (Lua Studio's
/// next step): breakpoints by source and line, stepping (into, over, out),
/// the call stack with each frame's locals and upvalues, and expressions
/// evaluated in a paused frame. Qt-free, over lua_sethook, so the GUI and
/// tests drive it the same way.
///
/// When a script stops, the handler is called on the thread that runs the
/// script, inside the hook, and returns what to do next. A window runs its
/// own event loop in the handler until the user picks an action; a test
/// answers at once. Stopping raises a Lua error in the script, which ends
/// it like any other error.
///
/// The hook is set only while there are breakpoints or a step is pending,
/// so a script that is not being debugged runs at full speed. Coroutines
/// (CE's threads) created after the debugger is armed inherit the hook;
/// ones created before do not stop.

#include <cstdint>
#include <chrono>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

struct lua_State;
struct lua_Debug;

namespace ce {

struct LuaDebugFrame {
    std::string source;      // the chunk's name: a file path, or "=name"
    int line = 0;            // the current line, 0 when unknown (a C function)
    std::string function;    // the function's name when Lua knows one
    std::string what;        // "Lua", "C" or "main"
    std::vector<std::pair<std::string, std::string>> locals;     // name, value as text
    std::vector<std::pair<std::string, std::string>> upvalues;
};

struct LuaDebugStop {
    enum class Reason { Breakpoint, Step, Pause } reason = Reason::Step;
    std::vector<LuaDebugFrame> frames;   // frames[0]: where it stopped
    std::string conditionError;          // a breakpoint's condition that failed to evaluate, and why
};

enum class LuaDebugAction { Continue, StepInto, StepOver, StepOut, Stop };

/// One function's share of a profile.
struct LuaProfileEntry {
    std::string function;    // its name when Lua knows one, else "function"
    std::string source;      // where it is defined
    int line = 0;            // the line it starts at (0 for a C function)
    uint64_t calls = 0;
    double totalMs = 0;      // from call to return, the functions it calls included
    double selfMs = 0;       // the same without them
};

class LuaDebugger {
public:
    explicit LuaDebugger(lua_State* L);
    ~LuaDebugger();
    LuaDebugger(const LuaDebugger&) = delete;
    LuaDebugger& operator=(const LuaDebugger&) = delete;

    /// A breakpoint at `line` of `source`: a chunk name ("=Lua Engine"), a
    /// file's path, or the end of one ("main.lua" matches "/x/main.lua").
    void setBreakpoint(const std::string& source, int line);
    void removeBreakpoint(const std::string& source, int line);
    void clearBreakpoints();
    /// A Lua expression a breakpoint stops on only when true, read in the
    /// stopped frame (its locals and upvalues, then the globals); empty
    /// removes it. One that fails to evaluate stops, with its error.
    void setBreakpointCondition(const std::string& source, int line, const std::string& condition);
    std::string breakpointCondition(const std::string& source, int line) const;
    const std::vector<std::pair<std::string, int>>& breakpoints() const { return breakpoints_; }

    /// Stop at the next line any script runs (Pause, or Step Into before a run).
    void pauseAtNextLine();

    using Handler = std::function<LuaDebugAction(const LuaDebugStop&)>;
    void setHandler(Handler handler) { handler_ = std::move(handler); }

    /// While stopped (from the handler): the value of `expression` in frame
    /// `level` (0 is where it stopped), with that frame's locals and
    /// upvalues visible and the globals behind them, as text; or the error.
    /// Reading only: assignments do not reach the frame's locals.
    std::pair<bool, std::string> evaluate(const std::string& expression, int level = 0);

    bool armed() const;   // whether the hook is set

    /// Profiling: every call of the engine's Lua (and the C functions it
    /// calls) is counted and timed from here, until stopProfiling, which
    /// returns the functions by self time, most first.
    void startProfiling();
    std::vector<LuaProfileEntry> stopProfiling();
    bool profiling() const { return profiling_; }

private:
    static void hook(lua_State* L, lua_Debug* ar);
    void onHook(lua_State* L, lua_Debug* ar);
    void rearm();
    const std::pair<std::string, int>* matches(const std::string& source, int line) const;
    static std::pair<bool, std::string> evaluateIn(lua_State* L, const std::string& expression, int level, bool* truthy);

    lua_State* L_;   // null once the state is closed (its anchor's __gc)
    void* anchor_ = nullptr;   // the registry userdata that points back here
    friend int luaDebuggerAnchorGc(lua_State* L);
    lua_State* stoppedIn_ = nullptr;   // the thread being inspected, while stopped
    std::vector<std::pair<std::string, int>> breakpoints_;
    std::map<std::pair<std::string, int>, std::string> conditions_;
    Handler handler_;
    enum class Step { None, Into, Over, Out } step_ = Step::None;
    int depth_ = 0;          // call depth, counted by the call and return hooks
    int stepDepth_ = 0;      // the depth a step over or out started at
    bool inHandler_ = false;

    struct ProfileFrame { std::string key; std::chrono::steady_clock::time_point start; double childMs = 0; };
    bool profiling_ = false;
    std::map<std::string, LuaProfileEntry> profile_;            // "source:line" (or "C name") -> totals
    std::map<lua_State*, std::vector<ProfileFrame>> profileStacks_;   // per coroutine
    void profileCall(lua_State* L, lua_Debug* ar);
    void profileReturn(lua_State* L);
};

/// A value as the debugger shows it, without running any of the script's
/// code (no __tostring): numbers, booleans, nil, strings quoted and cut at
/// 200 bytes, other values by type and address.
std::string luaDebugValueText(lua_State* L, int index);

}  // namespace ce

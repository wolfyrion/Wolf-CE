#pragma once
/// {$luacode name=register ...} ... {$asm} in Auto Assembler scripts: Lua run
/// each time the game reaches that code, with the named registers as Lua
/// variables, their new values written back to the registers.
///
/// Cheat Engine injects its own Lua client into the game for this. Wolf CE
/// assembles a short x86 stub at the place instead: it takes the site's
/// lock, stores the registers in a block beside the stub, raises a flag and
/// waits (pause loop). Wolf CE polls the block (LuaCodeHub::poll, from the
/// thread that owns Lua), runs the Lua, writes the registers back and
/// answers. When nobody answers within kLuaCodeWaitMs (measured with the
/// time stamp counter, so it is the same span on every CPU), the stub goes
/// on with the registers unchanged and marks the block; from then on it does
/// not wait at all, until a poll clears the mark. So a busy Wolf CE loses
/// no request, and a Wolf CE that is gone stalls the game once, for that
/// span, and never again.
///
/// Block layout (little endian): +0 lock (dword), +4 state (0 idle,
/// 1 request, 2 answered), +8 the wait's start (time stamp, low dword),
/// +12 nobody answered (dword), +16 one qword per register.
#include "core/autoasm.hpp"

#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <sys/types.h>
#include <utility>
#include <vector>

namespace ce {

/// The registers {$luacode} takes on a target of `pointerWidth` bytes:
/// rax..r15 and their 32-bit halves on x86-64, eax..edi on x86.
bool luaCodeRegister(const std::string& name, uint8_t pointerWidth);

/// How long a stub waits for its answer.
inline constexpr int kLuaCodeWaitMs = 200;
/// That span in ticks of this machine's time stamp counter.
uint32_t luaCodeWaitTicks();

/// The stub for site `index` with `params` ({name, register}), as Auto
/// Assembler text (labels declared, block included). Empty with `error`
/// set for a register it does not take.
std::string luaCodeStub(int index, const std::vector<std::pair<std::string, std::string>>& params, uint8_t pointerWidth,
                        std::string& error);

/// The Lua chunk run for one request: the registers as locals, the body, and
/// a return of their values as text ("12 -3").
std::string luaCodeChunk(const LuaCodeSite& site, const std::vector<int64_t>& values);

class LuaCodeHub {
public:
    static LuaCodeHub& instance();

    /// A site the game can now reach. `run` evaluates a Lua chunk to its
    /// string result on the thread that calls poll().
    /// `owner` (may be null) is what `run` depends on, for clearOwner.
    void add(pid_t pid, const LuaCodeSite& site, AutoAssembler::LuaEvaluator run, const void* owner = nullptr);
    bool empty() const;
    size_t size() const;
    /// Forgets the sites of `pid` (0: all).
    void clear(pid_t pid = 0);
    /// Forgets the sites whose Lua runs in `owner` (a Lua state closing).
    void clearOwner(const void* owner);
    /// Called when a site is added: a front end starts polling then.
    void setOnAdd(std::function<void()> onAdd);

    /// Answers every request waiting in a site: runs its Lua and writes the
    /// registers back. A site whose block cannot be read any more (the script
    /// was disabled, the game ended) is dropped. The number answered.
    size_t poll();

private:
    struct Entry {
        pid_t pid = 0;
        LuaCodeSite site;
        AutoAssembler::LuaEvaluator run;
        const void* owner = nullptr;
    };
    mutable std::mutex mutex_;
    std::vector<Entry> entries_;
    std::function<void()> onAdd_;
};

} // namespace ce

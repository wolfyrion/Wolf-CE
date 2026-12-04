#pragma once
/// Lua 5.3 scripting engine with CE API bindings.

#include "platform/process_api.hpp"
#include "scanner/memory_scanner.hpp"
#include "symbols/elf_symbols.hpp"
#include "core/types.hpp"                // CpuContext
#include "core/simple_hook.hpp"          // SimpleHook (createSimpleHook registry)
#include <optional>
#include <string>
#include <expected>
#include <functional>
#include <memory>
#include <deque>
#include <map>
#include <vector>
#include <mutex>
#include <condition_variable>

struct lua_State;

namespace ce {

class IAddressList;
struct CheatTable;
class DebugSession;
enum class DebugEventType;
namespace os { class CEServerClient; }

/// The Lua state's symbol resolver for the attached process, loaded on first
/// use (CE's symbol handler is ready as soon as a process is open).
SymbolResolver* luaSymbolResolver(lua_State* L);

class LuaEngine {
public:
    LuaEngine();
    ~LuaEngine();

    LuaEngine(const LuaEngine&) = delete;

    /// Set the target process (enables memory functions in Lua).
    void setProcess(ProcessHandle* proc);
    void setOwnedProcess(std::unique_ptr<ProcessHandle> proc);
    /// A process was opened (by the window, or by Lua's openProcess): calls
    /// the script's own hooks when it defined them, as Cheat Engine does:
    /// the global `onOpenProcess(processid)` and
    /// `MainForm.OnProcessOpened(processid, processhandle, caption)`. A
    /// hook that opens a process itself is not called again from inside.
    void notifyProcessOpened(const std::string& caption = {});

    /// Take ownership of the ceserver client backing a remote process handle. The
    /// client must outlive the RemoteProcessHandle that references it, so the engine
    /// holds it here (destroyed after ownedProc_). Set it BEFORE setOwnedProcess.
    void setOwnedCeserverClient(std::unique_ptr<os::CEServerClient> client);
    /// The ceserver client behind the opened remote process, or null.
    os::CEServerClient* ceserverClient() const { return ownedCeserverClient_.get(); }
    void setResolver(SymbolResolver* resolver);

    /// Set the live cheat-table address list. The MemoryRecord/AddressList Lua API
    /// becomes usable once a non-null pointer is set. Subscribes a single activation
    /// dispatcher that fans out to per-record OnActivate callbacks stored in the Lua
    /// registry.
    void setAddressList(IAddressList* list);
    IAddressList* addressList() const { return addressList_; }

    /// Execute a Lua string. Returns error message or empty on success.
    std::string execute(const std::string& code);
    /// The same with a chunk name ("=Lua Studio"), which error messages and
    /// the debugger's breakpoints use.
    std::string execute(const std::string& code, const std::string& chunkName);

    /// Execute a Lua string and return its first return value coerced to a
    /// string. Used by AutoAssembler {$lua} blocks: the Lua chunk's return
    /// value is spliced back into the AA stream.
    /// On Lua error returns std::unexpected with the Lua error message.
    std::expected<std::string, std::string> evalToString(const std::string& code);
    /// The same with a chunk name ("=Table Lua Script"): error messages and
    /// the debugger use it, and the code is kept under that name for Lua
    /// Studio (chunkNames, chunkText) to show where a script stopped.
    std::expected<std::string, std::string> evalToString(const std::string& code, const std::string& chunkName);
    std::vector<std::string> chunkNames() const;
    std::optional<std::string> chunkText(const std::string& chunkName) const;
    void setChunkText(const std::string& chunkName, const std::string& code) { namedChunks_[chunkName] = code; }
    /// Whether code compiles, without running it.
    bool compiles(const std::string& code);

    /// Execute a Lua file.
    std::string executeFile(const std::string& path);

    /// Set a callback for Lua print output.
    void setOutputCallback(std::function<void(const std::string&)> cb) { outputCb_ = std::move(cb); }
    const std::function<void(const std::string&)>& outputCallback() const { return outputCb_; }

    /// showMessage and messageDialog of a script: the text for the person
    /// (the GUI shows it; without a callback it goes to stderr only).
    void setMessageCallback(std::function<void(const std::string&)> cb) { messageCb_ = std::move(cb); }
    void showMessage(const std::string& text) const { if (messageCb_) messageCb_(text); }

    lua_State* state() { return L_; }
    /// Trainer mode: scripts read only files under `folder` (empty: no limit).
    void setFileReadRoot(const std::string& folder);
    /// The loaded table's raw sections (CheatTable::rawSectionsXml), for
    /// findTableFile; set before the table's Lua runs.
    void setTableSections(const std::string& xml);
    /// The sections after the table's Lua changed its files (createTableFile,
    /// TableFile.delete), for the table's next save; nullopt when unchanged.
    std::optional<std::string> changedTableSections() const;
    /// The loaded table's forms (CheatTable::rawFormsXml), for a form's
    /// saveCurrentStateAsDesign; set before the table's Lua runs.
    void setTableForms(const std::string& xml);
    /// The forms after the table's Lua saved a form's state as its design,
    /// for the table's next save; nullopt when unchanged.
    std::optional<std::string> changedTableForms() const;

    /// The whole current table, for Lua saveTable and the trainer generators.
    /// The GUI supplies its own (everything Save Table writes); without one,
    /// the table loadTable read is saved with the address list's changes, so
    /// what the list does not carry (options, offsets as written, structures,
    /// files, the table's Lua) is kept.
    void setTableBuilder(std::function<CheatTable()> builder) { tableBuilder_ = std::move(builder); }
    const std::function<CheatTable()>& tableBuilder() const { return tableBuilder_; }
    /// The window's own attach for Lua openProcess(pid): in the GUI a table
    /// that opens its game attaches the whole window (address list, memory
    /// view), not only the engine. Returns whether the window now has it.
    void setOpenProcessHandler(std::function<bool(int pid, const std::string& name)> handler) { openProcessHandler_ = std::move(handler); }
    const std::function<bool(int, const std::string&)>& openProcessHandler() const { return openProcessHandler_; }
    /// What loadTable read, kept for saveTable (opaque here; see
    /// lua_bindings_addresslist.cpp).
    std::shared_ptr<void>& loadedTable() { return loadedTable_; }

    // ── Interactive debugger backing the Lua debug_* API (P2 #15) ──
    struct DebugHit {
        pid_t tid=0;
        uintptr_t address=0;
        CpuContext context{};
        DebugEventType type{};
        uint64_t generation=0;
        int signal=0;
        pid_t exitingTid=0;
    };
    ProcessHandle* process() const { return proc_; }
    /// Lazily create + attach a DebugSession to the current process, wiring a
    /// tracer-thread callback that queues each breakpoint hit for the Lua thread.
    /// Returns null if no process is set or the attach fails.
    DebugSession* debugSession();
    /// True if a debug session is attached.
    bool debugAttached() const;
    /// Detaches the debug session (its breakpoints removed, the game running
    /// on). False when none was attached.
    bool detachDebugger();
    /// Pop the next queued breakpoint hit, waiting up to timeoutMs. False on timeout.
    bool nextDebugHit(DebugHit& out, int timeoutMs);

    static LuaEngine* instanceFromState(lua_State* L);

    // ── CE timer API backing (createTimer / timer_setInterval / timer_onTimer) ──
    // Timers fire their Lua callback from pumpTimers(), which the host calls on the
    // Lua thread (the GUI drives it with a QTimer). cbRef is a luaL_ref into the
    // registry. Returns the new timer id.
    int  createTimer(double intervalMs);
    void setTimerInterval(int id, double intervalMs);
    void setTimerCallback(int id, int cbRef);   // luaL_ref value; replaces+frees any prior
    void setTimerEnabled(int id, bool enabled);
    void destroyTimer(int id);
    bool isTimer(int id) const { return timers_.contains(id); }
    /// Fire every enabled timer whose interval has elapsed. Safe to call often.
    void pumpTimers();

    // ── CE stringlist object (createStringlist / stringlist_* ) ──
    // A named list of strings; indices are 0-based (CE convention).
    int  createStringlist();
    void stringlistAdd(int id, const std::string& s);
    int  stringlistCount(int id) const;
    std::string stringlistGet(int id, int index) const;
    void stringlistSet(int id, int index, const std::string& s);
    void stringlistRemove(int id, int index);
    void stringlistClear(int id);
    bool isStringlist(int id) const { return stringlists_.contains(id); }
    void destroyStringlist(int id) { stringlists_.erase(id); }

    // ── createSimpleHook / removeSimpleHook registry ──
    int addHook(const SimpleHook& h) { int id = nextObjectId_++; hooks_[id] = h; return id; }
    const SimpleHook* hook(int id) const { auto it = hooks_.find(id); return it == hooks_.end() ? nullptr : &it->second; }
    void eraseHook(int id) { hooks_.erase(id); }
    bool isHook(int id) const { return hooks_.contains(id); }

    /// Host hook for selectFilePath(sender, settingName): opens a file chooser and
    /// returns the chosen path (empty = cancelled). Unset (headless) => returns "".
    void setFilePicker(std::function<std::string(const std::string& settingName)> cb) {
        filePicker_ = std::move(cb);
    }
    std::string pickFilePath(const std::string& settingName) {
        return filePicker_ ? filePicker_(settingName) : std::string();
    }

    bool notifyingProcessOpened_ = false;
    std::function<void(const std::string&)> outputCb_;
    std::function<void(const std::string&)> messageCb_;
    std::map<std::string, std::string> namedChunks_;   // chunk name -> code, for Lua Studio

private:
    std::function<CheatTable()> tableBuilder_;
    std::function<bool(int, const std::string&)> openProcessHandler_;
    std::shared_ptr<void> loadedTable_;
    void registerBindings();
    void resetTarget();

    lua_State* L_ = nullptr;
    // Declared before ownedProc_ so it is destroyed AFTER the remote handle that
    // points into it (members destroy in reverse declaration order).
    std::unique_ptr<os::CEServerClient> ownedCeserverClient_;
    std::unique_ptr<ProcessHandle> ownedProc_;
    ProcessHandle* proc_ = nullptr;
    SymbolResolver* resolver_ = nullptr;
    IAddressList* addressList_ = nullptr;

    // Order matters: debugSession_ is declared LAST so it is destroyed FIRST —
    // its destructor joins the tracer thread, whose callback touches the members
    // below, so they must still be alive during that join.
    std::mutex debugMutex_;
    std::condition_variable debugCv_;
    std::deque<DebugHit> debugQueue_;
    std::unique_ptr<DebugSession> debugSession_;

    struct LuaTimer { double intervalMs = 1000; double lastMs = 0; int cbRef = -2 /*LUA_NOREF*/; bool enabled = true; };
    std::map<int, LuaTimer> timers_;
    std::map<int, std::vector<std::string>> stringlists_;
    std::map<int, SimpleHook> hooks_;
    int nextObjectId_ = 1;   // shared id space for timers + stringlists + hooks
    std::function<std::string(const std::string&)> filePicker_;
};

/// Register extended CE API bindings (defined in lua_bindings.cpp)
void registerExtendedBindings(lua_State* L);

/// The names a table put in getAutoAttachList() ("Sam2.exe").
std::vector<std::string> autoAttachNames(lua_State* L);

} // namespace ce

#pragma once
/// Auto-assembler engine — parses CE-style scripts and injects code into processes.

#include "platform/process_api.hpp"
#include "arch/assembler.hpp"
#include "arch/disassembler.hpp"
#include "scanner/memory_scanner.hpp"
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <functional>
#include <optional>
#include <expected>
#include <map>
#include <set>
#include <memory>
#include <mutex>
#include <atomic>
#include "arch/target_arch.hpp"

namespace ce {
namespace os {class NativeMemoryImage;}
class SymbolResolver;

/// Tracks state needed to disable (undo) an auto-assembler script.
struct DisableInfo {
    struct Ownership {std::mutex mutex;bool complete=false;
        // Bytes restored in place of the saved originals, applied in order:
        // originals an older script handed over when it was disabled under
        // this one's writes, and what this script's [DISABLE] section wrote.
        std::vector<std::pair<uintptr_t, std::vector<uint8_t>>> restoreOverrides;};
    struct AllocEntry { std::string name; uintptr_t address; size_t size;
        std::shared_ptr<std::atomic<bool>> released;
        std::shared_ptr<Ownership> owner;
        std::shared_ptr<os::NativeMemoryImage> image;
    };
    struct OriginalBytes {
        uintptr_t address;
        std::vector<uint8_t> bytes;
        std::vector<uint8_t> written;
        bool executable = false;
        std::shared_ptr<std::atomic<bool>> allocationReleased;
        bool verifyOwnership = false;
    };

    std::vector<AllocEntry> allocs;
    std::vector<OriginalBytes> originals;
    std::unordered_map<std::string, uintptr_t> symbols;
    struct Protection {
        uintptr_t address;
        size_t size;
        MemProt protection;
        std::shared_ptr<std::atomic<bool>> allocationReleased;
    };
    std::vector<Protection> protections;
    std::shared_ptr<os::NativeMemoryImage> image;
    std::shared_ptr<Ownership> ownership;
    // Allocation and label addresses of the [ENABLE] run, which the
    // [DISABLE] section can name ("stop: dd 1").
    std::unordered_map<std::string, uintptr_t> scriptSymbols;
    // Set by a successful execute(): disable() runs the script's [DISABLE]
    // section once before restoring. A failed activation's leftovers and a
    // retried cleanup only restore.
    bool runDisableSection = false;
};

/// Result of auto-assembler execution.
/// A {$luacode} place in an enabled script (core/lua_code.hpp): its block
/// beside the stub, the Lua names and the registers they stand for, the Lua.
struct LuaCodeSite {
    uintptr_t block = 0;
    std::vector<std::pair<std::string, std::string>> params;   // {name, register}
    std::string body;
    uint8_t pointerWidth = 8;
};

struct AutoAsmResult {
    bool success = false;
    std::string error;
    DisableInfo disableInfo;
    std::vector<std::string> log; // Execution log messages
    // disable(): the [DISABLE] section failed and its writes were undone, so
    // the saved bytes restored the script instead (success stays true).
    std::string disableSectionError;
    // check(): the instruction lines of the checked section after
    // preprocessing and parsing (labels, data and directives as the
    // assembler sees them), for a caller that checks them further.
    std::vector<std::string> checkedLines;
    // execute(): the {$luacode} places the script made (also given to LuaCodeHub).
    std::vector<LuaCodeSite> luaCodeSites;
};

/// The auto-assembler engine.
class AutoAssembler {
public:
    using CustomCommandHandler = std::function<bool(const std::string& args,
        std::vector<std::string>& outputLines, std::vector<std::string>& log,
        std::string& error)>;
    using ScriptHook = std::function<bool(std::string& code,
        std::vector<std::string>& log, std::string& error)>;

    AutoAssembler() = default;

    /// Execute an auto-assembler script (enable section).
    AutoAsmResult execute(ProcessHandle& proc, const std::string& script);

    /// Execute the disable section of a script, using saved DisableInfo.
    AutoAsmResult disable(ProcessHandle& proc, const std::string& script, const DisableInfo& info);

    /// Syntax check only (no memory modifications).
    AutoAsmResult check(const std::string& script);
    /// The same for one section ("ENABLE" or "DISABLE"), as CE runs it: the
    /// lines outside every section belong to both, comments left out. A
    /// script without sections is all [ENABLE].
    AutoAsmResult checkSection(const std::string& script, const std::string& section);

    /// Register a global symbol (accessible to scripts). Explicit symbols take
    /// precedence over module names until unregistered.
    void registerSymbol(const std::string& name, uintptr_t address);
    void unregisterSymbol(const std::string& name);
    /// Resolve an explicit symbol or a module in the latest execute() snapshot.
    /// check() has no process and clears that module snapshot.
    uintptr_t resolveSymbol(const std::string& name) const;
    /// Names registered outside the assembler (Lua registerSymbol, the GUI's
    /// user symbols): consulted after the assembler's own symbols, as CE has
    /// one symbol table for both. Return 0 for an unknown name.
    void setUserSymbolLookup(std::function<uintptr_t(const std::string&)> lookup) { userSymbolLookup_ = std::move(lookup); }

    /// Register a parser extension command. Command names are case-insensitive.
    void registerCommand(const std::string& name, CustomCommandHandler handler);
    void unregisterCommand(const std::string& name);
    /// Commands every assembler knows (CE's registerAutoAssemblerCommand):
    /// a table's command works in record scripts and in autoAssemble alike.
    static void registerGlobalCommand(const std::string& name, CustomCommandHandler handler);
    static void unregisterGlobalCommand(const std::string& name);
    /// Who registered a global command (a Lua state): unregistering with an
    /// owner removes the command only while it is still that owner's.
    static void setGlobalCommandOwner(const std::string& name, const void* owner);
    static void unregisterGlobalCommand(const std::string& name, const void* owner);
    static bool hasGlobalCommand(const std::string& name);

    /// Prologues every assembler runs on a section's text before parsing it
    /// (CE's registerAutoAssemblerPrologue): `syntaxCheck` is true for a
    /// check without a process. Without `postAob` it runs first, before
    /// comments are stripped and {$lua} blocks expanded; with it, after the
    /// rest of preprocessing. Returns an id for unregisterGlobalPrologue.
    using PrologueHook = std::function<bool(std::string& code, bool syntaxCheck, std::string& error)>;
    static int registerGlobalPrologue(PrologueHook hook, bool postAob = false);
    static bool unregisterGlobalPrologue(int id);

    /// Assemblers every Auto Assembler asks first for each instruction line
    /// (CE's registerAssembler): bytes for the line at that address, or
    /// nothing to leave it to the next one and then the built-in assembler.
    /// The newest registered is asked first. Returns an id.
    using InstructionHook = std::function<std::optional<std::vector<uint8_t>>(uintptr_t address, const std::string& line)>;
    static int registerGlobalAssembler(InstructionHook hook);
    static bool unregisterGlobalAssembler(int id);
    /// The bytes the registered assemblers give for `line`, newest first.
    static std::optional<std::vector<uint8_t>> askGlobalAssemblers(uintptr_t address, const std::string& line);

    /// Register script transformation hooks for plugin-style preprocessing.
    void addPreprocessorHook(ScriptHook hook);
    void addPostprocessorHook(ScriptHook hook);
    void clearPreprocessorHooks();
    void clearPostprocessorHooks();

    /// Set the Lua evaluator used to expand `{$lua} ... {$asm}` (or `{$endlua}`)
    /// blocks at preprocess time. The evaluator runs the embedded Lua chunk
    /// and returns its return value as a string, which replaces the block in
    /// the AA stream. Without an evaluator set, encountering a `{$lua}` block
    /// is an explicit syntax error.
    using LuaEvaluator = std::function<std::expected<std::string, std::string>(const std::string& code)>;
    void setLuaEvaluator(LuaEvaluator eval) { luaEvaluator_ = std::move(eval); }
    /// What the evaluator depends on (a Lua state): LuaCodeHub forgets this
    /// script's {$luacode} places when it goes (LuaCodeHub::clearOwner).
    void setLuaOwner(const void* owner) { luaOwner_ = owner; }
    /// The evaluator {$luacode} places run their Lua with (they run later,
    /// many times); the {$lua} evaluator when none is set.
    void setLuaCodeEvaluator(LuaEvaluator eval) { luaCodeEvaluator_ = std::move(eval); }

    /// Refuse what reaches past the ProcessHandle: loadlibrary, loadbinary,
    /// include, createthread, createthreadandwait and {$ccode} read files from
    /// this computer or run code in the target directly. For scripts from an
    /// untrusted author, such as the AI agent tools.
    void setRestricted(bool restricted) { restricted_ = restricted; }
    /// check() also assembles each instruction, as CE's syntax check does:
    /// names it cannot know without a game (allocs, labels, aobscan results,
    /// registered and module symbols) stand for made-up addresses, so only
    /// the instruction itself can fail. x86-64 first, then 32-bit x86.
    void setCheckAssembly(bool on) { checkAssembly_ = on; }

    /// Take another assembler's registered symbols (registersymbol and
    /// globalalloc names), so a scratch assembler resolves what enabled
    /// scripts exported. Allocations are not shared, so it cannot free them.
    void copySymbolsFrom(const AutoAssembler& other) { globalSymbols_ = other.globalSymbols_; }

private:
    bool restricted_ = false;
    bool checkAssembly_ = false;
    // The INCLUDE files being read, outermost first, to report a cycle.
    std::vector<std::string> includeStack_;

    // ── Internal types ──
    struct Alloc { std::string name; size_t size = 0; uintptr_t preferred = 0; uintptr_t address = 0;
                   std::string preferredExpr;   // 3rd alloc arg, resolved at alloc time (may be a symbol)
                   bool global = false; };      // globalalloc: shared by name, never freed
    struct Label { std::string name; uintptr_t address; };
    struct Define { std::string name; std::string value; };
    struct DeferredThread {   // a createthread run after every write is in
        std::string addressExpr;
        bool wait = false;
        int timeoutMs = 5000;
    };
    // A globalalloc block a run maps: a rollback frees it and gives the name
    // back its previous block.
    struct NewGlobalBlock { std::string name; uintptr_t address; std::optional<DisableInfo::AllocEntry> previous; bool wasGlobal; };
    // parseLine's larger directives.
    std::optional<bool> parseAobScanLine(const std::string& line, const std::string& upper,
        std::vector<Alloc>& allocs, std::vector<Label>& labels, std::vector<Define>& defines,
        std::vector<std::string>& log, ProcessHandle* proc, std::string& error);
    std::optional<bool> parseIncludeLine(const std::string& line, const std::string& upper,
        std::vector<Alloc>& allocs, std::vector<Label>& labels, std::vector<Define>& defines,
        std::vector<std::string>& registeredSymbols, std::vector<std::string>& asmLines, std::vector<std::string>& log,
        ProcessHandle* proc, std::string& error, int includeDepth);
    // run()'s parts (see RunContext in autoasm.cpp): allocation, the patch
    // helpers with their undo, the deferred work, and the per-line handlers,
    // which say whether a line was theirs and, if so, whether assembly goes on.
    struct RunContext;
    bool allocateScriptMemory(RunContext& rc);
    std::shared_ptr<std::atomic<bool>> releaseFlagFor(RunContext& rc, uintptr_t address, size_t size);
    bool readBeforeRun(RunContext& rc, uintptr_t addr, uint8_t* out, size_t size);
    bool inGlobalAllocation(RunContext& rc, uintptr_t address, size_t size);
    bool patchTarget(RunContext& rc, uintptr_t addr, const std::vector<uint8_t>& bytes, bool mutableData);
    bool runDeferredWork(RunContext& rc);
    enum class LineResult : uint8_t { NotMine, Next, Fail };
    LineResult runLabelLine(RunContext& rc, const std::string& trimmedLine);
    LineResult runDirectiveLine(RunContext& rc, const std::string& trimmedLine);
    LineResult runDataLine(RunContext& rc, const std::string& trimmedLine, size_t lineIndex);
    struct AsmLine { std::string label; std::string code; uintptr_t targetAddr; };
    struct WriteBlock { uintptr_t address; std::vector<uint8_t> bytes; };

    // ── Parsing ──
    std::string extractSection(const std::string& script, const std::string& section);
    bool parseLine(const std::string& line,
        std::vector<Alloc>& allocs, std::vector<Label>& labels,
        std::vector<Define>& defines, std::vector<std::string>& registeredSymbols,
        std::vector<std::string>& asmLines, std::vector<std::string>& log,
        ProcessHandle* proc, std::string& error, int includeDepth = 0);

    // ── Resolution ──
    uintptr_t resolveAddress(const std::string& expr,
        const std::vector<Alloc>& allocs, const std::vector<Label>& labels,
        const std::vector<Define>& defines) const;
    // Module names in operands ("call game.exe+10"), from `from` on.
    std::string substituteModuleNames(const std::string& text, size_t from) const;
    std::string substituteSymbols(const std::string& line,
        const std::vector<Alloc>& allocs, const std::vector<Label>& labels,
        const std::vector<Define>& defines) const;
    bool resolveForwardLabels(const std::vector<std::string>& asmLines,
        const std::vector<Alloc>& allocs, std::vector<Label>& labels,
        const std::vector<Define>& defines, ProcessHandle& proc,
        std::vector<size_t>& reassemblySizes, std::string& error);
    bool selectTryExceptBranches(const std::vector<std::string>& asmLines,
        std::vector<std::string>& selectedLines,
        const std::vector<Alloc>& allocs, const std::vector<Label>& labels,
        const std::vector<Define>& defines, ProcessHandle* proc,
        std::vector<std::string>& log, std::string& error) const;
    bool tryBranchCanExecute(const std::vector<std::string>& branchLines,
        const std::vector<Alloc>& allocs, const std::vector<Label>& labels,
        const std::vector<Define>& defines, ProcessHandle* proc,
        std::string& reason) const;

    // ── Global symbol table ──
    // Thread-safety contract: a single AutoAssembler instance is NOT
    // thread-safe. execute()/disable() and the register*/unregister* methods
    // mutate the maps below without locking, so all calls on one instance must
    // be serialized on a single thread (current callers do this: the GUI owns
    // one instance driven from the UI thread, and Lua bindings construct fresh
    // per-call instances). Guard these maps with a mutex before sharing an
    // instance across threads.
    std::unordered_map<std::string, uintptr_t> globalSymbols_;
    std::function<uintptr_t(const std::string&)> userSymbolLookup_;
    // The execute() target's own symbol table, loaded on first use: scripts
    // name functions directly ("alloc(newmem,256,UpdateHealth)",
    // "define(hook,UpdateHealth)"). Valid only during execute().
    ProcessHandle* symbolProcess_ = nullptr;
    mutable std::shared_ptr<SymbolResolver> processSymbols_;
    uintptr_t processSymbol(const std::string& name) const;
    // Undeclared "name:" hook sites resolved in this run: the main module's
    // symbol first, never the C runtime's. runtimeOnly: only libc or ld has it.
    struct HookSiteSymbol { uintptr_t address = 0; bool runtimeOnly = false; };
    HookSiteSymbol hookSiteSymbol(const std::string& name);
    std::unordered_map<std::string, uintptr_t> hookSites_;
    std::unordered_map<std::string,std::weak_ptr<DisableInfo::Ownership>> symbolOwners_;
    std::unordered_map<std::string, DisableInfo::AllocEntry> knownAllocations_;
    std::unordered_set<std::string> globalAllocations_;   // names of globalalloc memory
    std::unordered_map<std::string, CustomCommandHandler> customCommands_;
    static std::mutex& globalCommandsMutex();
    struct GlobalPrologue { int id; bool postAob; PrologueHook hook; };
    struct GlobalAssembler { int id; InstructionHook hook; };
    static std::vector<GlobalAssembler>& globalAssemblers();
    static std::vector<GlobalPrologue>& globalPrologues();
    static std::unordered_map<std::string, const void*>& globalCommandOwners();
    bool runGlobalPrologues(std::string& code, bool postAob, std::vector<std::string>& log, std::string& error);
    static std::unordered_map<std::string, CustomCommandHandler>& globalCommands();
    std::vector<ScriptHook> preprocessorHooks_;
    std::vector<ScriptHook> postprocessorHooks_;
    LuaEvaluator luaEvaluator_;
    const void* luaOwner_ = nullptr;
    LuaEvaluator luaCodeEvaluator_;
    // {$luacode} places of the script being run, numbered from 1 (labels
    // wolf_luacode<N>_blk), filled by the preprocessor.
    std::vector<LuaCodeSite> pendingLuaCode_;
    TargetMachine programMachine_ = nativeTargetMachine();
    std::vector<ModuleInfo> targetModules_;
    bool standInModules_ = false;   // check(): any module name stands for an address
    struct CodeAllocation { uintptr_t address; size_t size; TargetMachine machine; };
    std::vector<CodeAllocation> codeAllocations_;
    std::map<AsmArch, std::unique_ptr<Assembler>> targetAssemblers_;
    std::set<std::pair<uintptr_t, size_t>> cleanedAllocations_;
    TargetMachine machineForCode(uintptr_t address) const;
    std::expected<std::vector<uint8_t>, std::string> assembleTarget(const std::string& code, uintptr_t address);
    struct NopPlan {std::vector<uint8_t> encoding;size_t size;};
    std::expected<NopPlan,std::string> planNops(uintptr_t address,size_t count);
    // before: this run's saved originals, laid over the live bytes so the
    // source is read as it was before the script wrote to it.
    std::expected<std::vector<uint8_t>, std::string> reassembleTarget(ProcessHandle& proc,uintptr_t source,uintptr_t destination,
        const std::vector<DisableInfo::OriginalBytes>* before = nullptr);
    AutoAsmResult cleanup(ProcessHandle& proc, const DisableInfo& info);
    /// Assemble one section. With undo, it is the [DISABLE] section of that
    /// activation: names from it resolve, it allocates nothing new, and its
    /// writes are kept unless it fails.
    AutoAsmResult run(ProcessHandle& proc, std::string code, const DisableInfo* undo);
    std::expected<void, std::string> runDisableSection(ProcessHandle& proc, const std::string& script,
        const DisableInfo& info, DisableInfo& saved, std::vector<std::string>& log, std::string& sectionError);

    // Scripts enabled through this assembler whose writes are not undone yet,
    // oldest first. Disabling one hands its original bytes under a newer
    // one's data writes to that newer one instead of writing them back.
    struct LivePatch {
        std::weak_ptr<DisableInfo::Ownership> owner;
        std::weak_ptr<os::NativeMemoryImage> image;
        pid_t pid = 0;
        std::vector<std::pair<uintptr_t, size_t>> ranges;
    };
    std::vector<LivePatch> livePatches_;
    struct Handover { std::shared_ptr<DisableInfo::Ownership> to; uintptr_t address; std::vector<uint8_t> bytes; };
    std::vector<Handover> planHandovers(DisableInfo& info, pid_t pid);

    /// Preprocess conditionals and embedded Lua/C in source order, then anonymous
    /// labels, preprocessor hooks, struct definitions and postprocessor hooks. Both
    /// execute() and check() call this so the two front-ends stay identical:
    /// a script that passes check() preprocesses byte-for-byte the same at
    /// execute() time.
    bool preprocessScript(std::string& code, std::vector<std::string>& log,
                          std::string& error, const std::set<std::string>& knownNames = {});

    bool expandLuaBlocks(std::string& code, std::vector<std::string>& log,
                         std::string& error);
    /// Expand `{$if}` / `{$else}` / `{$endif}` preprocessor regions. The
    /// condition expression is evaluated through luaEvaluator_ as a Lua chunk
    /// that returns its truthiness as text. Supports nested branches, skipping
    /// conditions and embedded code in inactive branches.
    bool expandConditionalBlocks(std::string& code, std::vector<std::string>& log,
                                 std::string& error);
    /// Resolve `@@:` anonymous labels and `@F`/`@B` forward/backward
    /// references. `@@:` defines an anonymous label; `@F` refers to the next
    /// `@@:` after the current line, `@B` to the previous one.
    bool resolveAnonymousLabels(std::string& code, std::vector<std::string>& log,
                                std::string& error);

    /// Compile the body of a `{$ccode}` block via libtcc, scan for the
    /// `_ce_inject` function's bytes, return an AA `db` line containing the
    /// machine code. Only defined when CECORE_HAVE_TINYCC is enabled; the
    /// out-of-line definition is gated by that macro.
    static bool compileCCodeBlock(const std::string& source,
                                  std::string& emittedAa,
                                  std::string& error);
};

/// The hint added when a pattern is not found in a Mono (Unity) game: the
/// code may not be compiled yet. Empty for other processes.
std::string uncompiledCodeHint(pid_t pid);

} // namespace ce

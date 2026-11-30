#pragma once
#include <cstdint>
#include <functional>
/// ELF symbol resolver — parses .dynsym/.symtab from ELF files to resolve addresses to names.

#include "platform/process_api.hpp"
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <unordered_set>

namespace ce {

struct Symbol {
    std::string name;
    uintptr_t   address;    // Absolute address in process memory
    size_t      size;
    std::string module;     // Module short name (e.g., "libc.so.6")
};

class SymbolResolver {
public:
    SymbolResolver() = default;

    /// Load symbols for all modules of a process.
    void loadProcess(ProcessHandle& proc);

    /// Load symbols from a single ELF file mapped at baseAddr.
    void loadModule(const std::string& path, const std::string& moduleName, uintptr_t baseAddr);

    /// Add JIT code names from a perf map ("START SIZE name" per line), as
    /// written by HotSpot, CoreCLR, V8/Node and LuaJIT. loadProcess() reads
    /// the target's /tmp/perf-<pid>.map automatically.
    void loadPerfMap(const std::string& path);

    /// Clear all loaded symbols.
    void clear();

    /// Resolve an address to a symbol string like "libc.so!printf+0x12"
    std::string resolve(uintptr_t address) const;

    /// Resolve a symbol name to an address. Returns 0 if not found.
    uintptr_t lookup(const std::string& name) const;

    /// Modules, by name without extension ("libc", "game"), whose symbols win
    /// when a plain name is in several modules (CE's setModulePreference).
    void setModulePreference(std::vector<std::string> modules);
    const std::vector<std::string>& modulePreference() const { return modulePreference_; }

    /// User-defined labels. These take priority over module symbols in
    /// resolve() (like Cheat Engine's user-defined symbols).
    void addUserSymbol(uintptr_t address, const std::string& name);
    void removeUserSymbol(uintptr_t address);
    /// A registered symbol (CE registerSymbol / registersymbol): several names
    /// may share one address, and each stays findable by name until it is
    /// unregistered by name. addUserSymbol is a label: one per address.
    void registerNamedSymbol(uintptr_t address, const std::string& name);
    void unregisterNamedSymbol(const std::string& name);
    /// The address of a user label or registered symbol, 0 when unknown.
    uintptr_t lookupUserSymbol(const std::string& name) const;
    /// All user-defined labels (address -> name), for persistence/enumeration.
    const std::map<uintptr_t, std::string>& userSymbols() const { return userSymbols_; }

    /// A last resort for "Class:Method" names nothing else knows: the Mono
    /// bridge of a Wine/Proton game sets it (CE's Mono symbol lookup).
    void setFallbackLookup(std::function<uintptr_t(const std::string&)> lookup) { fallback_ = std::move(lookup); }

    /// CE's registerSymbolLookupCallback / registerAddressLookupCallback:
    /// asked for names (after the loaded symbols) and for addresses (before
    /// them when `first`). Return an id for removing it.
    int addLookupCallback(std::function<uintptr_t(const std::string&)> callback);
    int addAddressCallback(std::function<std::string(uintptr_t)> callback, bool first);
    void removeCallback(int id);
    /// Registered symbols (name -> address), and removing every one of them.
    std::map<std::string, uintptr_t> registeredSymbols() const;
    void clearRegisteredSymbols();

    /// Get all symbols (for listing).
    const std::vector<Symbol>& symbols() const { return symbols_; }

    /// Every loaded symbol whose name in its file is `raw`: a C name, or a
    /// mangled C++ name ("_ZN6Player12UpdateHealthEi") that symbols() lists
    /// demangled.
    std::vector<const Symbol*> symbolsByRawName(const std::string& raw) const;

    /// Number of loaded symbols.
    size_t count() const { return symbols_.size(); }

private:
    std::string resolveBuiltin(uintptr_t address) const;
    void resolveIfuncs(ProcessHandle& proc);
    struct PendingIfunc { std::string name; uintptr_t resolver = 0; std::string module; };
    std::vector<PendingIfunc> pendingIfuncs_;
    std::unordered_map<uintptr_t, uintptr_t> irelativeSlots_;   // resolver -> GOT slot
    std::unordered_set<std::string> localNames_;   // names whose nameIndex_ entry is an STB_LOCAL symbol
    // followDebugLink: when a stripped binary (no .symtab) is found, look up its
    // separate debug file via build-id / .gnu_debuglink and load that too. Set
    // false when recursing into the debug file to avoid loops.
    void parseElfSymbols(const std::string& path, const std::string& moduleName,
                         uintptr_t baseAddr, bool followDebugLink = true);
    // ELFCLASS32 symbol tables, including verified separate debug files.
    // Only the .dynsym/.symtab population is
    // needed here (to resolve e.g. __libc_dlopen_mode in a 32-bit libc for
    // injection); the PLT/reloc import-naming pass stays 64-bit-only.
    void parseElf32Symbols(const std::string& path, const std::string& moduleName,
                           uintptr_t baseAddr, bool followDebugLink);
    // A PE image (Wine/Proton module) exposes its functions via the export table,
    // not an ELF symtab; load those as symbols so addresses in it symbolicate.
    void parsePeExports(const std::string& path, const std::string& moduleName,
                        uintptr_t baseAddr);

    std::vector<Symbol> symbols_;
    // Sorted by address for binary search in resolve()
    std::map<uintptr_t, size_t> addrIndex_; // address → index into symbols_
    std::unordered_map<std::string, uintptr_t> nameIndex_; // name → address
    // Raw name -> index into symbols_, for the symbols whose name was demangled.
    std::unordered_multimap<std::string, size_t> mangledIndex_;
    std::unordered_map<std::string, uintptr_t> userNameIndex_;
    std::map<uintptr_t, std::string> userSymbols_;         // user-defined labels
    std::function<uintptr_t(const std::string&)> fallback_;
    std::map<int, std::function<uintptr_t(const std::string&)>> lookupCallbacks_;
    std::map<int, std::pair<std::function<std::string(uintptr_t)>, bool>> addressCallbacks_;
    int nextCallbackId_ = 1;
    // "module.symbol" and "module!symbol" (CE's kernel32.VirtualAlloc), the
    // module without its extension and in any case; built when first needed.
    mutable std::unordered_map<std::string, uintptr_t> qualifiedIndex_;
    std::vector<std::string> modulePreference_;   // lowercase, without extension
    void buildQualifiedIndex() const;
    mutable size_t qualifiedBuiltFor_ = SIZE_MAX;
};

} // namespace ce

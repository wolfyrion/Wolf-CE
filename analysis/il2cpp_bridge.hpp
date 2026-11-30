#pragma once
/// Cheat Engine's mono_* functions for Unity IL2CPP games (GameAssembly.dll
/// under Wine/Proton, GameAssembly.so or libil2cpp.so natively), answered
/// from the game's own files: global-metadata.dat and the GameAssembly
/// binary (analysis/il2cpp_binary). Nothing runs in the game.
///
/// Classes, images and methods are named by handles of this bridge (not the
/// runtime's pointers, which only code inside the game could get). A method's
/// code address is the module base plus its RVA; a field's offset comes from
/// the binary's field-offset table. Static field addresses need the running
/// runtime: for a Windows build under Wine or Proton the in-game agent asks
/// GameAssembly.dll (os::WineMono::il2cppStaticFieldData).

#include "analysis/il2cpp_binary.hpp"

#include <expected>
#include <map>
#include <memory>
#include <string>
#include <vector>
#include <sys/types.h>

namespace ce {

class ProcessHandle;

class Il2CppBridge {
public:
    static std::expected<std::shared_ptr<Il2CppBridge>, std::string> attach(ProcessHandle& proc);
    /// From a layout already read (tests, offline use): `base` is where the
    /// binary would be loaded.
    static std::shared_ptr<Il2CppBridge> fromLayout(Il2CppBinaryLayout layout, uintptr_t base, std::string moduleName);

    uintptr_t moduleBase() const { return moduleBase_; }
    const std::string& moduleName() const { return moduleName_; }

    struct Named { uintptr_t handle = 0; std::string ns, name; };
    std::vector<Named> images() const;
    std::vector<Named> classes(uintptr_t image) const;
    uintptr_t findClass(const std::string& ns, const std::string& name) const;
    std::vector<Named> methods(uintptr_t klass) const;
    uintptr_t findMethod(uintptr_t klass, const std::string& name) const;
    /// The method's code: module base + RVA; 0 when it has none (abstract).
    uintptr_t methodAddress(uintptr_t method) const;
    const Il2CppClassLayout* classOf(uintptr_t handle) const;
    std::string imageName(uintptr_t image) const;
    /// Every class with its fields and methods, as read from the game's files.
    const Il2CppBinaryLayout& layout() const { return layout_; }
    /// "Ns.Class:Method", "Ns.Class.Method" or a field (its offset): 0 when unknown.
    uintptr_t resolveSymbol(const std::string& symbol) const;

    /// Handles carry a tag in the top bits, so they never look like memory.
    static constexpr uintptr_t kImageTag = 0x7e10000000000000ull, kClassTag = 0x7e20000000000000ull,
                               kMethodTag = 0x7e30000000000000ull;

private:
    void index();
    Il2CppBinaryLayout layout_;
    uintptr_t moduleBase_ = 0;
    std::string moduleName_;
    std::vector<std::string> imageNames_;
    std::map<std::string, size_t> byFullName_;
};

/// The bridge for the game in `proc` (built once per process; reading the
/// files takes a moment for a large game).
std::expected<std::shared_ptr<Il2CppBridge>, std::string> il2cppBridgeFor(ProcessHandle& proc);
/// Puts `bridge` in il2cppBridgeFor's cache for `proc` (a layout read
/// elsewhere: tests, a recorded game).
void cacheIl2CppBridge(ProcessHandle& proc, std::shared_ptr<Il2CppBridge> bridge);

} // namespace ce

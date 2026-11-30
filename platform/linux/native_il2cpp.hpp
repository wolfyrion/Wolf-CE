#pragma once
/// IL2CPP static fields of a native Linux Unity game (GameAssembly.so or
/// libil2cpp.so). The class layout comes from the game's files
/// (analysis/il2cpp_bridge); a class's static data only exists in the running
/// game, so its exported il2cpp_* functions are called there (callFunction,
/// on one of the game's threads) as the Wine agent does for a Proton game.

#include <sys/types.h>

#include <cstdint>
#include <expected>
#include <string>

namespace ce {
class ProcessHandle;
}

namespace ce::os {

/// The static field data of class `ns.name` in assembly `image`
/// ("Assembly-CSharp"). The data is asked for first; the class's static
/// constructor (il2cpp_runtime_class_init) runs only when it is still null,
/// so normally no game code runs. 0 when the class has no statics.
/// Cached per process and class.
std::expected<uintptr_t, std::string> nativeIl2CppStaticFieldData(ProcessHandle& proc, const std::string& image,
                                                                  const std::string& ns, const std::string& name);

} // namespace ce::os

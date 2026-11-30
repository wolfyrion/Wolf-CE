#pragma once
/// .NET (CoreCLR) games read through the runtime's own data access library
/// (libmscordaccore.so, from the game's runtime folder). The library runs in
/// wolfce-dotnet-helper, a process started without Wolf CE's ptrace
/// capability; its memory reads come back here and are read from the game.
/// Used by Lua's getDotNetDataCollector for .NET games.

#include "analysis/structure_tools.hpp"   // ManagedField
#include "core/json.hpp"
#include "platform/process_api.hpp"

#include <chrono>
#include <expected>
#include <memory>
#include <string>
#include <string_view>

namespace ce {

class CoreClrDac {
public:
    /// Starts the helper for `proc` (a game with libcoreclr.so). An error
    /// when the game is not a .NET (CoreCLR) game, the runtime's library or
    /// the helper is missing, or the library refuses the game.
    static std::expected<std::unique_ptr<CoreClrDac>, std::string> start(ProcessHandle& proc);
    ~CoreClrDac();
    CoreClrDac(const CoreClrDac&) = delete;
    CoreClrDac& operator=(const CoreClrDac&) = delete;

    /// One helper command ("domains", "modules", "types <module>",
    /// "methods <module> <token>", "fields <module> <token>",
    /// "parent <module> <token>", "mt <module> <token>", "object <address>",
    /// "mtinfo <methodtable>"; numbers in hex), its JSON result.
    std::expected<json::Value, std::string> command(const std::string& line,
                                                    std::chrono::milliseconds timeout = std::chrono::seconds(30));
    /// The helper still runs.
    bool alive() const { return pid_ > 0; }
    pid_t gamePid() const { return gamePid_; }

private:
    CoreClrDac() = default;
    std::expected<std::string, std::string> reply(std::chrono::milliseconds timeout);
    void stop();

    ProcessHandle* proc_ = nullptr;
    pid_t gamePid_ = 0;
    pid_t pid_ = -1;
    int toHelper_ = -1, fromHelper_ = -1;
    std::string buffer_;
};

/// One line from wolfce-dotnet-helper, which runs the game's library and so
/// is untrusted: a memory request (its size at most kDacHelperMaxRead), the
/// result of a command, an error, or something else (Bad).
inline constexpr size_t kDacHelperMaxRead = size_t(64) << 20;
struct DacHelperLine {
    enum class Kind { Read, Ok, Err, Bad } kind = Kind::Bad;
    uint64_t address = 0, size = 0;   // Read
    std::string text;                 // Ok: the JSON; Err: the message
};
DacHelperLine parseDacHelperLine(std::string_view line);

/// A .NET type as the helper describes it ("fields", "object", "mtinfo"):
/// its name, the size of its objects and its instance fields with their
/// offsets in an object (after the MethodTable pointer), base classes' too.
struct DotNetType {
    std::string name;
    uint64_t baseSize = 0;
    std::vector<ManagedField> fields;
};
std::optional<DotNetType> dotNetTypeFromJson(const json::Value& type);
/// The type of the .NET object at `object`.
std::expected<DotNetType, std::string> dotNetTypeOf(CoreClrDac& dac, uintptr_t object);
/// The loaded type named `name` ("Namespace.Name", or "Name" when only one
/// type has it), searched in every module.
std::expected<DotNetType, std::string> dotNetTypeNamed(CoreClrDac& dac, const std::string& name);

/// The game's libcoreclr.so path (as the game sees it), or "" for a game
/// without CoreCLR.
std::string coreClrRuntimePath(pid_t pid);

} // namespace ce

#pragma once
/// Inject a shared library (.so) into a running process via ptrace + dlopen.

#include "platform/process_api.hpp"
#include "symbols/elf_symbols.hpp"
#include "platform/linux/call_service.hpp"
#include <span>
#include <string>
#include <expected>
#include <cstddef>
#include <sys/types.h>

namespace ce::os {

struct RemoteThreadInfo {
    pid_t tid = 0;
    uintptr_t handle = 0;
    uintptr_t stackAddress = 0;
    size_t stackSize = 0;
    bool completed = false;
};

/// Inject a .so file into a target process.
/// Returns the handle returned by dlopen, or an error string.
std::expected<uintptr_t, std::string>
injectLibrary(ProcessHandle& proc, SymbolResolver& resolver, const std::string& soPath,
              std::shared_ptr<NativeMemoryImage> image = {});

/// Start a target function using native pthread_create. Timeout leaves a
/// detached thread with completed=false; no unbounded join is performed.
/// The owner pins the entry mapping and retainedStorage until kernel thread exit.
std::expected<RemoteThreadInfo, std::string>
createRemoteThread(ProcessHandle& proc, SymbolResolver& resolver, uintptr_t entryPoint,
                   bool waitForCompletion = false, int timeoutMs = 5000);
std::expected<RemoteThreadInfo, std::string>
createRemoteThread(ProcessHandle& proc, SymbolResolver& resolver, uintptr_t entryPoint,
                   bool waitForCompletion, int timeoutMs,
                   std::span<const NativeThreadRange> retainedStorage,
                   std::shared_ptr<NativeMemoryImage> image = {});

/// Calls `function` in a native target on one of its threads (System V
/// x86-64 / AArch64: integer and pointer arguments) and returns its result.
/// Bit i of `dataArguments` makes argument i an offset into `data`, which is
/// copied into the target for the call (strings).
std::expected<uint64_t, std::string>
callFunction(ProcessHandle& proc, uintptr_t function, const std::array<uint64_t, 8>& arguments,
             uint8_t dataArguments, std::vector<uint8_t> data, int timeoutMs);

} // namespace ce::os

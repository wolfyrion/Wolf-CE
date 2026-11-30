#pragma once
/// Find what writes a console address: a hardware data watchpoint on the host
/// bytes that hold it (debug/code_finder), for a few seconds. The writers are
/// the emulator's own host instructions (an interpreter's store, or a JIT
/// core's generated code), not the console's: no emulator here exposes its
/// guest CPU to a debugger. Their count still shows how often, and from
/// where, the game's value is written.
#include "core/console_ram.hpp"
#include "debug/code_finder.hpp"
#include "debug/tracer.hpp"

#include <expected>
#include <string>
#include <vector>

namespace ce::os {

/// Host instructions that wrote (or, with `accesses`, read or wrote) the
/// console value of `length` bytes (1, 2, 4 or 8) at `address` over
/// `seconds` (0.1 to 60), most hits first.
std::expected<std::vector<CodeFinderResult>, std::string> findConsoleWriters(
    ProcessHandle& proc, const ConsoleRam& ram, uint64_t address, size_t length, double seconds, bool accesses = false);

/// Break and trace on the emulator's busiest writer of the console value:
/// find it (one second), stop the emulator when that instruction next runs,
/// and single-step `steps` (1 to 200) instructions with their registers and
/// memory operands; the emulator runs on afterwards. Refused after `seconds`
/// without a hit.
struct ConsoleWriterTrace {
    CodeFinderResult writer;
    std::vector<TraceEntry> steps;
};
std::expected<ConsoleWriterTrace, std::string> traceConsoleWriter(ProcessHandle& proc, const ConsoleRam& ram,
                                                                  uint64_t address, size_t length, int steps = 16,
                                                                  double seconds = 5);

}  // namespace ce::os

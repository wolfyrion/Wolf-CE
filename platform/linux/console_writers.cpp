#include "platform/linux/console_writers.hpp"

#include "platform/linux/ptrace_wrapper.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <future>
#include <thread>

namespace ce::os {

namespace {
// Whether `address` is in a shared mapping of the process (MAP_SHARED, such
// as melonDS's fast-memory arena): the emulator may write the same memory
// through another mapping, which a watchpoint on this one never sees.
bool sharedMapping(pid_t pid, uintptr_t address) {
    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    for (std::string line; std::getline(maps, line);) {
        unsigned long low = 0, high = 0;
        char perms[5] = {};
        if (std::sscanf(line.c_str(), "%lx-%lx %4s", &low, &high, perms) == 3 && address >= low && address < high)
            return perms[3] == 's';
    }
    return false;
}
}  // namespace

std::expected<std::vector<CodeFinderResult>, std::string> findConsoleWriters(
    ProcessHandle& proc, const ConsoleRam& ram, uint64_t address, size_t length, double seconds, bool accesses) {
    if (length != 1 && length != 2 && length != 4 && length != 8) return std::unexpected("the size is 1, 2, 4 or 8 bytes");
    if (!(seconds >= 0.1 && seconds <= 60)) return std::unexpected("watch for 0.1 to 60 seconds");
    const auto host = ram.hostAddress(address, length);
    if (!host) return std::unexpected("the value is outside the console RAM, or cannot sit there in this emulator's layout");
    LinuxDebugger dbg;
    CodeFinder finder;
    if (!finder.start(proc, dbg, *host, !accesses, static_cast<int>(length)))
        return std::unexpected("could not arm the watchpoint: " + finder.lastError().message());
    std::this_thread::sleep_for(std::chrono::milliseconds(static_cast<long>(seconds * 1000)));
    finder.stop();
    auto results = finder.results();
    if (results.empty() && sharedMapping(proc.pid(), *host))
        return std::unexpected("no writes seen here: this emulator maps the console RAM twice (shared memory) and "
                               "writes it through the other mapping, which a watchpoint on this one does not see");
    std::sort(results.begin(), results.end(), [](const auto& a, const auto& b) { return a.hitCount > b.hitCount; });
    return results;
}

std::expected<ConsoleWriterTrace, std::string> traceConsoleWriter(ProcessHandle& proc, const ConsoleRam& ram,
                                                                  uint64_t address, size_t length, int steps,
                                                                  double seconds) {
    if (steps < 1 || steps > 200) return std::unexpected("trace 1 to 200 steps");
    if (!(seconds >= 0.5 && seconds <= 60)) return std::unexpected("wait 0.5 to 60 seconds for the writer to run");
    auto writers = findConsoleWriters(proc, ram, address, length, 1.0);
    if (!writers) return std::unexpected(writers.error());
    if (writers->empty()) return std::unexpected("nothing wrote the value in a second: change it in the game, then trace");
    ConsoleWriterTrace out;
    out.writer = writers->front();
    LinuxDebugger dbg;
    Tracer tracer;
    tracer.prepare();
    TraceConfig config;
    config.startAddress = out.writer.instructionAddress;
    config.maxSteps = steps;
    config.dereferenceAddresses = true;
    auto running = std::async(std::launch::async, [&] { return tracer.trace(proc, dbg, config); });
    if (running.wait_for(std::chrono::milliseconds(static_cast<long>(seconds * 1000))) != std::future_status::ready)
        tracer.cancel();
    out.steps = running.get();
    if (out.steps.empty())
        return std::unexpected(tracer.lastError() ? "the trace failed: " + tracer.lastError().message()
                                                  : std::string("the writer did not run again in time"));
    return out;
}

}  // namespace ce::os

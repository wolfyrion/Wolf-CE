// The multithreaded parts of cecore under ThreadSanitizer (the CI `tsan`
// job, docs/DEVELOPMENT.md): the memory scanner and the pointer scanner on
// several threads, the code finder's monitor thread, the native call
// service and Break and Trace. A child is forked before any thread exists
// (ThreadSanitizer cannot follow a fork after threads), spins in its own code
// and keeps calling its writer; nothing here runs Lua (Lua's longjmp confuses TSan's lock checks).
//
// Exits 0 when every check passes; TSan itself fails the run on a race
// (halt_on_error=1).
#include "debug/code_finder.hpp"
#include "debug/tracer.hpp"
#include "platform/linux/injector.hpp"
#include "platform/linux/linux_process.hpp"
#include "platform/linux/ptrace_wrapper.hpp"
#include "scanner/memory_scanner.hpp"
#include "scanner/pointer_scanner.hpp"

#include <csignal>
#include <cstdio>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <thread>

using namespace ce;

namespace {

volatile int32_t g_value = 1234567;
volatile int32_t* volatile g_pointer = &g_value;

__attribute__((noinline)) int32_t writer() {
    g_value = g_value + 1;
    return g_value;
}

int failures = 0;
void check(bool ok, const char* what) {
    std::printf("TSAN_FOCUS %s: %s\n", ok ? "OK" : "FAILED", what);
    if (!ok) ++failures;
}

}  // namespace

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    // The child: forked first, single-threaded, calling its writer in a loop.
    const pid_t child = ::fork();
    if (child == 0) {
        ::prctl(PR_SET_PDEATHSIG, SIGKILL);
        // Busy in its own code (a native call needs a thread there), calling
        // the writer every few milliseconds.
        for (;;) {
            for (int i = 0; i < 300000; ++i) asm volatile("" ::: "memory");
            writer();
        }
    }
    ::usleep(50000);
    os::LinuxProcessHandle target(child);
    const auto value = reinterpret_cast<uintptr_t>(&g_value);

    {
        // A first and next scan of the child on eight threads.
        MemoryScanner scanner(8);
        ScanConfig config;
        config.valueType = ValueType::Int32;
        config.compareType = ScanCompare::Increased;
        ScanConfig unknown = config;
        unknown.compareType = ScanCompare::Unknown;
        unknown.startAddress = value & ~uintptr_t(0xFFF);
        unknown.stopAddress = unknown.startAddress + 0xFFF;
        ScanResult first = scanner.firstScan(target, unknown);
        ::usleep(20000);
        ScanResult next = scanner.nextScan(target, config, first);
        bool found = false;
        for (size_t i = 0; i < next.count(); ++i) found = found || next.address(i) == value;
        check(found, "an unknown-value first scan and an increased next scan on 8 threads find the field");
    }
    {
        // The pointer map of the child, built on several threads.
        PointerScanner pointers;
        PointerScanConfig config;
        config.targetAddress = value;
        config.maxDepth = 2;
        config.maxOffset = 64;
        const auto paths = pointers.scan(target, config);
        bool found = false;
        for (const auto& path : paths)
            found = found || PointerScanner::dereference(target, path) == value;
        check(found, "a pointer scan finds a static path to the field");
    }
    {
        // Find what writes: the code finder's monitor thread.
        os::LinuxDebugger debugger;
        CodeFinder finder;
        const bool started = finder.start(target, debugger, value, true, 4);
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        finder.stop();
        const auto results = finder.results();
        const auto at = reinterpret_cast<uintptr_t>(&writer);
        bool named = false;
        for (const auto& r : results) named = named || (r.instructionAddress >= at && r.instructionAddress < at + 0x40);
        check(started && named, "find what writes names the writer");
    }
    {
        // Break and Trace from the writer.
        os::LinuxDebugger debugger;
        Tracer tracer;
        TraceConfig config;
        config.startAddress = reinterpret_cast<uintptr_t>(&writer);
        config.maxSteps = 6;
        const auto steps = tracer.trace(target, debugger, config);
        check(steps.size() >= 2 && steps.front().address == config.startAddress, "break and trace steps from the writer");
    }
    {
        // A native call on the child's thread (the call service).
        const auto called = os::callFunction(target, reinterpret_cast<uintptr_t>(&writer), {}, 0, {}, 10000);
        check(called.has_value() && *called > 1234567, "a native call runs the writer on the child's thread");
        if (!called) std::printf("  %s\n", called.error().c_str());
    }
    ::kill(child, SIGKILL);
    ::waitpid(child, nullptr, 0);
    std::printf("TSAN_FOCUS_RESULT=%s failed=%d\n", failures ? "FAILED" : "PASSED", failures);
    return failures ? 1 : 0;
}

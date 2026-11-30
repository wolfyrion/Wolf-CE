#include "core/lua_code.hpp"
#include <ctime>

#include "core/log.hpp"
#include "platform/linux/linux_process.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstring>
#include <map>
#include <memory>
#include <sstream>

namespace ce {

namespace {

constexpr const char* kRegs64[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13",
                                   "r14", "r15"};
constexpr const char* kRegs32[] = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"};
constexpr const char* kRegs32x64[] = {"r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"};

std::string lower(std::string text) {
    for (auto& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}

template <size_t N>
bool inArray(const std::string& name, const char* const (&list)[N]) {
    for (const char* r : list) if (name == r) return true;
    return false;
}

bool is64BitRegister(const std::string& reg) { return inArray(lower(reg), kRegs64); }

std::string hexText(uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%llX", static_cast<unsigned long long>(value));
    return buffer;
}

} // namespace

bool luaCodeRegister(const std::string& name, uint8_t pointerWidth) {
    const std::string reg = lower(name);
    if (pointerWidth == 8) return inArray(reg, kRegs64) || inArray(reg, kRegs32) || inArray(reg, kRegs32x64);
    if (pointerWidth == 4) return inArray(reg, kRegs32);
    return false;
}

uint32_t luaCodeWaitTicks() {
    // The time stamp counter's ticks in kLuaCodeWaitMs, measured once on this
    // machine (the game runs on the same CPU). Where it cannot be measured (a
    // host that is not x86, for a game reached over the network), 3 GHz is
    // assumed. Kept below 2^31 so the stub's 32-bit compare is plain.
    static const uint32_t ticks = [] {
        double perMs = 3.0e6;
#if defined(__x86_64__) || defined(__i386__)
        timespec from {}, to {};
        clock_gettime(CLOCK_MONOTONIC, &from);
        const uint64_t first = __builtin_ia32_rdtsc();
        do { clock_gettime(CLOCK_MONOTONIC, &to); }
        while ((to.tv_sec - from.tv_sec) * 1000000000ll + (to.tv_nsec - from.tv_nsec) < 5000000ll);   // 5 ms
        const uint64_t last = __builtin_ia32_rdtsc();
        const double ms = ((to.tv_sec - from.tv_sec) * 1e9 + (to.tv_nsec - from.tv_nsec)) / 1e6;
        if (last > first && ms > 0) perMs = static_cast<double>(last - first) / ms;
#endif
        const double wanted = perMs * kLuaCodeWaitMs;
        return static_cast<uint32_t>(std::clamp(wanted, 1.0e7, 2.0e9));
    }();
    return ticks;
}

std::string luaCodeStub(int index, const std::vector<std::pair<std::string, std::string>>& params, uint8_t pointerWidth,
                        std::string& error) {
    for (const auto& [name, reg] : params)
        if (!luaCodeRegister(reg, pointerWidth)) {
            error = "{$luacode}: " + reg + " is not a register it can pass (" + name + "=" + reg + ")";
            return {};
        }
    const std::string n = "wolf_luacode" + std::to_string(index) + "_";
    const std::string block = n + "blk";
    const bool x64 = pointerWidth == 8;
    std::ostringstream s;
    for (const char* label : {"spin", "got", "wait", "answered", "done", "out", "blk", "end"}) s << "label(" << n << label << ")\n";
    // On x86-64 Linux a function may keep values in the 128 bytes below its
    // stack pointer (the red zone); the pushes here would write over them.
    // lea leaves the flags alone. (Numbers in this text are hexadecimal.)
    if (x64) s << "lea rsp,[rsp-80]\n";
    s << (x64 ? "pushfq\n" : "pushfd\n");
    // The lock: one thread at a time uses the block (no register changes).
    s << n << "spin:\nlock bts dword ptr [" << block << "],0\njnc " << n << "got\npause\njmp " << n << "spin\n";
    s << n << "got:\n";
    for (size_t i = 0; i < params.size(); ++i) {
        const std::string reg = lower(params[i].second);
        const std::string slot = "[" + block + "+" + hexText(16 + 8 * i) + "]";
        if (is64BitRegister(reg)) s << "mov qword ptr " << slot << "," << reg << "\n";
        else s << "mov dword ptr " << slot << "," << reg << "\nmov dword ptr [" << block << "+" << hexText(20 + 8 * i) << "],0\n";
    }
    // Nobody answered the last request and Wolf CE has not looked since
    // (+12, which every poll clears): it is gone, so do not wait at all.
    // (Numbers in Auto Assembler text are hexadecimal: +C is 12.)
    s << "cmp dword ptr [" << block << "+C],0\njne " << n << "out\n";
    s << "mov dword ptr [" << block << "+4],1\n";
    // Wait for Wolf CE's answer for a span of time, measured by the time
    // stamp counter (its low 32 bits: the span is far below their range).
    // Counting loops was no measure: the 0x400000 pause loops it used to
    // count are about 70 ms on a CPU whose pause takes 140 cycles and a
    // tenth of that on an older one, less than a busy window's pause.
    const char* a = x64 ? "rax" : "eax";
    const char* d = x64 ? "rdx" : "edx";
    s << "push " << a << "\npush " << d << "\nrdtsc\nmov dword ptr [" << block << "+8],eax\n";
    s << n << "wait:\ncmp dword ptr [" << block << "+4],2\nje " << n << "answered\npause\n"
      // (a leading 0, so a count such as BEBC200 cannot be taken for a name)
      << "rdtsc\nsub eax,dword ptr [" << block << "+8]\ncmp eax,0" << hexText(luaCodeWaitTicks()) << "\njb " << n << "wait\n"
      << "pop " << d << "\npop " << a << "\n"
      << "mov dword ptr [" << block << "+C],1\nmov dword ptr [" << block << "+4],0\njmp " << n << "out\n";
    s << n << "answered:\npop " << d << "\npop " << a << "\n";
    s << n << "done:\n";
    for (size_t i = 0; i < params.size(); ++i) {
        const std::string reg = lower(params[i].second);
        const std::string slot = "[" + block + "+" + hexText(16 + 8 * i) + "]";
        s << "mov " << reg << "," << (is64BitRegister(reg) ? "qword ptr " : "dword ptr ") << slot << "\n";
    }
    s << "mov dword ptr [" << block << "+4],0\n";
    s << n << "out:\nmov dword ptr [" << block << "],0\n";
    s << (x64 ? "popfq\n" : "popfd\n");
    if (x64) s << "lea rsp,[rsp+80]\n";
    s << "jmp " << n << "end\n";
    s << n << "blk:\n";
    for (size_t i = 0; i < 2 + params.size(); ++i) s << "dq 0\n";
    s << n << "end:\n";
    return s.str();
}

std::string luaCodeChunk(const LuaCodeSite& site, const std::vector<int64_t>& values) {
    std::ostringstream s;
    if (!site.params.empty()) {
        s << "local ";
        for (size_t i = 0; i < site.params.size(); ++i) s << (i ? ", " : "") << site.params[i].first;
        s << " = ";
        for (size_t i = 0; i < site.params.size(); ++i) s << (i ? ", " : "") << (i < values.size() ? values[i] : 0);
        s << "\n";
    }
    s << "do\n" << site.body << "\nend\n";
    s << "local function wolf_int(v) v = tonumber(v) if not v then return 0 end return math.tointeger(v) or "
         "math.tointeger(math.floor(v)) or 0 end\n";
    s << "return string.format('";
    for (size_t i = 0; i < site.params.size(); ++i) s << (i ? " " : "") << "%d";
    s << "'";
    for (const auto& p : site.params) s << ", wolf_int(" << p.first << ")";
    s << ")\n";
    return s.str();
}

LuaCodeHub& LuaCodeHub::instance() {
    static LuaCodeHub hub;
    return hub;
}

void LuaCodeHub::add(pid_t pid, const LuaCodeSite& site, AutoAssembler::LuaEvaluator run, const void* owner) {
    std::function<void()> onAdd;
    {
        std::lock_guard lock(mutex_);
        std::erase_if(entries_, [&](const Entry& e) { return e.pid == pid && e.site.block == site.block; });
        entries_.push_back({pid, site, std::move(run), owner});
        onAdd = onAdd_;
    }
    if (onAdd) onAdd();
}

bool LuaCodeHub::empty() const {
    std::lock_guard lock(mutex_);
    return entries_.empty();
}

size_t LuaCodeHub::size() const {
    std::lock_guard lock(mutex_);
    return entries_.size();
}

void LuaCodeHub::clear(pid_t pid) {
    std::lock_guard lock(mutex_);
    std::erase_if(entries_, [&](const Entry& e) { return pid == 0 || e.pid == pid; });
}

void LuaCodeHub::clearOwner(const void* owner) {
    if (!owner) return;
    std::lock_guard lock(mutex_);
    std::erase_if(entries_, [&](const Entry& e) { return e.owner == owner; });
}

void LuaCodeHub::setOnAdd(std::function<void()> onAdd) {
    std::lock_guard lock(mutex_);
    onAdd_ = std::move(onAdd);
}

size_t LuaCodeHub::poll() {
    std::vector<Entry> entries;
    {
        std::lock_guard lock(mutex_);
        entries = entries_;
    }
    if (entries.empty()) return 0;
    std::map<pid_t, std::unique_ptr<os::LinuxProcessHandle>> processes;
    std::vector<uintptr_t> gone;
    size_t answered = 0;
    for (const auto& e : entries) {
        auto& proc = processes[e.pid];
        if (!proc) proc = std::make_unique<os::LinuxProcessHandle>(e.pid);
        uint32_t header[4] = {};   // lock, state, the wait's start, "nobody answered"
        auto read = proc->read(e.site.block, header, sizeof header);
        if (!read || *read != sizeof header) { gone.push_back(e.site.block); continue; }
        if (header[3] != 0) {
            // The stub gave up once (this thread was busy for longer than it waits): tell it Wolf CE is here.
            const uint32_t here = 0;
            (void)proc->write(e.site.block + 12, &here, sizeof here);
        }
        if (header[1] != 1) continue;   // no request
        std::vector<int64_t> values(e.site.params.size());
        for (size_t i = 0; i < values.size(); ++i) {
            uint64_t raw = 0;
            (void)proc->read(e.site.block + 16 + 8 * i, &raw, sizeof raw);
            const bool wide = e.site.pointerWidth == 8 && is64BitRegister(e.site.params[i].second);
            values[i] = wide ? static_cast<int64_t>(raw) : static_cast<int64_t>(static_cast<uint32_t>(raw));
        }
        std::vector<int64_t> after = values;
        if (e.run) {
            auto result = e.run(luaCodeChunk(e.site, values));
            if (!result) {
                log::warn(log::Cat::Lua, "{{$luacode}} at {:#x}: {}", e.site.block, result.error());
            } else {
                std::istringstream text(*result);
                for (auto& v : after) {
                    std::string word;
                    if (!(text >> word)) break;
                    int64_t parsed = 0;
                    if (std::from_chars(word.data(), word.data() + word.size(), parsed).ec == std::errc()) v = parsed;
                }
            }
        }
        for (size_t i = 0; i < after.size(); ++i) {
            if (after[i] == values[i]) continue;
            const uint64_t raw = static_cast<uint64_t>(after[i]);
            (void)proc->write(e.site.block + 16 + 8 * i, &raw, sizeof raw);
        }
        const uint32_t answer = 2;
        // A stub that gave up meanwhile has set the state back to 0; its
        // next request sets it to 1 again before it waits, so this late
        // answer is not taken for that one.
        (void)proc->write(e.site.block + 4, &answer, sizeof answer);
        ++answered;
    }
    if (!gone.empty()) {
        std::lock_guard lock(mutex_);
        std::erase_if(entries_, [&](const Entry& e) {
            return std::find(gone.begin(), gone.end(), e.site.block) != gone.end();
        });
    }
    return answered;
}

} // namespace ce

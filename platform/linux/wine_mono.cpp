#include "platform/linux/wine_mono.hpp"

#include "analysis/pe_exports.hpp"
#include "arch/assembler.hpp"
#include "core/log.hpp"
#include "core/types.hpp"
#include "platform/linux/wine_memory.hpp"
#include <csignal>
#include <cerrno>
#include <cstdlib>
#include <sys/stat.h>
#include "platform/linux/target_syscall.hpp"
#include "platform/linux/injector.hpp"
#include "platform/linux/linux_process.hpp"
#include "symbols/elf_symbols.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <cstdio>
#include <fstream>
#include <mutex>
#include <sstream>
#include <thread>
#include <sys/uio.h>

namespace ce::os {
namespace {

// The block the agent works in (one 64 KiB allocation in the game).
constexpr size_t kBlockSize = 0x10000;
constexpr size_t kState = 0x00, kTtl = 0x08, kCount = 0x10, kSleep = 0x18, kTtlReset = 0x20, kDetach = 0x28,
                 kMonoThread = 0x30;
constexpr size_t kMagic = 0x40;                      // 16 bytes: "WOLFCE-AGENT-1"
constexpr char kMagicText[16] = "WOLFCE-AGENT-1";
constexpr size_t kOwner = 0x50;                      // the Wolf CE process using the block
constexpr size_t kSleepTime = 0x60;                  // native agent: the 10 ms it sleeps (a timespec)
constexpr size_t kCalls = 0x100, kMaxCalls = 128;   // 64 bytes each
constexpr size_t kResults = 0x2100;
constexpr size_t kIterator = 0x2f00;                 // mono_class_get_methods' iterator
constexpr size_t kStrings = 0x3000, kStringsSize = 0x4000;
constexpr size_t kList = 0x7000, kListMax = 0x1ff;  // count, then the items
constexpr size_t kCode = 0x8000, kCollectCode = 0x8c00;
// States: 0 waiting, 1 request, 2 done, 3 asked to end, 4 ended.
constexpr uint64_t kIdle = 0, kRequest = 1, kDone = 2, kQuit = 3, kEnded = 4;
// Sleep(10) between looks: about five idle minutes before the agent ends.
constexpr uint64_t kIdleTurns = 30000;

std::string lower(std::string s) {
    for (auto& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

struct Module { uintptr_t base = 0; std::string path; };

// PE images Wine mapped, by lowercase file name: the mapping of the file's
// start (the headers) is the image base.
std::map<std::string, Module> peModules(pid_t pid) {
    std::map<std::string, Module> modules;
    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    std::string line;
    while (std::getline(maps, line)) {
        unsigned long long start = 0, end = 0, offset = 0;
        int pathAt = 0;
        if (std::sscanf(line.c_str(), "%llx-%llx %*s %llx %*s %*s %n", &start, &end, &offset, &pathAt) < 3 || pathAt <= 0) continue;
        if (offset != 0 || static_cast<size_t>(pathAt) >= line.size() || line[static_cast<size_t>(pathAt)] != '/') continue;
        const std::string path = line.substr(static_cast<size_t>(pathAt));
        const std::string name = lower(path.substr(path.rfind('/') + 1));
        if (!name.ends_with(".dll")) continue;
        auto& m = modules[name];
        if (!m.base || start < m.base) m = {static_cast<uintptr_t>(start), path};
    }
    return modules;
}

// The module's file as the game sees it (inside its container).
std::string fileAsSeenBy(pid_t pid, const std::string& path) {
    const std::string inside = "/proc/" + std::to_string(pid) + "/root" + path;
    std::ifstream probe(inside, std::ios::binary);
    return probe ? inside : path;
}

// Where the block of a game's agent is remembered, so the next Wolf CE run
// reuses it instead of leaving another 64 KiB in the game: per process
// (pid and start time) and kind.
std::string agentRecordPath(pid_t pid, const std::string& kind) {
    auto identity = targetProcessIdentity(pid);
    if (!identity) return {};
    const char* runtime = std::getenv("XDG_RUNTIME_DIR");
    const std::string dir = std::string(runtime && *runtime == '/' ? runtime : "/tmp") + "/wolf-ce-agents";
    ::mkdir(dir.c_str(), 0700);
    return dir + "/" + std::to_string(pid) + "-" + std::to_string(identity->startTime) + "-" + kind;
}

uintptr_t readAgentRecord(const std::string& path) {
    if (path.empty()) return 0;
    std::ifstream in(path);
    unsigned long long address = 0;
    in >> std::hex >> address;
    return static_cast<uintptr_t>(address);
}

std::mutex& registryMutex() { static std::mutex m; return m; }
std::map<pid_t, std::shared_ptr<WineMono>>& registry() { static std::map<pid_t, std::shared_ptr<WineMono>> r; return r; }

} // namespace

std::string WineMono::agentSource() {
    // rbx = the block. Windows x64: arguments in rcx, rdx, r8, r9, then the
    // stack above 32 bytes of shadow space; rsp 16-aligned at each call.
    std::ostringstream a;
    a << "push rbx\npush rsi\npush rdi\npush r12\npush r13\npush r14\npush r15\npush rbp\n"
         "sub rsp,0x38\n"
         "mov rbx,rcx\n"
         "agent_loop:\n"
         "mov rax,qword [rbx]\n"
         "cmp rax,1\n"
         "je agent_run\n"
         "cmp rax,3\n"
         "je agent_quit\n"
         "dec qword [rbx+0x8]\n"
         "jle agent_quit\n"
         "mov ecx,0xa\n"
         "call qword [rbx+0x18]\n"
         "jmp agent_loop\n"
         "agent_run:\n"
         "xor r12d,r12d\n"
         "mov r13,qword [rbx+0x10]\n"
         "lea r14,[rbx+0x100]\n"
         "lea r15,[rbx+0x2100]\n"
         "agent_next:\n"
         "cmp r12,r13\n"
         "jae agent_done\n"
         "mov rsi,r12\n"
         "shl rsi,6\n"
         "add rsi,r14\n";
    const char* dest[] = {"rcx", "rdx", "r8", "r9", "qword [rsp+0x20]", "qword [rsp+0x28]"};
    for (int i = 0; i < 6; ++i) {
        a << "mov rax,qword [rsi+0x" << std::hex << (0x10 + 8 * i) << std::dec << "]\n"
          << "bt qword [rsi+0x8]," << i << "\n"
          << "jnc agent_arg" << i << "\n"
          << "mov rax,qword [r15+rax*8]\n"
          << "agent_arg" << i << ":\n"
          << "mov " << dest[i] << ",rax\n";
        // Windows x64 passes the first four float/double arguments in xmm0-3
        // (the slot decides the register): load both, the callee reads one.
        if (i < 4) a << "movq xmm" << i << ",rax\n";
    }
    a << "call qword [rsi]\n"
         "mov qword [r15+r12*8],rax\n"
         "inc r12\n"
         "jmp agent_next\n"
         "agent_done:\n"
         "mov rax,qword [rbx+0x20]\n"
         "mov qword [rbx+0x8],rax\n"
         "mov qword [rbx],2\n"
         "jmp agent_loop\n"
         "agent_quit:\n"
         "mov rax,qword [rbx+0x28]\n"
         "test rax,rax\n"
         "jz agent_out\n"
         "mov rcx,qword [rbx+0x30]\n"
         "test rcx,rcx\n"
         "jz agent_out\n"
         "call rax\n"
         "agent_out:\n"
         "mov qword [rbx],4\n"
         "add rsp,0x38\n"
         "pop rbp\npop r15\npop r14\npop r13\npop r12\npop rdi\npop rsi\npop rbx\n"
         "xor eax,eax\n"
         "ret\n";
    return a.str();
}

std::string WineMono::agentSource32() {
    // ebx = the block (the thread's one argument). The block's fields are
    // 64-bit; Wolf CE keeps their high halves zero, so the low dword is read.
    std::ostringstream a;
    a << "push ebp\npush ebx\npush esi\npush edi\n"
         "mov ebx,dword [esp+0x14]\n"
         "agent_loop:\n"
         "mov eax,dword [ebx]\n"
         "cmp eax,1\n"
         "je agent_run\n"
         "cmp eax,3\n"
         "je agent_quit\n"
         "dec dword [ebx+0x8]\n"
         "jle agent_quit\n"
         "push 0xa\n"
         "call dword [ebx+0x18]\n"     // Sleep(10), stdcall
         "jmp agent_loop\n"
         "agent_run:\n"
         "xor edi,edi\n"
         "agent_next:\n"
         "cmp edi,dword [ebx+0x10]\n"
         "jae agent_done\n"
         "mov esi,edi\n"
         "shl esi,6\n"
         "lea esi,[ebx+esi+0x100]\n"
         "mov ebp,esp\n";            // restored after the call: stdcall or cdecl
    for (int i = 5; i >= 0; --i) {
        a << "mov eax,dword [esi+0x" << std::hex << (0x10 + 8 * i) << std::dec << "]\n"
          << "bt dword [esi+0x8]," << i << "\n"
          << "jnc agent_arg" << i << "\n"
          << "mov eax,dword [ebx+eax*8+0x2100]\n"
          << "agent_arg" << i << ":\n"
          << "push eax\n";
    }
    a << "call dword [esi]\n"
         "mov esp,ebp\n"
         "mov dword [ebx+edi*8+0x2104],0\n"
         "mov dword [ebx+edi*8+0x2100],eax\n"
         "inc edi\n"
         "jmp agent_next\n"
         "agent_done:\n"
         "mov eax,dword [ebx+0x20]\n"
         "mov dword [ebx+0x8],eax\n"
         "mov dword [ebx+0x4],0\n"
         "mov dword [ebx],2\n"
         "jmp agent_loop\n"
         "agent_quit:\n"
         "mov eax,dword [ebx+0x28]\n"
         "test eax,eax\n"
         "jz agent_out\n"
         "mov ecx,dword [ebx+0x30]\n"
         "test ecx,ecx\n"
         "jz agent_out\n"
         "mov ebp,esp\n"
         "push ecx\n"
         "call eax\n"
         "mov esp,ebp\n"
         "agent_out:\n"
         "mov dword [ebx],4\n"
         "pop edi\npop esi\npop ebx\npop ebp\n"
         "xor eax,eax\n"
         "ret 4\n";
    return a.str();
}

// mono_assembly_foreach's callback, cdecl: append the assembly to the list.
const char* WineMono::collectSource32() {
    return "mov edx,dword [esp+0x8]\n"
           "mov ecx,dword [esp+0x4]\n"
           "mov eax,dword [edx]\n"
           "cmp eax,0x1ff\n"
           "jae collect_full\n"
           "mov dword [edx+eax*8+0xc],0\n"
           "mov dword [edx+eax*8+0x8],ecx\n"
           "inc dword [edx]\n"
           "collect_full:\n"
           "ret\n";
}

// mono_assembly_foreach's callback: append the assembly (rcx) to the list (rdx).
static const char kCollectSource[] =
    "mov rax,qword [rdx]\n"
    "cmp rax,0x1ff\n"
    "jae collect_full\n"
    "mov qword [rdx+rax*8+8],rcx\n"
    "inc qword [rdx]\n"
    "collect_full:\n"
    "ret\n";

// The native form: System V arguments (rdi, rsi, rdx, rcx, r8, r9; no
// shadow space), the nanosleep system call between looks, rbp for the call
// record because rsi carries an argument.
std::string WineMono::nativeAgentSource(uintptr_t block) {
    std::ostringstream a;
    a << "push rbx\npush rsi\npush rdi\npush r12\npush r13\npush r14\npush r15\npush rbp\n"
         "sub rsp,0x38\n"
         "mov rbx,0x" << std::hex << block << std::dec << "\n"
         "agent_loop:\n"
         "mov rax,qword [rbx]\n"
         "cmp rax,1\n"
         "je agent_run\n"
         "cmp rax,3\n"
         "je agent_quit\n"
         "dec qword [rbx+0x8]\n"
         "jle agent_quit\n"
         "lea rdi,[rbx+0x60]\n"
         "xor esi,esi\n"
         "mov eax,0x23\n"        // nanosleep (numbers without 0x are hex here)
         "syscall\n"
         "jmp agent_loop\n"
         "agent_run:\n"
         "xor r12d,r12d\n"
         "mov r13,qword [rbx+0x10]\n"
         "lea r14,[rbx+0x100]\n"
         "lea r15,[rbx+0x2100]\n"
         "agent_next:\n"
         "cmp r12,r13\n"
         "jae agent_done\n"
         "mov rbp,r12\n"
         "shl rbp,6\n"
         "add rbp,r14\n";
    const char* dest[] = {"rdi", "rsi", "rdx", "rcx", "r8", "r9"};
    for (int i = 0; i < 6; ++i)
        a << "mov rax,qword [rbp+0x" << std::hex << (0x10 + 8 * i) << std::dec << "]\n"
          << "bt qword [rbp+0x8]," << i << "\n"
          << "jnc agent_arg" << i << "\n"
          << "mov rax,qword [r15+rax*8]\n"
          << "agent_arg" << i << ":\n"
          << "mov " << dest[i] << ",rax\n";
    a << "xor eax,eax\n"            // no vector arguments (variadic callees read al)
         "call qword [rbp]\n"
         "mov qword [r15+r12*8],rax\n"
         "inc r12\n"
         "jmp agent_next\n"
         "agent_done:\n"
         "mov rax,qword [rbx+0x20]\n"
         "mov qword [rbx+0x8],rax\n"
         "mov qword [rbx],2\n"
         "jmp agent_loop\n"
         "agent_quit:\n"
         "mov rax,qword [rbx+0x28]\n"
         "test rax,rax\n"
         "jz agent_out\n"
         "mov rdi,qword [rbx+0x30]\n"
         "test rdi,rdi\n"
         "jz agent_out\n"
         "call rax\n"
         "agent_out:\n"
         "mov qword [rbx],4\n"
         "add rsp,0x38\n"
         "pop rbp\npop r15\npop r14\npop r13\npop r12\npop rdi\npop rsi\npop rbx\n"
         "xor eax,eax\n"
         "ret\n";
    return a.str();
}

// The native form of the callback: the assembly in rdi, the list in rsi.
static const char kNativeCollectSource[] =
    "mov rax,qword [rsi]\n"
    "cmp rax,0x1ff\n"
    "jae collect_full\n"
    "mov qword [rsi+rax*8+8],rdi\n"
    "inc qword [rsi]\n"
    "collect_full:\n"
    "ret\n";

// The agent and its callback for a block at `block`, one after the other at
// kCode and kCollectCode.
std::expected<std::vector<uint8_t>, std::string> WineMono::assembleAgent(uintptr_t block) const {
    Assembler assembler(bits32_ ? AsmArch::X86_32 : AsmArch::X86_64);
    auto code = assembler.assemble(native_ ? nativeAgentSource(block) : bits32_ ? agentSource32() : agentSource(), block + kCode);
    auto collect = assembler.assemble(native_ ? kNativeCollectSource : bits32_ ? collectSource32() : kCollectSource,
                                      block + kCollectCode);
    if (!code || !collect || code->size() > kCollectCode - kCode) return std::unexpected("could not assemble the agent");
    std::vector<uint8_t> out(kCollectCode - kCode, 0xcc);
    std::copy(code->begin(), code->end(), out.begin());
    out.insert(out.end(), collect->begin(), collect->end());
    return out;
}

std::expected<uintptr_t, std::string> WineMono::allocateBlock() {
    if (native_) {
        LinuxProcessHandle proc(pid_);
        auto block = proc.allocate(kBlockSize, MemProt::Read | MemProt::Write | MemProt::Exec);
        if (!block) return std::unexpected("could not allocate memory in the game (" + block.error().message() +
                                           "); the process must be readable and writable (ptrace access)");
        return *block;
    }
    // A 32-bit program reaches only its low 2 GiB.
    auto block = wineVirtualAlloc(pid_, kBlockSize, MemProt::Read | MemProt::Write | MemProt::Exec, 0, 0x10000,
                                  bits32_ ? 0x7ffe0000ull : 0x7ffffffe0000ull);
    if (!block)
        return std::unexpected("could not allocate memory in the game through Wine (" + block.error().message() +
                               "); the process must be readable and writable (ptrace access)");
    return *block;
}

bool WineMono::read(uintptr_t address, void* out, size_t size) const {
    iovec local{out, size}, remote{reinterpret_cast<void*>(address), size};
    return ::process_vm_readv(pid_, &local, 1, &remote, 1, 0) == static_cast<ssize_t>(size);
}

bool WineMono::write(uintptr_t address, const void* data, size_t size) const {
    iovec local{const_cast<void*>(data), size}, remote{reinterpret_cast<void*>(address), size};
    return ::process_vm_writev(pid_, &local, 1, &remote, 1, 0) == static_cast<ssize_t>(size);
}

uintptr_t WineMono::fn(const char* name) const {
    // The IL2CPP agent answers Mono's calls with IL2CPP's function of the
    // same name and arguments (mono_class_get_fields: il2cpp_class_get_fields).
    if (il2cpp_ && std::strncmp(name, "mono_", 5) == 0) return fn(("il2cpp_" + std::string(name + 5)).c_str());
    auto it = exports_.find(name);
    return it == exports_.end() ? 0 : it->second;
}

// Finds Sleep, allocates the block, writes the agent and starts it.
std::expected<void, std::string> WineMono::startIn(pid_t pid) {
    pid_ = pid;
    if (!native_) {
        LinuxProcessHandle target(pid);
        bits32_ = target.pointerWidth() == 4;   // a 32-bit Windows program
        // A 32-bit program may run in a 32-bit Linux process (an older Wine's,
        // or Proton's without WoW64 mode): the Windows helper still allocates
        // and starts the thread there, through the Wine server.
        const auto modules = peModules(pid);
        for (const char* dll : {"kernelbase.dll", "kernel32.dll"}) {
            auto it = modules.find(dll);
            if (it == modules.end()) continue;
            if (uint64_t rva = peExportRva(fileAsSeenBy(pid, it->second.path), "Sleep")) { sleep_ = it->second.base + rva; break; }
        }
        if (!sleep_) return std::unexpected("not a Windows program under Wine or Proton (kernel32 Sleep not found)");
    }
    const std::string record = agentRecordPath(pid, std::string(il2cpp_ ? (native_ ? "il2cpp-native" : "il2cpp") : !mono_ ? "plain" : native_ ? "mono-native" : "mono") +
                                                    (bits32_ ? "-32" : ""));
    // The block an earlier run left in this game: reuse it.
    if (const uintptr_t earlier = readAgentRecord(record)) {
        char magic[sizeof(kMagicText)] = {};
        uint64_t state = 0;
        auto code = assembleAgent(earlier);
        std::vector<uint8_t> present(code ? code->size() : 0);
        uint64_t owner = 0;
        // Another Wolf CE still using it keeps it: two clients would mix
        // their requests.
        const bool free = read(earlier + kOwner, &owner, sizeof(owner)) &&
                          (owner == static_cast<uint64_t>(::getpid()) || !owner || (::kill(static_cast<pid_t>(owner), 0) != 0 && errno == ESRCH));
        if (free && code && read(earlier + kMagic, magic, sizeof(magic)) && !std::memcmp(magic, kMagicText, sizeof(magic)) &&
            read(earlier + kState, &state, sizeof(state)) && read(earlier + kCode, present.data(), present.size())) {
            const uint64_t me = static_cast<uint64_t>(::getpid());
            write(earlier + kOwner, &me, sizeof(me));
            block_ = earlier;
            collect_ = block_ + kCollectCode;
            const bool sameCode = present == *code;
            // A request or a quit in flight settles within moments.
            for (int i = 0; i < 100 && (state == kRequest || state == kQuit); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
                read(block_ + kState, &state, sizeof(state));
            }
            if ((state == kIdle || state == kDone) && sameCode) {
                // Its thread still runs: attach it again (Mono) or ping it.
                if (auto again = initAgent(); again) {
                    ce::log::info(ce::log::Cat::Memory, "agent in pid {} reused (block {:#x})", pid, block_);
                    return {};
                }
            }
            if (state == kIdle || state == kDone) {   // other code running: let it end first
                const uint64_t quit = kQuit;
                write(block_ + kState, &quit, sizeof(quit));
                for (int i = 0; i < 200 && state != kEnded; ++i) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    read(block_ + kState, &state, sizeof(state));
                }
            }
            if (state == kEnded) {
                if (write(block_ + kCode, code->data(), code->size()) && startAgent()) {
                    ce::log::info(ce::log::Cat::Memory, "agent in pid {} restarted in its block {:#x}", pid, block_);
                    return {};
                }
            }
            block_ = 0;   // not usable: a new block
        }
    }
    auto block = allocateBlock();
    if (!block) return std::unexpected(block.error());
    block_ = *block;
    auto code = assembleAgent(block_);
    if (!code) return std::unexpected(code.error());
    const uint64_t me = static_cast<uint64_t>(::getpid());
    if (!write(block_ + kCode, code->data(), code->size()) ||
        !write(block_ + kMagic, kMagicText, sizeof(kMagicText)) || !write(block_ + kOwner, &me, sizeof(me)))
        return std::unexpected("could not write the agent into the game");
    collect_ = block_ + kCollectCode;
    if (auto started = startAgent(); !started) return std::unexpected(started.error());
    // Remember it for the next run, unless another live Wolf CE's block is
    // recorded (that one keeps its record; this block stays ours).
    if (!record.empty()) {
        if (const uintptr_t recorded = readAgentRecord(record); recorded && recorded != block_) {
            uint64_t owner = 0;
            if (read(recorded + kOwner, &owner, sizeof(owner)) && owner && owner != me &&
                ::kill(static_cast<pid_t>(owner), 0) == 0)
                return {};
        }
        std::ofstream out(record, std::ios::trunc);
        out << std::hex << block_ << "\n";
    }
    ce::log::info(ce::log::Cat::Memory, "agent running in pid {} (block {:#x}{})", pid, block_, mono_ ? ", Mono" : "");
    return {};
}

std::expected<std::shared_ptr<WineMono>, std::string> WineMono::attachAgent(pid_t pid) {
    std::shared_ptr<WineMono> agent(new WineMono);
    if (auto started = agent->startIn(pid); !started) return std::unexpected(started.error());
    return agent;
}

std::expected<std::shared_ptr<WineMono>, std::string> WineMono::attach(pid_t pid) {
    std::shared_ptr<WineMono> mono(new WineMono);
    mono->mono_ = true;
    for (const auto& [name, module] : peModules(pid)) {
        if (!name.starts_with("mono") || name.find("posix") != std::string::npos) continue;
        const auto file = fileAsSeenBy(pid, module.path);
        if (!peExportRva(file, "mono_get_root_domain")) continue;
        mono->monoBase_ = module.base;
        mono->monoName_ = name;
        for (const auto& e : parsePEExports(file))
            if (e.rva && e.name.starts_with("mono_")) mono->exports_[e.name] = module.base + e.rva;
        break;
    }
    if (!mono->monoBase_) {
        // Not under Wine: a native Linux Mono game.
        // (Native Mono maps its assemblies, mscorlib.dll and the rest, too:
        // Wine is its own kernel32 and ntdll.)
        const auto modules = peModules(pid);
        if (!modules.contains("kernel32.dll") && !modules.contains("ntdll.dll")) return attachNative(pid);
        return std::unexpected("no Mono runtime (mono*.dll) in this process: it is not a Mono game under Wine or Proton, "
                               "or Mono has not loaded yet");
    }
    for (const char* needed : {"mono_get_root_domain", "mono_thread_attach", "mono_assembly_foreach", "mono_assembly_get_image",
                               "mono_class_from_name", "mono_class_get_method_from_name", "mono_compile_method",
                               "mono_class_vtable", "mono_vtable_get_static_field_data"})
        if (!mono->fn(needed)) return std::unexpected(mono->monoName_ + " does not export " + needed);
    if (auto started = mono->startIn(pid); !started) return std::unexpected(started.error());
    return mono;
}

// Every Mono export the bridge calls; a native game's are looked up by name.
static const char* const kMonoExports[] = {
    "mono_get_root_domain", "mono_thread_attach", "mono_thread_detach", "mono_assembly_foreach", "mono_assembly_get_image",
    "mono_class_from_name", "mono_class_get_method_from_name", "mono_compile_method", "mono_class_vtable",
    "mono_vtable_get_static_field_data", "mono_image_get_name", "mono_image_get_table_rows", "mono_class_get",
    "mono_class_get_name", "mono_class_get_namespace", "mono_image_get_table_info", "mono_table_info_get_rows",
    "mono_metadata_decode_row_col", "mono_metadata_string_heap", "mono_class_get_methods", "mono_method_get_name",
    "mono_class_get_fields", "mono_field_get_name", "mono_field_get_offset", "mono_field_get_flags", "mono_field_get_type",
    "mono_type_get_type", "mono_class_get_parent", "mono_class_get_type_token", "mono_class_get_flags",
    "mono_method_get_token", "mono_method_get_flags", "mono_domain_assembly_open", "mono_string_new",
    "mono_runtime_invoke", "mono_object_unbox"};

std::expected<std::shared_ptr<WineMono>, std::string> WineMono::attachNative(pid_t pid) {
    // Mono is a module whose name says so (Unity's libmonobdwgc-2.0.so,
    // libmonosgen-2.0.so, libmono-2.0.so) or built into the program (mono-sgen,
    // or a game's own Game.bin.x86_64 as FNA and MonoGame games ship), which
    // then maps its managed assemblies (mscorlib.dll and the game's .exe or
    // .dll files). Look at the names first, so IL2CPP and other games skip
    // reading every module's symbols.
    const std::string noMono = "no Mono runtime (libmono*.so) in this process: it is not a Mono game, or Mono has not loaded yet";
    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    if (!maps) return std::unexpected("the process has ended");
    std::string line;
    struct Mapping { uintptr_t start = 0, end = 0; std::string path; };
    std::vector<Mapping> mappings;
    bool named = false;
    while (std::getline(maps, line)) {
        unsigned long long start = 0, end = 0;
        int at = 0;
        if (std::sscanf(line.c_str(), "%llx-%llx %*s %*s %*s %*s %n", &start, &end, &at) < 2 || at <= 0) continue;
        if (static_cast<size_t>(at) >= line.size() || line[static_cast<size_t>(at)] != '/') continue;
        const std::string path = line.substr(static_cast<size_t>(at));
        const std::string file = path.substr(path.rfind('/') + 1);
        const std::string folded = lower(file);
        if (folded.find("mono") != std::string::npos || folded.ends_with(".dll")) named = true;
        mappings.push_back({static_cast<uintptr_t>(start), static_cast<uintptr_t>(end), path});
    }
    if (!named) return std::unexpected(noMono);
    std::shared_ptr<WineMono> mono(new WineMono);
    mono->mono_ = true;
    mono->native_ = true;
    mono->pid_ = pid;
    LinuxProcessHandle proc(pid);
    SymbolResolver symbols;
    symbols.loadProcess(proc);
    for (const char* name : kMonoExports)
        if (const uintptr_t at = symbols.lookup(name)) mono->exports_[name] = at;
    const uintptr_t root = mono->fn("mono_get_root_domain");
    if (!root) return std::unexpected(noMono);
    // The module that holds Mono: its lowest mapping is its base.
    for (const auto& m : mappings)
        if (root >= m.start && root < m.end) {
            mono->monoName_ = m.path.substr(m.path.rfind('/') + 1);
            mono->monoBase_ = m.start;
            for (const auto& other : mappings)
                if (other.path == m.path && other.start < mono->monoBase_) mono->monoBase_ = other.start;
            break;
        }
    if (mono->monoName_.empty()) mono->monoName_ = "Mono";
    for (const char* needed : {"mono_get_root_domain", "mono_thread_attach", "mono_assembly_foreach", "mono_assembly_get_image",
                               "mono_class_from_name", "mono_class_get_method_from_name", "mono_compile_method",
                               "mono_class_vtable", "mono_vtable_get_static_field_data"})
        if (!mono->fn(needed)) return std::unexpected(mono->monoName_ + " does not export " + needed);
    if (auto started = mono->startIn(pid); !started) return std::unexpected(started.error());
    return mono;
}

std::expected<std::shared_ptr<WineMono>, std::string> WineMono::attachIl2Cpp(pid_t pid) {
    std::shared_ptr<WineMono> rt(new WineMono);
    rt->il2cpp_ = true;
    const auto modules = peModules(pid);
    auto it = modules.find("gameassembly.dll");
    if (it == modules.end()) return attachIl2CppNative(pid);
    const auto file = fileAsSeenBy(pid, it->second.path);
    rt->monoBase_ = it->second.base;
    rt->monoName_ = it->first;
    for (const auto& e : parsePEExports(file))
        if (e.rva && e.name.starts_with("il2cpp_")) rt->exports_[e.name] = it->second.base + e.rva;
    for (const char* needed : {"il2cpp_domain_get", "il2cpp_thread_attach", "il2cpp_domain_assembly_open",
                               "il2cpp_assembly_get_image", "il2cpp_class_from_name", "il2cpp_runtime_class_init",
                               "il2cpp_class_get_static_field_data"})
        if (!rt->fn(needed))
            return std::unexpected("GameAssembly.dll does not export " + std::string(needed) +
                                   " (an older Unity): IL2CPP static field addresses are not available for this game");
    if (auto started = rt->startIn(pid); !started) return std::unexpected(started.error());
    return rt;
}

// The IL2CPP functions the agent needs at all, then those for the runtime's
// classes and fields (Unity 2018.3 and later export them).
constexpr const char* kIl2CppCore[] = {"il2cpp_domain_get", "il2cpp_thread_attach", "il2cpp_domain_assembly_open",
                                       "il2cpp_assembly_get_image", "il2cpp_class_from_name", "il2cpp_runtime_class_init",
                                       "il2cpp_class_get_static_field_data"};

std::expected<std::shared_ptr<WineMono>, std::string> WineMono::attachIl2CppNative(pid_t pid) {
    const std::string none = "no IL2CPP runtime (GameAssembly.dll, GameAssembly.so or libil2cpp.so) in this process, "
                             "or it has not loaded yet";
    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    if (!maps) return std::unexpected("the process has ended");
    std::string line, module;
    uintptr_t base = 0;
    while (std::getline(maps, line)) {
        unsigned long long start = 0;
        int at = 0;
        if (std::sscanf(line.c_str(), "%llx-%*x %*s %*s %*s %*s %n", &start, &at) < 1 || at <= 0) continue;
        if (static_cast<size_t>(at) >= line.size() || line[static_cast<size_t>(at)] != '/') continue;
        const std::string path = line.substr(static_cast<size_t>(at));
        const std::string file = lower(path.substr(path.rfind('/') + 1));
        if ((file == "gameassembly.so" || file == "libil2cpp.so") && (!base || start < base)) {
            base = static_cast<uintptr_t>(start);
            module = path.substr(path.rfind('/') + 1);
        }
    }
    if (!base) return std::unexpected(none);
    std::shared_ptr<WineMono> rt(new WineMono);
    rt->il2cpp_ = true;
    rt->native_ = true;
    rt->pid_ = pid;
    rt->monoBase_ = base;
    rt->monoName_ = module;
    LinuxProcessHandle proc(pid);
    SymbolResolver symbols;
    symbols.loadProcess(proc);
    for (const char* name : {"il2cpp_domain_get", "il2cpp_thread_attach", "il2cpp_thread_detach", "il2cpp_domain_assembly_open",
                             "il2cpp_assembly_get_image", "il2cpp_class_from_name", "il2cpp_runtime_class_init",
                             "il2cpp_class_get_static_field_data", "il2cpp_domain_get_assemblies", "il2cpp_image_get_name",
                             "il2cpp_image_get_class_count", "il2cpp_image_get_class", "il2cpp_class_get_name",
                             "il2cpp_class_get_namespace", "il2cpp_class_get_flags", "il2cpp_class_get_declaring_type",
                             "il2cpp_class_get_parent", "il2cpp_class_get_fields", "il2cpp_class_get_methods",
                             "il2cpp_method_get_name", "il2cpp_field_get_name", "il2cpp_field_get_offset",
                             "il2cpp_field_get_flags", "il2cpp_field_get_type", "il2cpp_type_get_type"})
        if (const uintptr_t at = symbols.lookup(name)) rt->exports_[name] = at;
    for (const char* needed : kIl2CppCore)
        if (!rt->fn(needed))
            return std::unexpected(module + " does not export " + std::string(needed) +
                                   " (an older Unity, or its exports are stripped)");
    if (auto started = rt->startIn(pid); !started) return std::unexpected(started.error());
    return rt;
}

std::expected<std::vector<WineMono::TypeDefEntry>, std::string> WineMono::il2cppClassTable(uintptr_t image) {
    for (const char* needed : {"il2cpp_image_get_class_count", "il2cpp_image_get_class", "il2cpp_class_get_name",
                               "il2cpp_class_get_namespace", "il2cpp_class_get_flags"})
        if (!fn(needed)) return std::unexpected(monoName_ + " does not export " + needed + " (Unity before 2018.3)");
    if (std::find(images_.begin(), images_.end(), image) == images_.end()) return std::unexpected("not an image of this game");
    Call count;
    count.function = fn("il2cpp_image_get_class_count");
    count.args[0] = image;
    auto n = run({count});
    if (!n) return std::unexpected(n.error());
    const size_t classes = static_cast<size_t>(std::min<uint64_t>((*n)[0], 200000));
    std::vector<uintptr_t> handles;
    for (size_t at = 0; at < classes; at += kMaxCalls) {
        std::vector<Call> part;
        for (size_t i = at; i < std::min(classes, at + kMaxCalls); ++i) {
            Call c;
            c.function = fn("il2cpp_image_get_class");
            c.args[0] = image;
            c.args[1] = i;
            part.push_back(c);
        }
        auto r = run(part);
        if (!r) return std::unexpected(r.error());
        handles.insert(handles.end(), r->begin(), r->end());
    }
    std::vector<uintptr_t> present;
    for (uintptr_t h : handles) if (h) present.push_back(h);
    auto namesOf = names("il2cpp_class_get_name", present);
    auto spaces = names("il2cpp_class_get_namespace", present);
    auto flags = each("il2cpp_class_get_flags", present);
    if (!namesOf || !spaces || !flags) return std::unexpected("could not read the runtime's classes");
    std::vector<TypeDefEntry> table;
    std::vector<uintptr_t> rows;
    for (size_t i = 0; i < present.size(); ++i) {
        table.push_back({static_cast<uint32_t>(i), (*spaces)[i], (*namesOf)[i], static_cast<uint32_t>((*flags)[i])});
        rows.push_back(present[i]);
    }
    il2cppClassesOfImage_[image] = std::move(rows);
    typeDefTables_[image] = table;
    return table;
}

std::expected<uintptr_t, std::string> WineMono::il2cppStaticFieldData(const std::string& image, const std::string& ns,
                                                                      const std::string& name) {
    if (!il2cpp_) return std::unexpected("not an IL2CPP agent");
    const std::string key = image + "|" + ns + "|" + name;
    if (auto it = il2cppStatics_.find(key); it != il2cppStatics_.end()) return it->second;
    // One step per request: a null result fed to the next IL2CPP call would
    // crash the game, so every handle is checked here first.
    std::vector<Call> one(1);
    uintptr_t assembly = 0;
    for (const std::string& candidate : {image, image + ".dll"}) {
        one[0] = {};
        one[0].function = fn("il2cpp_domain_assembly_open");
        one[0].args[0] = root_;
        one[0].args[1] = putString(candidate);
        auto r = run(one);
        if (!r) return std::unexpected(r.error());
        if ((assembly = (*r)[0])) break;
    }
    if (!assembly) return std::unexpected("the game has no assembly " + image);
    one[0] = {};
    one[0].function = fn("il2cpp_assembly_get_image");
    one[0].args[0] = assembly;
    auto img = run(one);
    if (!img) return std::unexpected(img.error());
    if (!(*img)[0]) return std::unexpected("assembly " + image + " has no image");
    one[0] = {};
    one[0].function = fn("il2cpp_class_from_name");
    one[0].args[0] = (*img)[0];
    one[0].args[1] = putString(ns);
    one[0].args[2] = putString(name);
    auto klass = run(one);
    if (!klass) return std::unexpected(klass.error());
    if (!(*klass)[0]) return std::unexpected("the game has no class " + (ns.empty() ? name : ns + "." + name));
    // The static constructor runs first (as on the class's first use in the
    // game), so the statics exist and hold their initial values.
    std::vector<Call> data(2);
    data[0].function = fn("il2cpp_runtime_class_init");
    data[0].args[0] = (*klass)[0];
    data[1].function = fn("il2cpp_class_get_static_field_data");
    data[1].args[0] = (*klass)[0];
    auto statics = run(data);
    if (!statics) return std::unexpected(statics.error());
    il2cppStatics_[key] = (*statics)[1];
    return (*statics)[1];
}

std::expected<void, std::string> WineMono::startAgent() {
    const uint64_t header[] = {kIdle, kIdleTurns, 0, sleep_, kIdleTurns, 0, 0};
    if (!write(block_, header, sizeof(header))) return std::unexpected("the game's memory cannot be written");
    if (native_) {
        const uint64_t tenMs[] = {0, 10'000'000};
        if (!write(block_ + kSleepTime, tenMs, sizeof(tenMs))) return std::unexpected("the game's memory cannot be written");
        LinuxProcessHandle proc(pid_);
        SymbolResolver resolver;
        resolver.loadProcess(proc);
        // pthread_create runs on a game thread borrowed while it runs the
        // game's own code; a game waiting for its next frame (or slowed by
        // loading) may have none for a moment, so try for about six seconds.
        std::expected<RemoteThreadInfo, std::string> thread = std::unexpected(std::string("not started"));
        for (int attempt = 0; attempt < 60; ++attempt) {
            thread = createRemoteThread(proc, resolver, block_ + kCode, false, 5000);
            if (thread || thread.error().find("retry") == std::string::npos) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        if (!thread) return std::unexpected("could not start the agent thread in the game (" + thread.error() + ")");
        return initAgent();
    }
    if (auto thread = wineCreateRemoteThread(pid_, block_ + kCode, block_); !thread)
        return std::unexpected("could not start the agent thread in the game (" + thread.error().message() + ")");
    return initAgent();
}

// A new (or reused) agent thread: Mono serves known threads only, so it
// attaches first; a plain agent answers a Sleep(0) to show it runs.
std::expected<void, std::string> WineMono::initAgent() {
    if (il2cpp_) {
        std::vector<Call> init(2);
        init[0].function = fn("il2cpp_domain_get");
        init[1].function = fn("il2cpp_thread_attach");
        init[1].fromResult = 1;
        init[1].args[0] = 0;
        // il2cpp_thread_attach(nullptr) would crash: check the domain first.
        std::vector<Call> domain(1, init[0]);
        auto d = run(domain, std::chrono::seconds(10));
        if (!d) return std::unexpected(d.error());
        if (!(*d)[0]) return std::unexpected("IL2CPP has no domain yet: try again once the game has loaded");
        auto results = run(init, std::chrono::seconds(10));
        if (!results) return std::unexpected(results.error());
        root_ = (*results)[0];
        if (const uintptr_t detachFn = fn("il2cpp_thread_detach")) {
            const uint64_t detach[] = {detachFn, (*results)[1]};
            write(block_ + kDetach, detach, sizeof(detach));
        }
        return {};
    }
    if (!mono_) {
        std::vector<Call> ping(1);
        ping[0].function = sleep_;
        if (auto r = run(ping, std::chrono::seconds(10)); !r) return std::unexpected(r.error());
        return {};
    }
    std::vector<Call> init(2);
    init[0].function = fn("mono_get_root_domain");
    init[1].function = fn("mono_thread_attach");
    init[1].fromResult = 1;   // argument 0 = result of call 0
    init[1].args[0] = 0;
    auto results = run(init, std::chrono::seconds(10));
    if (!results) return std::unexpected(results.error());
    root_ = (*results)[0];
    if (!root_) return std::unexpected("Mono has no root domain yet: try again once the game has loaded");
    const uint64_t detach[] = {fn("mono_thread_detach"), (*results)[1]};
    write(block_ + kDetach, detach, sizeof(detach));
    return {};
}

uintptr_t WineMono::putBytes(const void* data, size_t size) {
    if (stringsUsed_ + size > kStringsSize) return 0;
    const uintptr_t at = block_ + kStrings + stringsUsed_;
    if (size && !write(at, data, size)) return 0;
    stringsUsed_ += (size + 7) & ~size_t(7);
    return at;
}

uintptr_t WineMono::putString(const std::string& text) { return putBytes(text.c_str(), text.size() + 1); }

std::expected<std::vector<uint64_t>, std::string> WineMono::run(const std::vector<Call>& calls, std::chrono::milliseconds timeout) {
    struct Reset { size_t& used; ~Reset() { used = 0; } } reset{stringsUsed_};
    if (calls.empty()) return std::vector<uint64_t>{};
    if (calls.size() > kMaxCalls) return std::unexpected("too many calls in one request");
    for (const auto& c : calls)
        if (!c.function) return std::unexpected("a function this request needs is missing");
    for (int attempt = 0; attempt < 2; ++attempt) {
        uint64_t state = 0;
        if (!read(block_ + kState, &state, sizeof(state))) return std::unexpected("the game has ended");
        // Asked to end (stop()): it ends within one look; then start it again.
        for (int i = 0; i < 200 && state == kQuit; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            if (!read(block_ + kState, &state, sizeof(state))) return std::unexpected("the game has ended");
        }
        if (state == kEnded) {   // idle too long, or stopped: start a new agent
            if (auto again = startAgent(); !again) return std::unexpected(again.error());
            if (!read(block_ + kState, &state, sizeof(state))) return std::unexpected("the game has ended");
        }
        if (state != kIdle && state != kDone)
            return std::unexpected("the agent in the game is busy or stuck (state " + std::to_string(state) + ")");
        if (!write(block_ + kCalls, calls.data(), calls.size() * sizeof(Call))) return std::unexpected("the game's memory cannot be written");
        const uint64_t count = calls.size();
        write(block_ + kCount, &count, sizeof(count));
        const uint64_t request = kRequest;
        write(block_ + kState, &request, sizeof(request));
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        bool ended = false;
        while (std::chrono::steady_clock::now() < deadline) {
            if (!read(block_ + kState, &state, sizeof(state))) return std::unexpected("the game has ended");
            if (state == kDone) {
                std::vector<uint64_t> results(calls.size());
                if (!read(block_ + kResults, results.data(), results.size() * 8)) return std::unexpected("the game has ended");
                return results;
            }
            if (state == kEnded) { ended = true; break; }   // it timed out just as we asked
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        if (!ended) return std::unexpected("the agent in the game did not answer in time (is the game paused or frozen, "
                                           "or is the called function still running?)");
    }
    return std::unexpected("the agent in the game ended");
}

uintptr_t WineMono::rootDomain() { return root_; }

std::expected<void, std::string> WineMono::refreshImages() {
    const uint64_t zero = 0;
    write(block_ + kList, &zero, sizeof(zero));
    std::vector<Call> calls(1);
    calls[0].function = fn("mono_assembly_foreach");
    calls[0].args[0] = collect_;
    calls[0].args[1] = block_ + kList;
    if (auto r = run(calls); !r) return std::unexpected(r.error());
    uint64_t count = 0;
    read(block_ + kList, &count, sizeof(count));
    count = std::min<uint64_t>(count, kListMax);
    std::vector<uint64_t> assemblies(count);
    if (count && !read(block_ + kList + 8, assemblies.data(), count * 8)) return std::unexpected("the game has ended");
    images_.clear();
    for (size_t at = 0; at < assemblies.size(); at += kMaxCalls) {
        std::vector<Call> part;
        for (size_t i = at; i < std::min(assemblies.size(), at + kMaxCalls); ++i) {
            Call c;
            c.function = fn("mono_assembly_get_image");
            c.args[0] = assemblies[i];
            part.push_back(c);
        }
        auto r = run(part);
        if (!r) return std::unexpected(r.error());
        for (uint64_t image : *r) if (image) images_.push_back(image);
    }
    return {};
}

std::expected<uintptr_t, std::string> WineMono::findClass(const std::string& ns, const std::string& name) {
    for (int pass = 0; pass < 2; ++pass) {
        if (images_.empty() || pass == 1)
            if (auto r = refreshImages(); !r) return std::unexpected(r.error());
        for (size_t at = 0; at < images_.size(); at += kMaxCalls / 2) {
            std::vector<Call> part;
            const uintptr_t nsText = putString(ns), nameText = putString(name);
            for (size_t i = at; i < std::min(images_.size(), at + kMaxCalls / 2); ++i) {
                Call c;
                c.function = fn("mono_class_from_name");
                c.args[0] = images_[i];
                c.args[1] = nsText;
                c.args[2] = nameText;
                part.push_back(c);
            }
            auto r = run(part);
            if (!r) return std::unexpected(r.error());
            for (uint64_t klass : *r) if (klass) return klass;
        }
    }
    return findNestedClass(ns, name);
}

std::string monoHandleProblem(uintptr_t handle, const char* what, uintptr_t rootDomain,
                              const std::vector<uintptr_t>& images, bool readable) {
    char text[160];
    if (rootDomain && handle == rootDomain) {
        std::snprintf(text, sizeof text, "0x%llx is the Mono domain, not a %s", (unsigned long long)handle, what);
        return text;
    }
    if (std::find(images.begin(), images.end(), handle) != images.end()) {
        std::snprintf(text, sizeof text, "0x%llx is a Mono image, not a %s", (unsigned long long)handle, what);
        return text;
    }
    if (handle < 0x10000 || !readable) {
        std::snprintf(text, sizeof text, "0x%llx is not a %s (nothing is there in the game)", (unsigned long long)handle, what);
        return text;
    }
    return {};
}

std::string WineMono::notAHandle(uintptr_t handle, const char* what) const {
    uint64_t probe = 0;
    const bool readable = handle >= 0x10000 && read(handle, &probe, sizeof probe);
    return monoHandleProblem(handle, what, root_, images_, readable);
}

std::expected<uintptr_t, std::string> WineMono::findMethod(uintptr_t klass, const std::string& name) {
    if (!klass) return 0;
    if (auto bad = notAHandle(klass, "class"); !bad.empty()) return std::unexpected(bad);
    std::vector<Call> calls(1);
    calls[0].function = fn("mono_class_get_method_from_name");
    calls[0].args[0] = klass;
    calls[0].args[1] = putString(name);
    calls[0].args[2] = ~uint64_t(0);   // any number of parameters
    auto r = run(calls);
    if (!r) return std::unexpected(r.error());
    return (*r)[0];
}

std::expected<uintptr_t, std::string> WineMono::compileMethod(uintptr_t method) {
    if (!method) return 0;
    if (auto bad = notAHandle(method, "method"); !bad.empty()) return std::unexpected(bad);
    std::vector<Call> calls(1);
    calls[0].function = fn("mono_compile_method");
    calls[0].args[0] = method;
    auto r = run(calls, std::chrono::seconds(30));
    if (!r) return std::unexpected(r.error());
    return (*r)[0];
}

std::expected<uintptr_t, std::string> WineMono::staticFieldData(uintptr_t domain, uintptr_t klass) {
    if (!klass) return 0;
    if (auto bad = notAHandle(klass, "class"); !bad.empty()) return std::unexpected(bad);
    if (il2cpp_) {
        // The statics as they are: no static constructor runs for browsing.
        Call data;
        data.function = fn("il2cpp_class_get_static_field_data");
        data.args[0] = klass;
        auto r = run({data});
        if (!r) return std::unexpected(r.error());
        return (*r)[0];
    }
    if (domain && domain != root_) return std::unexpected("the domain is not one mono_enumDomains gave");
    std::vector<Call> calls(1);
    calls[0].function = fn("mono_class_vtable");
    calls[0].args[0] = domain ? domain : root_;
    calls[0].args[1] = klass;
    auto vtable = run(calls);
    if (!vtable) return std::unexpected(vtable.error());
    if (!(*vtable)[0]) return 0;
    calls[0].function = fn("mono_vtable_get_static_field_data");
    calls[0].args[0] = (*vtable)[0];
    calls[0].args[1] = 0;
    auto data = run(calls);
    if (!data) return std::unexpected(data.error());
    return (*data)[0];
}

std::string WineMono::readCString(uintptr_t address, size_t max) const {
    std::string out;
    char chunk[64];
    while (address && out.size() < max) {
        if (!read(address + out.size(), chunk, sizeof(chunk))) {
            // The end of a mapping: byte by byte.
            char c = 0;
            if (!read(address + out.size(), &c, 1) || !c) break;
            out.push_back(c);
            continue;
        }
        const size_t n = strnlen(chunk, sizeof(chunk));
        out.append(chunk, n);
        if (n < sizeof(chunk)) break;
    }
    return out;
}

// One getter (mono_class_get_name, mono_image_get_name, ...) for each handle.
std::expected<std::vector<std::string>, std::string> WineMono::names(const char* getter, const std::vector<uintptr_t>& handles) {
    std::vector<std::string> out;
    for (size_t at = 0; at < handles.size(); at += kMaxCalls) {
        std::vector<Call> part;
        for (size_t i = at; i < std::min(handles.size(), at + kMaxCalls); ++i) {
            Call c;
            c.function = fn(getter);
            c.args[0] = handles[i];
            part.push_back(c);
        }
        auto r = run(part);
        if (!r) return std::unexpected(r.error());
        for (uint64_t text : *r) out.push_back(readCString(text));
    }
    return out;
}

std::expected<int32_t, std::string> WineMono::runAssemblyMethod(const std::string& path, const std::string& ns,
                                                               const std::string& klass, const std::string& method,
                                                               const std::string& parameter, std::chrono::milliseconds timeout) {
    if (il2cpp_) return std::unexpected("an IL2CPP game cannot load .NET assemblies");
    for (const char* needed : {"mono_domain_assembly_open", "mono_assembly_get_image", "mono_class_from_name",
                               "mono_class_get_method_from_name", "mono_string_new", "mono_runtime_invoke", "mono_object_unbox"})
        if (!fn(needed)) return std::unexpected(monoName_ + " does not export " + needed);
    if (path.empty() || klass.empty() || method.empty()) return std::unexpected("give the assembly, the class and the method");
    if (path.size() + ns.size() + klass.size() + method.size() + parameter.size() > 12 * 1024)
        return std::unexpected("the path, names and parameter do not fit in the call area");
    // Under Wine, Mono opens Windows paths: the Unix path through drive Z:.
    std::string gamePath = path;
    if (!native_ && !path.empty() && path[0] == '/') {
        gamePath = "Z:" + path;
        std::replace(gamePath.begin(), gamePath.end(), '/', '\\');
    }
    // assembly -> image -> class -> method, one request each: Mono's
    // functions do not accept NULL, so each step runs only on a real result.
    auto call = [&](const char* function, uint64_t a0, uint64_t a1, uint64_t a2) -> std::expected<uint64_t, std::string> {
        std::vector<Call> one(1);
        one[0].function = fn(function);
        one[0].args[0] = a0; one[0].args[1] = a1; one[0].args[2] = a2;
        auto r = run(one, timeout);
        if (!r) return std::unexpected(r.error());
        return (*r)[0];
    };
    auto text = [&](const std::string& value) -> uint64_t { return putString(value); };
    const uint64_t pathText = text(gamePath);
    if (!pathText) return std::unexpected("the path does not fit in the call area");
    auto assembly = call("mono_domain_assembly_open", root_, pathText, 0);
    if (!assembly) return std::unexpected(assembly.error());
    if (!*assembly) return std::unexpected("Mono could not load the assembly " + gamePath);
    auto image = call("mono_assembly_get_image", *assembly, 0, 0);
    if (!image) return std::unexpected(image.error());
    if (!*image) return std::unexpected("the assembly " + gamePath + " has no image");
    const uint64_t nsText = text(ns), classText = text(klass);
    if (!nsText || !classText) return std::unexpected("the names do not fit in the call area");
    auto found = call("mono_class_from_name", *image, nsText, classText);
    if (!found) return std::unexpected(found.error());
    if (!*found) return std::unexpected("no class " + (ns.empty() ? klass : ns + "." + klass) + " in " + gamePath);
    const uint64_t methodText = text(method);
    if (!methodText) return std::unexpected("the method name does not fit in the call area");
    auto methodHandle = call("mono_class_get_method_from_name", *found, methodText, 1);
    if (!methodHandle) return std::unexpected(methodHandle.error());
    if (!*methodHandle) return std::unexpected("no method " + method + " with one parameter in " + klass);
    const uint64_t parameterText = text(parameter);
    if (!parameterText) return std::unexpected("the parameter does not fit in the call area");
    auto string = call("mono_string_new", root_, parameterText, 0);
    if (!string) return std::unexpected(string.error());
    if (!*string) return std::unexpected("Mono could not make the parameter string");
    const uint64_t r3 = *methodHandle, r4 = *string;
    // mono_runtime_invoke(method, NULL, {string}, &exception), then the int.
    const uint64_t argument = r4, noException = 0;
    // The boxed result is unboxed in a second request, only when there is
    // one: after an exception mono_runtime_invoke returns NULL.
    std::vector<Call> invoke(1);
    invoke[0].function = fn("mono_runtime_invoke");
    invoke[0].args[0] = r3;
    invoke[0].args[1] = 0;
    invoke[0].args[2] = putBytes(&argument, sizeof argument);
    const uintptr_t exception = putBytes(&noException, sizeof noException);
    invoke[0].args[3] = exception;
    if (!invoke[0].args[2] || !exception) return std::unexpected("the call area is full");
    auto called = run(invoke, timeout);
    if (!called) return std::unexpected(called.error());
    uint64_t thrown = 0;
    if (!read(exception, &thrown, sizeof thrown)) return std::unexpected("the call's exception slot cannot be read");
    if (thrown) return std::unexpected(klass + "." + method + " threw an exception");
    if (!(*called)[0]) return std::unexpected(klass + "." + method + " returned nothing (it must return int)");
    std::vector<Call> unbox(1);
    unbox[0].function = fn("mono_object_unbox");
    unbox[0].args[0] = (*called)[0];
    auto unboxed = run(unbox, timeout);
    if (!unboxed) return std::unexpected(unboxed.error());
    int32_t value = 0;
    if (!(*unboxed)[0] || !read((*unboxed)[0], &value, sizeof value)) return std::unexpected("the result cannot be read");
    return value;
}

std::expected<WineMono::ClassInfo, std::string> WineMono::classInfo(uintptr_t klass) {
    if (!klass) return ClassInfo{};
    if (auto bad = notAHandle(klass, "class"); !bad.empty()) return std::unexpected(bad);
    ClassInfo info;
    auto one = [&](const char* getter, auto& field) -> std::expected<void, std::string> {
        if (!fn(getter)) return {};
        auto r = each(getter, {klass});
        if (!r) return std::unexpected(r.error());
        if (!r->empty()) field = static_cast<std::remove_reference_t<decltype(field)>>((*r)[0]);
        return {};
    };
    if (auto r = one("mono_class_get_parent", info.parent); !r) return std::unexpected(r.error());
    if (auto r = one("mono_class_get_type_token", info.token); !r) return std::unexpected(r.error());
    if (auto r = one("mono_class_get_flags", info.flags); !r) return std::unexpected(r.error());
    return info;
}

std::expected<std::vector<WineMono::MethodInfo>, std::string> WineMono::methodInfo(const std::vector<uintptr_t>& methods) {
    std::vector<MethodInfo> out(methods.size());
    for (uintptr_t method : methods)
        if (auto bad = notAHandle(method, "method"); !bad.empty()) return std::unexpected(bad);
    if (fn("mono_method_get_token")) {
        auto r = each("mono_method_get_token", methods);
        if (!r) return std::unexpected(r.error());
        for (size_t i = 0; i < out.size() && i < r->size(); ++i) out[i].token = static_cast<uint32_t>((*r)[i]);
    }
    if (fn("mono_method_get_flags")) {   // (method, NULL): no implementation flags
        auto r = each("mono_method_get_flags", methods);
        if (!r) return std::unexpected(r.error());
        for (size_t i = 0; i < out.size() && i < r->size(); ++i) out[i].flags = static_cast<uint32_t>((*r)[i]);
    }
    return out;
}

std::string WineMono::className(uintptr_t klass) {
    if (!klass || !notAHandle(klass, "class").empty()) return {};
    auto n = names("mono_class_get_name", {klass});
    return n && !n->empty() ? (*n)[0] : std::string();
}

std::string WineMono::classNamespace(uintptr_t klass) {
    if (!klass || !notAHandle(klass, "class").empty()) return {};
    auto n = names("mono_class_get_namespace", {klass});
    return n && !n->empty() ? (*n)[0] : std::string();
}

std::expected<std::vector<WineMono::Named>, std::string> WineMono::enumImages() {
    if (il2cpp_) {
        for (const char* needed : {"il2cpp_domain_get_assemblies", "il2cpp_image_get_name"})
            if (!fn(needed)) return std::unexpected(monoName_ + " does not export " + needed);
        // il2cpp_domain_get_assemblies(domain, &count): the count goes to the block.
        Call list;
        list.function = fn("il2cpp_domain_get_assemblies");
        list.args[0] = root_;
        list.args[1] = block_ + kIterator;
        const uint64_t zero = 0;
        write(block_ + kIterator, &zero, sizeof zero);
        auto r = run({list});
        if (!r) return std::unexpected(r.error());
        uint64_t count = 0;
        read(block_ + kIterator, &count, sizeof count);
        count = std::min<uint64_t>(count, 4096);
        std::vector<uint64_t> assemblies(count);
        if (count && (!(*r)[0] || !read((*r)[0], assemblies.data(), count * 8)))
            return std::unexpected("the runtime's assembly list cannot be read");
        auto images = each("il2cpp_assembly_get_image", std::vector<uintptr_t>(assemblies.begin(), assemblies.end()));
        if (!images) return std::unexpected(images.error());
        images_.clear();
        for (uint64_t image : *images) if (image) images_.push_back(image);
        auto n = names("il2cpp_image_get_name", images_);
        if (!n) return std::unexpected(n.error());
        std::vector<Named> out;
        for (size_t i = 0; i < images_.size(); ++i) {
            std::string name = (*n)[i];
            if (name.ends_with(".dll")) name.resize(name.size() - 4);   // "Assembly-CSharp", as Mono names it
            out.push_back({images_[i], {}, name});
        }
        return out;
    }
    if (auto r = refreshImages(); !r) return std::unexpected(r.error());
    std::vector<Named> out;
    if (!fn("mono_image_get_name")) return std::unexpected(monoName_ + " does not export mono_image_get_name");
    auto n = names("mono_image_get_name", images_);
    if (!n) return std::unexpected(n.error());
    for (size_t i = 0; i < images_.size(); ++i) out.push_back({images_[i], {}, i < n->size() ? (*n)[i] : std::string()});
    return out;
}

std::expected<std::vector<WineMono::Named>, std::string> WineMono::enumClasses(uintptr_t image) {
    for (const char* needed : {"mono_image_get_table_rows", "mono_class_get", "mono_class_get_name", "mono_class_get_namespace"})
        if (!fn(needed)) return std::unexpected(monoName_ + " does not export " + needed);
    if (!image) return std::vector<Named>{};
    std::vector<Call> rows(1);
    rows[0].function = fn("mono_image_get_table_rows");
    rows[0].args[0] = image;
    rows[0].args[1] = 2;   // MONO_TABLE_TYPEDEF
    auto count = run(rows);
    if (!count) return std::unexpected(count.error());
    const uint64_t total = std::min<uint64_t>((*count)[0] & 0xffffffff, 200000);
    std::vector<uintptr_t> classes;
    for (uint64_t at = 0; at < total; at += kMaxCalls) {
        std::vector<Call> part;
        for (uint64_t i = at; i < std::min(total, at + kMaxCalls); ++i) {
            Call c;
            c.function = fn("mono_class_get");
            c.args[0] = image;
            c.args[1] = 0x02000001 + i;   // TypeDef tokens
            part.push_back(c);
        }
        auto r = run(part, std::chrono::seconds(60));
        if (!r) return std::unexpected(r.error());
        for (uint64_t klass : *r) if (klass) classes.push_back(klass);
    }
    auto classNames = names("mono_class_get_name", classes);
    if (!classNames) return std::unexpected(classNames.error());
    auto namespaces = names("mono_class_get_namespace", classes);
    if (!namespaces) return std::unexpected(namespaces.error());
    std::vector<Named> out;
    for (size_t i = 0; i < classes.size(); ++i) out.push_back({classes[i], (*namespaces)[i], (*classNames)[i]});
    return out;
}

// An image's TypeDef table: names, namespaces and flags, read from Mono's
// metadata (nothing is loaded and no game code runs). Loading every class to
// ask its name, as enumClasses does, crashed Skul under Proton.
//
// Mono keeps a table as a MonoTableInfo { const char* base; rows:24,
// row_size:8; size_bitfield } whose bitfield gives each column's size; the
// strings are in the image's string heap. When that layout agrees with what
// Mono's functions report, the table is read straight from memory (three
// calls per image); otherwise each column of each row is asked for.
std::expected<std::vector<WineMono::TypeDefEntry>, std::string> WineMono::typeDefTable(uintptr_t image) {
    if (auto known = typeDefTables_.find(image); known != typeDefTables_.end()) return known->second;
    if (il2cpp_) return il2cppClassTable(image);
    for (const char* needed : {"mono_image_get_table_info", "mono_table_info_get_rows", "mono_metadata_decode_row_col",
                               "mono_metadata_string_heap"})
        if (!fn(needed)) return std::unexpected(monoName_ + " does not export " + needed);
    if (auto bad = notAHandle(image, "image"); !bad.empty() && bad.find("is a Mono image") == std::string::npos)
        return std::unexpected(bad);
    constexpr uint64_t kTypeDefTable = 2;
    std::vector<Call> info(3);
    info[0].function = fn("mono_image_get_table_info");
    info[0].args[0] = image;
    info[0].args[1] = kTypeDefTable;
    info[1].function = fn("mono_table_info_get_rows");
    info[1].fromResult = 1;   // argument 0 = the table
    info[1].args[0] = 0;
    info[2].function = fn("mono_metadata_string_heap");
    info[2].args[0] = image;
    info[2].args[1] = 0;
    auto table = run(info);
    if (!table) return std::unexpected(table.error());
    std::vector<TypeDefEntry> out;
    const uint64_t tableInfo = (*table)[0], heap = (*table)[2];
    const uint64_t rows = std::min<uint64_t>((*table)[1] & 0xffffffff, 200000);
    if (!tableInfo || !rows) { typeDefTables_[image] = out; return out; }

    // The direct read.
    struct { uint64_t base; uint32_t rowsAndSize; uint32_t bitfield; } raw{};
    auto columnSize = [&](unsigned col) { return ((raw.bitfield >> (col * 2)) & 3u) + 1u; };
    bool direct = heap && read(tableInfo, &raw, sizeof raw) && (raw.rowsAndSize & 0xffffff) == rows && (raw.bitfield >> 24) == 6;
    uint32_t rowSize = raw.rowsAndSize >> 24, columnsTotal = 0;
    if (direct) {
        for (unsigned col = 0; col < 6; ++col) columnsTotal += columnSize(col);
        direct = rowSize && columnsTotal == rowSize && columnSize(0) == 4 && rowSize * rows <= 64u * 1024 * 1024;
    }
    if (direct) {
        std::vector<uint8_t> bytes(static_cast<size_t>(rowSize) * rows);
        direct = read(raw.base, bytes.data(), bytes.size());
        auto field = [&](uint64_t row, unsigned col) {
            size_t at = static_cast<size_t>(row) * rowSize;
            for (unsigned c = 0; c < col; ++c) at += columnSize(c);
            uint32_t value = 0;
            std::memcpy(&value, bytes.data() + at, columnSize(col));
            return value;
        };
        for (uint64_t row = 0; direct && row < rows; ++row) {
            TypeDefEntry e;
            e.row = static_cast<uint32_t>(row);
            e.flags = field(row, 0);
            e.name = readCString(heap + field(row, 1), 1024);
            e.ns = readCString(heap + field(row, 2), 1024);
            out.push_back(std::move(e));
        }
        // Check the first row against Mono's own decoding.
        if (direct && !out.empty()) {
            std::vector<Call> check(2);
            check[0].function = fn("mono_metadata_decode_row_col");
            check[0].args[0] = tableInfo;
            check[0].args[1] = rows - 1;
            check[0].args[2] = 1;
            check[1].function = fn("mono_metadata_decode_row_col");
            check[1].args[0] = tableInfo;
            check[1].args[1] = rows - 1;
            check[1].args[2] = 0;
            auto r = run(check);
            direct = r && (*r)[0] == field(rows - 1, 1) && ((*r)[1] & 0xffffffff) == out.back().flags;
        }
        if (!direct) out.clear();
    }
    if (!direct) {
        // Column `col` of every row: the value, or with `text` its string.
        auto column = [&](uint64_t col, bool text) -> std::expected<std::vector<uint64_t>, std::string> {
            std::vector<uint64_t> values;
            for (uint64_t at = 0; at < rows; at += kMaxCalls / 2) {
                std::vector<Call> part;
                for (uint64_t i = at; i < std::min(rows, at + kMaxCalls / 2); ++i) {
                    Call index;
                    index.function = fn("mono_metadata_decode_row_col");
                    index.args[0] = tableInfo;
                    index.args[1] = i;
                    index.args[2] = col;
                    part.push_back(index);
                    if (!text) continue;
                    Call string;
                    string.function = fn("mono_metadata_string_heap");
                    string.args[0] = image;
                    string.fromResult = 2;                     // argument 1 = the index just decoded
                    string.args[1] = part.size() - 1;          // the index call's result slot
                    part.push_back(string);
                }
                auto r = run(part);
                if (!r) return std::unexpected(r.error());
                const size_t step = text ? 2 : 1;
                for (size_t i = text ? 1 : 0; i < r->size(); i += step) values.push_back((*r)[i]);
            }
            return values;
        };
        auto names = column(1, true);
        if (!names) return std::unexpected(names.error());
        auto spaces = column(2, true);
        if (!spaces) return std::unexpected(spaces.error());
        auto flags = column(0, false);
        if (!flags) return std::unexpected(flags.error());
        for (uint64_t row = 0; row < rows && row < names->size() && row < spaces->size() && row < flags->size(); ++row) {
            TypeDefEntry e;
            e.row = static_cast<uint32_t>(row);
            e.flags = static_cast<uint32_t>((*flags)[row]);
            e.name = (*names)[row] ? readCString((*names)[row], 1024) : std::string();
            e.ns = (*spaces)[row] ? readCString((*spaces)[row], 1024) : std::string();
            out.push_back(std::move(e));
        }
    }
    if (typeDefTables_.size() < 512) typeDefTables_[image] = out;
    return out;
}

std::expected<uintptr_t, std::string> WineMono::classOfRow(uintptr_t image, uint32_t row) {
    if (il2cpp_) {
        if (!il2cppClassesOfImage_.contains(image))
            if (auto table = il2cppClassTable(image); !table) return std::unexpected(table.error());
        const auto& rows = il2cppClassesOfImage_[image];
        return row < rows.size() ? rows[row] : 0;
    }
    if (!fn("mono_class_get")) return std::unexpected(monoName_ + " does not export mono_class_get");
    if (std::find(images_.begin(), images_.end(), image) == images_.end()) return std::unexpected("not an image of this game");
    Call get;
    get.function = fn("mono_class_get");
    get.args[0] = image;
    get.args[1] = 0x02000000u | (row + 1);   // a TypeDef token: table 2, rows counted from 1
    auto r = run({get});
    if (!r) return std::unexpected(r.error());
    return static_cast<uintptr_t>((*r)[0]);
}

std::expected<uintptr_t, std::string> WineMono::classVTable(uintptr_t klass) {
    if (!klass) return 0;
    if (auto bad = notAHandle(klass, "class"); !bad.empty()) return std::unexpected(bad);
    if (il2cpp_) return klass;   // an IL2CPP object starts with its class
    Call vtable;
    vtable.function = fn("mono_class_vtable");
    vtable.args[0] = root_;
    vtable.args[1] = klass;
    auto r = run({vtable});
    if (!r) return std::unexpected(r.error());
    return static_cast<uintptr_t>((*r)[0]);
}

// The rows called `name` in the game's own code (Assembly-CSharp*).
std::vector<WineMono::TypeDefRow> WineMono::typeDefRows(const std::string& name) {
    if (auto known = typeDefRows_.find(name); known != typeDefRows_.end()) return known->second;
    std::vector<TypeDefRow> found;
    auto images = enumImages();
    if (!images) return found;
    for (const auto& image : *images) {
        if (image.name.rfind("Assembly-CSharp", 0) != 0) continue;   // the game's own code
        auto table = typeDefTable(image.handle);
        if (!table) continue;
        for (const auto& e : *table) {
            if (e.name != name) continue;
            TypeDefRow row;
            row.image = image.handle;
            row.row = e.row;
            row.ns = e.ns;
            row.nested = (e.flags & 0x7) >= 2;   // TypeAttributes.VisibilityMask: 2 to 7 are the nested kinds
            found.push_back(row);
        }
    }
    if (typeDefRows_.size() < 256) typeDefRows_[name] = found;
    return found;
}

std::vector<std::string> WineMono::classesNamed(const std::string& name) {
    std::vector<std::string> out;
    for (const auto& row : typeDefRows(name))
        out.push_back((row.ns.empty() ? name : row.ns + "." + name) + (row.nested ? " (nested in another class)" : ""));
    return out;
}

// A class mono_class_from_name cannot find: one nested in another class has
// no namespace of its own in the metadata, so a table that asks for
// ("", "Progress") means it when the game has exactly one such class.
// mono_class_get loads that one class, as mono_class_from_name would.
uintptr_t WineMono::findNestedClass(const std::string& ns, const std::string& name) {
    std::vector<TypeDefRow> wanted;
    for (const auto& row : typeDefRows(name))
        if (row.nested && row.ns == ns) wanted.push_back(row);
    if (wanted.size() != 1) return 0;   // none, or ambiguous
    auto klass = classOfRow(wanted[0].image, wanted[0].row);
    return klass ? *klass : 0;
}

// One getter for each handle; the raw results.
std::expected<std::vector<uint64_t>, std::string> WineMono::each(const char* getter, const std::vector<uintptr_t>& handles) {
    std::vector<uint64_t> out;
    for (size_t at = 0; at < handles.size(); at += kMaxCalls) {
        std::vector<Call> part;
        for (size_t i = at; i < std::min(handles.size(), at + kMaxCalls); ++i) {
            Call c;
            c.function = fn(getter);
            c.args[0] = handles[i];
            part.push_back(c);
        }
        auto r = run(part);
        if (!r) return std::unexpected(r.error());
        out.insert(out.end(), r->begin(), r->end());
    }
    return out;
}

// mono_class_get_methods / mono_class_get_fields: each call moves the
// iterator (kept in the block) to the next item.
std::expected<std::vector<uintptr_t>, std::string> WineMono::iterate(const char* getter, uintptr_t klass) {
    std::vector<uintptr_t> items;
    if (!klass) return items;
    if (auto bad = notAHandle(klass, "class"); !bad.empty()) return std::unexpected(bad);
    const uint64_t zero = 0;
    if (!write(block_ + kIterator, &zero, sizeof(zero))) return std::unexpected("the game's memory cannot be written");
    for (int round = 0; round < 64; ++round) {
        std::vector<Call> part(kMaxCalls);
        for (auto& c : part) { c.function = fn(getter); c.args[0] = klass; c.args[1] = block_ + kIterator; }
        auto r = run(part);
        if (!r) return std::unexpected(r.error());
        bool ended = false;
        for (uint64_t item : *r) { if (!item) { ended = true; break; } items.push_back(item); }
        if (ended) break;
    }
    return items;
}

std::expected<std::vector<WineMono::Named>, std::string> WineMono::enumMethods(uintptr_t klass) {
    for (const char* needed : {"mono_class_get_methods", "mono_method_get_name"})
        if (!fn(needed)) return std::unexpected(monoName_ + " does not export " + needed);
    auto methods = iterate("mono_class_get_methods", klass);
    if (!methods) return std::unexpected(methods.error());
    auto methodNames = names("mono_method_get_name", *methods);
    if (!methodNames) return std::unexpected(methodNames.error());
    std::vector<Named> out;
    for (size_t i = 0; i < methods->size(); ++i) out.push_back({(*methods)[i], {}, (*methodNames)[i]});
    return out;
}

std::expected<std::vector<WineMono::Field>, std::string> WineMono::enumFields(uintptr_t klass, bool includeParents) {
    for (const char* needed : {"mono_class_get_fields", "mono_field_get_name", "mono_field_get_offset", "mono_field_get_flags",
                               "mono_field_get_type", "mono_type_get_type", "mono_class_get_parent"})
        if (!fn(needed)) return std::unexpected(monoName_ + " does not export " + needed);
    std::vector<Field> out;
    uintptr_t current = klass;
    for (int depth = 0; current && depth < 32; ++depth) {
        auto fields = iterate("mono_class_get_fields", current);
        if (!fields) return std::unexpected(fields.error());
        auto fieldNames = names("mono_field_get_name", *fields);
        auto offsets = each("mono_field_get_offset", *fields);
        auto flags = each("mono_field_get_flags", *fields);
        auto types = each("mono_field_get_type", *fields);
        if (!fieldNames || !offsets || !flags || !types) return std::unexpected("could not read the fields of a class");
        std::vector<uintptr_t> typeHandles(types->begin(), types->end());
        auto typeCodes = each("mono_type_get_type", typeHandles);
        if (!typeCodes) return std::unexpected(typeCodes.error());
        uintptr_t statics = 0;
        bool staticsRead = false;
        for (size_t i = 0; i < fields->size(); ++i) {
            Field f;
            f.handle = (*fields)[i];
            f.klass = current;
            f.name = (*fieldNames)[i];
            f.offset = static_cast<uint32_t>((*offsets)[i]);
            f.flags = static_cast<uint32_t>((*flags)[i]);
            f.monotype = static_cast<uint32_t>((*typeCodes)[i]);
            f.isStatic = f.flags & 0x10;   // FIELD_ATTRIBUTE_STATIC
            f.isConst = f.flags & 0x40;    // FIELD_ATTRIBUTE_LITERAL: no storage
            if (f.isStatic && !f.isConst) {
                if (!staticsRead) {
                    auto data = staticFieldData(0, current);
                    statics = data ? *data : 0;
                    staticsRead = true;
                }
                if (statics) f.staticAddress = statics + f.offset;
            }
            out.push_back(std::move(f));
        }
        if (!includeParents) break;
        auto parent = each("mono_class_get_parent", {current});
        current = parent && !parent->empty() ? static_cast<uintptr_t>((*parent)[0]) : 0;
    }
    return out;
}

WineMono::SplitSymbol WineMono::splitSymbol(const std::string& symbolIn) {
    std::string symbol = symbolIn;
    while (!symbol.empty() && std::isspace((unsigned char)symbol.back())) symbol.pop_back();
    while (!symbol.empty() && std::isspace((unsigned char)symbol.front())) symbol.erase(0, 1);
    if (symbol.ends_with(')'))
        if (auto open = symbol.find('('); open != std::string::npos) symbol.resize(open);
    // Separators inside [generic arguments] do not count.
    std::string masked = symbol;
    int depth = 0;
    for (auto& c : masked) {
        if (c == '[') ++depth;
        else if (c == ']') depth = std::max(0, depth - 1);
        else if (depth && (c == ':' || c == '.')) c = '\1';
    }
    SplitSymbol out;
    std::string left = symbol;
    if (auto colon = masked.rfind(':'); colon != std::string::npos) {
        left = symbol.substr(0, colon);
        out.method = symbol.substr(colon + 1);
        for (size_t i = 0; i < left.size(); ++i) if (masked[i] == ':') left[i] = '.';
    } else if (auto dots = masked.rfind(".."); dots != std::string::npos) {
        left = symbol.substr(0, dots);
        out.method = symbol.substr(dots + 1);   // ".ctor"
    } else if (auto dot = masked.rfind('.'); dot != std::string::npos) {
        left = symbol.substr(0, dot);
        out.method = symbol.substr(dot + 1);
    } else {
        return out;
    }
    std::string leftMasked = masked.substr(0, left.size());
    for (auto& c : leftMasked) if (c == ':') c = '.';
    if (auto dot = leftMasked.rfind('.'); dot != std::string::npos) {
        out.ns = left.substr(0, dot);
        out.klass = left.substr(dot + 1);
    } else {
        out.klass = left;
    }
    return out;
}

std::expected<uintptr_t, std::string> WineMono::resolveSymbol(const std::string& symbol) {
    if (auto it = symbols_.find(symbol); it != symbols_.end()) return it->second;
    if (missing_.contains(symbol)) return 0;   // asked before: not a class member
    const auto split = splitSymbol(symbol);
    if (split.klass.empty() || split.method.empty()) return 0;
    auto klass = findClass(split.ns, split.klass);
    if (!klass) return std::unexpected(klass.error());
    if (!*klass) { if (missing_.size() < 4096) missing_.insert(symbol); return 0; }
    auto method = findMethod(*klass, split.method);
    if (!method) return std::unexpected(method.error());
    if (!*method) {
        // Not a method: a field, as CE resolves it. A static field is its
        // address, an instance field its offset in the object.
        auto fields = enumFields(*klass, true);
        if (!fields) return std::unexpected(fields.error());
        for (const auto& f : *fields) {
            if (f.name != split.method || f.isConst) continue;
            const uintptr_t value = f.isStatic ? f.staticAddress : f.offset;
            symbols_[symbol] = value;
            return value;
        }
        return 0;
    }
    auto code = compileMethod(*method);
    if (!code) return std::unexpected(code.error());
    if (*code) symbols_[symbol] = *code;
    return *code;
}

void WineMono::stop() {
    if (!block_) return;
    uint64_t state = 0;
    if (read(block_ + kState, &state, sizeof(state)) && state != kEnded) {
        const uint64_t quit = kQuit;
        write(block_ + kState, &quit, sizeof(quit));
    }
}

WineMono::~WineMono() { stop(); }

bool WineMono::alive() const {
    uint64_t state = 0;
    return block_ && read(block_ + kState, &state, sizeof(state));
}

std::expected<std::shared_ptr<WineMono>, std::string> wineAgentAttach(pid_t pid) {
    static std::map<pid_t, std::shared_ptr<WineMono>> agents;
    std::lock_guard lock(registryMutex());
    if (auto it = agents.find(pid); it != agents.end()) {
        if (it->second->alive()) return it->second;
        agents.erase(it);
    }
    auto agent = WineMono::attachAgent(pid);
    if (agent) agents[pid] = *agent;
    return agent;
}

std::expected<uintptr_t, std::string> wineLoadLibrary(pid_t pid, const std::string& path) {
    if (path.empty() || path.size() > 4000 || path.find('\0') != std::string::npos) return std::unexpected("no library path");
    uintptr_t loadLibrary = 0;
    const auto modules = peModules(pid);
    for (const char* dll : {"kernelbase.dll", "kernel32.dll"}) {
        auto it = modules.find(dll);
        if (it == modules.end()) continue;
        if (uint64_t rva = peExportRva(fileAsSeenBy(pid, it->second.path), "LoadLibraryW")) { loadLibrary = it->second.base + rva; break; }
    }
    if (!loadLibrary) return std::unexpected("LoadLibraryW not found: not a Windows program under Wine or Proton");
    auto agent = wineAgentAttach(pid);
    if (!agent) return std::unexpected(agent.error());
    // A Unix path becomes a Wine path on drive Z:, which Wine maps to /.
    std::string windows = path;
    if (windows[0] == '/') windows = "Z:" + windows;
    std::replace(windows.begin(), windows.end(), '/', '\\');
    std::u16string wide;
    for (size_t i = 0; i < windows.size();) {   // UTF-8 to UTF-16
        uint32_t c = static_cast<unsigned char>(windows[i]);
        const int extra = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc0 ? 1 : 0;
        if (extra) c &= (0x3f >> extra);
        ++i;
        for (int k = 0; k < extra && i < windows.size(); ++k, ++i) c = c << 6 | (static_cast<unsigned char>(windows[i]) & 0x3f);
        if (c >= 0x10000) { c -= 0x10000; wide.push_back(char16_t(0xd800 + (c >> 10))); wide.push_back(char16_t(0xdc00 + (c & 0x3ff))); }
        else wide.push_back(char16_t(c));
    }
    wide.push_back(0);
    WineMono::Call call;
    call.function = loadLibrary;
    call.args[0] = (*agent)->putBytes(wide.data(), wide.size() * 2);
    if (!call.args[0]) return std::unexpected("the path does not fit in the call area");
    auto result = (*agent)->run({call}, std::chrono::seconds(30));
    if (!result) return std::unexpected(result.error());
    if (!(*result)[0]) return std::unexpected("LoadLibraryW failed (a missing file or dependency, or a DLL for the other architecture)");
    return static_cast<uintptr_t>((*result)[0]);
}

std::expected<std::shared_ptr<WineMono>, std::string> wineIl2CppAttach(pid_t pid) {
    static std::map<pid_t, std::shared_ptr<WineMono>> agents;
    std::lock_guard lock(registryMutex());
    if (auto it = agents.find(pid); it != agents.end()) {
        if (it->second->alive()) return it->second;
        agents.erase(it);
    }
    auto agent = WineMono::attachIl2Cpp(pid);
    if (agent) agents[pid] = *agent;
    return agent;
}

std::shared_ptr<WineMono> wineMonoFor(pid_t pid) {
    std::lock_guard lock(registryMutex());
    auto it = registry().find(pid);
    return it == registry().end() ? nullptr : it->second;
}

std::expected<std::shared_ptr<WineMono>, std::string> wineMonoAttach(pid_t pid) {
    {
        std::lock_guard lock(registryMutex());
        auto it = registry().find(pid);
        if (it != registry().end()) {
            if (it->second->alive()) return it->second;
            registry().erase(it);   // the process is gone (or the pid was reused)
        }
    }
    auto mono = WineMono::attach(pid);
    if (!mono) return mono;
    std::lock_guard lock(registryMutex());
    registry()[pid] = *mono;
    return *mono;
}

} // namespace ce::os

#include "arch/assembler.hpp"
#include <optional>
#include <chrono>
#include <cerrno>
#include <cstdlib>
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <mutex>
#include <sys/syscall.h>
#include <unistd.h>
#include <string_view>
#include <cstring>
#include "arch/disassembler.hpp"
#include "core/expression.hpp"
#include <keystone/keystone.h>
#include <stdexcept>
#include <cctype>
#include <algorithm>
#include <cstdio>
#include <vector>

namespace {
// Capstone emits Intel size specifiers with the "ptr" keyword ("qword ptr [..]",
// "byte ptr [..]"), but Keystone (LLVM MC) rejects "ptr" and wants "qword [..]".
// Strip the standalone word "ptr" so disassembly text re-assembles. "ptr" is not
// a valid mnemonic/register/symbol, so removing it everywhere is safe.
std::string stripPtrKeyword(const std::string& in) {
    auto isWord = [](unsigned char c) { return std::isalnum(c) || c == '_'; };
    std::string out;
    out.reserve(in.size());
    size_t i = 0;
    while (i < in.size()) {
        bool boundaryL = (i == 0) || !isWord(static_cast<unsigned char>(in[i - 1]));
        if (boundaryL && i + 3 <= in.size() &&
            std::tolower(static_cast<unsigned char>(in[i]))     == 'p' &&
            std::tolower(static_cast<unsigned char>(in[i + 1])) == 't' &&
            std::tolower(static_cast<unsigned char>(in[i + 2])) == 'r' &&
            (i + 3 == in.size() || !isWord(static_cast<unsigned char>(in[i + 3])))) {
            i += 3;                                   // drop "ptr"
            if (i < in.size() && in[i] == ' ') ++i;   // and one trailing space
            continue;                                 // leaves "qword [" (single space)
        }
        out += in[i++];
    }
    return out;
}

// CE tables write `jmp short target` and `je short @f`; Keystone (LLVM MC)
// rejects the `short` keyword. Drop it after a jump or loop mnemonic:
// Keystone picks the 2-byte form by itself whenever the target is in range.
std::string stripShortJumpHint(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    size_t start = 0;
    while (start <= in.size()) {
        size_t end = in.find_first_of(";\n", start);
        if (end == std::string::npos) end = in.size();
        std::string statement = in.substr(start, end - start);
        // The mnemonic: the first word, after a `label:` if there is one.
        size_t at = statement.find_first_not_of(" \t");
        if (const size_t colon = statement.find(':'); colon != std::string::npos && at != std::string::npos) {
            const size_t after = statement.find_first_not_of(" \t", colon + 1);
            const std::string head = statement.substr(at, colon - at);
            if (head.find_first_of(" \t[") == std::string::npos && after != std::string::npos) at = after;
        }
        if (at != std::string::npos) {
            size_t wordEnd = at;
            while (wordEnd < statement.size() && (std::isalnum(static_cast<unsigned char>(statement[wordEnd])))) ++wordEnd;
            std::string mnemonic = statement.substr(at, wordEnd - at);
            for (char& c : mnemonic) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            const bool jump = (mnemonic.size() >= 2 && mnemonic[0] == 'j') || mnemonic.rfind("loop", 0) == 0;
            const size_t operand = statement.find_first_not_of(" \t", wordEnd);
            if (jump && operand != std::string::npos && operand > wordEnd && operand + 5 <= statement.size()) {
                std::string word = statement.substr(operand, 5);
                for (char& c : word) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                const bool alone = operand + 5 == statement.size() || statement[operand + 5] == ' ' || statement[operand + 5] == '\t';
                if (word == "short" && alone) {
                    size_t next = statement.find_first_not_of(" \t", operand + 5);
                    statement.erase(operand, (next == std::string::npos ? statement.size() : next) - operand);
                }
            }
        }
        out += statement;
        if (end < in.size()) out += in[end];
        start = end + 1;
    }
    return out;
}

// Cheat Engine operand numbers are hex, with `#` marking decimal and `$` an
// explicit hex prefix; tables write `[rsi+1C]`, `mov [rax+C8],ecx`,
// `mov al,FF` and `mov eax,#1000`. Keystone only accepts hex that starts with
// a digit, and neither prefix, so rewrite those operand tokens to 0x form.
// Mnemonics, quoted text and labels defined in the same block are left alone,
// as are all-decimal-digit tokens without a leading zero (Keystone reads
// those as hex already); one with a leading zero becomes 0x form.
std::string normalizeCeNumbers(const std::string& in) {
    auto isIdent = [](unsigned char c) { return std::isalnum(c) || c == '_' || c == '.' || c == '@' || c == '?'; };
    auto lower = [](std::string s) { for (auto& c : s) c = std::tolower(static_cast<unsigned char>(c)); return s; };
    auto allHex = [](const std::string& s) {
        return !s.empty() && std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isxdigit(c); });
    };
    // Labels defined anywhere in the block may be referenced before definition.
    std::vector<std::string> labels;
    for (size_t pos = 0; pos < in.size();) {
        size_t end = in.find_first_of(";\n", pos);
        if (end == std::string::npos) end = in.size();
        size_t i = pos;
        for (;;) {
            while (i < end && std::isspace(static_cast<unsigned char>(in[i]))) ++i;
            size_t start = i;
            while (i < end && isIdent(static_cast<unsigned char>(in[i]))) ++i;
            if (i == start || i >= end || in[i] != ':') break;
            labels.push_back(lower(in.substr(start, i - start)));
            ++i;
        }
        pos = end + 1;
    }
    static const char* prefixes[] = {"lock", "rep", "repe", "repz", "repne", "repnz", "bnd", "notrack", "xacquire", "xrelease"};
    std::string out;
    out.reserve(in.size() + 16);
    for (size_t pos = 0; pos <= in.size();) {
        size_t end = in.find_first_of(";\n", pos);
        if (end == std::string::npos) end = in.size();
        std::string statement = in.substr(pos, end - pos);
        size_t i = 0;
        // Skip label definitions, prefixes and the mnemonic itself.
        for (bool mnemonic = false; !mnemonic;) {
            while (i < statement.size() && std::isspace(static_cast<unsigned char>(statement[i]))) ++i;
            size_t start = i;
            while (i < statement.size() && isIdent(static_cast<unsigned char>(statement[i]))) ++i;
            if (i == start) break;
            if (i < statement.size() && statement[i] == ':') { ++i; continue; }
            auto word = lower(statement.substr(start, i - start));
            mnemonic = std::none_of(std::begin(prefixes), std::end(prefixes), [&](const char* p) { return word == p; });
        }
        std::string rewritten = statement.substr(0, i);
        while (i < statement.size()) {
            unsigned char c = statement[i];
            if (c == '"' || c == '\'') {
                size_t close = statement.find(static_cast<char>(c), i + 1);
                close = close == std::string::npos ? statement.size() : close + 1;
                rewritten += statement.substr(i, close - i);
                i = close;
                continue;
            }
            bool boundary = i == 0 || !isIdent(static_cast<unsigned char>(statement[i - 1]));
            if (!boundary || !(isIdent(c) || c == '#' || c == '$')) { rewritten += static_cast<char>(c); ++i; continue; }
            size_t start = i++;
            while (i < statement.size() && isIdent(static_cast<unsigned char>(statement[i]))) ++i;
            std::string token = statement.substr(start, i - start);
            if (token.size() > 1 && token[0] == '#' &&
                std::all_of(token.begin() + 1, token.end(), [](unsigned char d) { return std::isdigit(d); })) {
                try {
                    char hex[24];
                    snprintf(hex, sizeof(hex), "0x%llx", std::stoull(token.substr(1), nullptr, 10));
                    token = hex;
                } catch (...) {}   // out of range: leave it for Keystone to reject
            } else if (token.size() > 1 && token[0] == '$' && allHex(token.substr(1))) {
                token = "0x" + token.substr(1);
            } else if (token.size() > 1 && token[0] == '0' &&
                       std::all_of(token.begin(), token.end(), [](unsigned char d) { return std::isdigit(d); })) {
                // A leading zero is octal to Keystone: "08" fails and "010"
                // would be 8. Cheat Engine reads both as hex ([rsp+08]).
                token = "0x" + token;
            } else if (allHex(token) && std::any_of(token.begin(), token.end(), [](unsigned char d) { return std::isalpha(d); }) &&
                       std::find(labels.begin(), labels.end(), lower(token)) == labels.end()) {
                token = "0x" + token;
            }
            rewritten += token;
        }
        out += rewritten;
        if (end < in.size()) out += in[end];
        pos = end + 1;
        if (end >= in.size()) break;
    }
    return out;
}

// Keystone 0.9.2 never returns from some statements: one that starts with
// anything but a name or a directive ("+1", "(", "$+", "\\", ".6", a long
// number, "[bits 64]"), a label that is not a name ("$:"), and on ARM a '$'
// that is not part of a name (".byte $+1").
// Those are refused before Keystone sees them, so a typo in a script cannot
// freeze the program. (Found by fuzz/fuzz_gdb_remote.cpp.)
std::optional<std::string> keystoneWouldHang(const std::string& code, bool arm) {
    auto nameChar = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '.' || c == '$'; };
    size_t start = 0;
    while (start <= code.size()) {
        size_t end = code.find_first_of(";\n", start);
        if (end == std::string::npos) end = code.size();
        std::string_view statement(code.data() + start, end - start);
        // Past any labels ("name:").
        size_t first = statement.find_first_not_of(" \t\r");
        while (first != std::string_view::npos) {
            const size_t colon = statement.find(':', first);
            const size_t space = statement.find_first_of(" \t", first);
            if (colon == std::string_view::npos || (space != std::string_view::npos && space < colon)) break;
            // A label is a name ("loop:", "1:"), not punctuation ("$:").
            const std::string_view label = statement.substr(first, colon - first);
            if (label.empty() || label[0] == '$' || !std::all_of(label.begin(), label.end(), nameChar))
                return "Assembly error: '" + std::string(label) + "' is not a label name";
            first = statement.find_first_not_of(" \t\r", colon + 1);
        }
        if (first != std::string_view::npos) {
            const char c = statement[first];
            const bool comment = (c == '/' && first + 1 < statement.size() && statement[first + 1] == '/') ||
                                 (arm && (c == '#' || c == '@'));
            // A '.' must start a directive name: ".6" loops Keystone on x86 too.
            const bool dotName = c == '.' && first + 1 < statement.size() &&
                                 (std::isalpha(static_cast<unsigned char>(statement[first + 1])) || statement[first + 1] == '_');
            // No instruction starts with a number: a long one loops Keystone.
            const bool startsWell = std::isalpha(static_cast<unsigned char>(c)) || c == '_' || (c == '.' && dotName) || comment;
            if (!startsWell)
                return "Assembly error: a statement cannot start with '" + std::string(statement.substr(first, 2)) + "'";
            // GNU directives on ARM: only the ones that emit data or align it.
            // Keystone's others can loop, abort the program (.cfi_startproc)
            // or read files (.incbin, .include).
            if (arm && c == '.') {
                const size_t nameEnd = statement.find_first_of(" \t", first);
                std::string name(statement.substr(first, nameEnd == std::string_view::npos ? std::string_view::npos : nameEnd - first));
                for (auto& ch : name) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                static const char* const allowed[] = {".byte", ".short", ".hword", ".word", ".long", ".int", ".quad",
                    ".dword", ".xword", ".inst", ".ascii", ".asciz", ".string", ".align", ".balign", ".p2align",
                    ".arm", ".thumb", ".code", ".syntax", ".zero", ".space", ".skip", ".fill"};
                if (std::none_of(std::begin(allowed), std::end(allowed), [&](const char* a) { return name == a; }))
                    return "Assembly error: the directive " + name + " is not supported here";
            }
            if (arm && !comment)
                for (size_t i = first; i < statement.size(); ++i) {
                    if (statement[i] != '$') continue;
                    const bool partOfName = (i > first && nameChar(statement[i - 1]) && statement[i - 1] != '$') ||
                                            (i + 1 < statement.size() && std::isalnum(static_cast<unsigned char>(statement[i + 1])));
                    if (!partOfName)
                        return "Assembly error: '$' is not an address here ('" + std::string(statement.substr(i, 2)) + "')";
                }
        }
        if (end == code.size()) break;
        start = end + 1;
    }
    return std::nullopt;
}

struct IsolatedResult { std::vector<uint8_t> bytes; size_t statements = 0; };

bool engineFor(int arch, ks_engine** out) {
    ks_arch ka; ks_mode km;
    switch (static_cast<ce::AsmArch>(arch)) {
        case ce::AsmArch::X86_32: ka = KS_ARCH_X86; km = KS_MODE_32; break;
        case ce::AsmArch::X86_64: ka = KS_ARCH_X86; km = KS_MODE_64; break;
        case ce::AsmArch::ARM32: ka = KS_ARCH_ARM; km = KS_MODE_ARM; break;
        case ce::AsmArch::ARM64: ka = KS_ARCH_ARM64; km = KS_MODE_LITTLE_ENDIAN; break;
        case ce::AsmArch::ARMThumb: ka = KS_ARCH_ARM; km = KS_MODE_THUMB; break;
        case ce::AsmArch::ARM32_BE: ka = KS_ARCH_ARM; km = static_cast<ks_mode>(KS_MODE_ARM | KS_MODE_BIG_ENDIAN); break;
        case ce::AsmArch::ARMThumb_BE: ka = KS_ARCH_ARM; km = static_cast<ks_mode>(KS_MODE_THUMB | KS_MODE_BIG_ENDIAN); break;
        default: return false;
    }
    if (ks_open(ka, km, out) != KS_ERR_OK) return false;
    if (ka == KS_ARCH_X86) ks_option(*out, KS_OPT_SYNTAX, KS_OPT_SYNTAX_NASM);
    return true;
}

bool sendAll(int fd, const void* data, size_t n) {
    const auto* p = static_cast<const uint8_t*>(data);
    while (n) {
        const ssize_t w = ::send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        p += w; n -= static_cast<size_t>(w);
    }
    return true;
}

bool recvAll(int fd, void* data, size_t n, std::chrono::steady_clock::time_point deadline) {
    auto* p = static_cast<uint8_t*>(data);
    while (n) {
        if (deadline != std::chrono::steady_clock::time_point{}) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
            if (left <= 0) return false;
            pollfd pfd{fd, POLLIN, 0};
            const int ready = ::poll(&pfd, 1, static_cast<int>(left));
            if (ready < 0 && errno == EINTR) continue;
            if (ready <= 0) return false;
        }
        const ssize_t r = ::recv(fd, p, n, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        p += r; n -= static_cast<size_t>(r);
    }
    return true;
}

// The worker: requests (arch, length, address, text) in, Keystone's result
// out, until its socket closes. It holds no descriptor but its socket and the
// standard ones, so it keeps nothing of the program's open.
[[noreturn]] void workerMain(int fd) {
    ks_engine* engines[8] = {};
    for (;;) {
        uint32_t request[2] = {};   // arch, length
        uint64_t address = 0;
        if (!recvAll(fd, request, sizeof request, {}) || !recvAll(fd, &address, sizeof address, {}) ||
            request[0] >= 8 || request[1] > (16u << 20))
            ::_exit(0);
        std::string code(request[1], '\0');
        if (!recvAll(fd, code.data(), code.size(), {})) ::_exit(0);
        uint64_t header[3] = {2, 0, 0};
        unsigned char* encoded = nullptr;
        size_t size = 0, count = 0;
        ks_engine*& ks = engines[request[0]];
        if (ks || engineFor(static_cast<int>(request[0]), &ks)) {
            const int r = ks_asm(ks, code.c_str(), address, &encoded, &size, &count);
            header[0] = r == 0 ? 0 : 1;
            header[1] = r == 0 ? static_cast<uint64_t>(count) : static_cast<uint64_t>(ks_errno(ks));
            header[2] = r == 0 ? size : 0;
        }
        if (!sendAll(fd, header, sizeof header) || (header[0] == 0 && size && !sendAll(fd, encoded, size))) ::_exit(0);
        if (encoded) ks_free(encoded);
    }
}

// One worker process for the whole program, started on first use and again
// after one is stopped. Calls are serialized.
struct AsmWorker {
    std::mutex mutex;
    pid_t pid = 0;
    int fd = -1;
    bool failed = false;   // fork or socketpair failed: assemble in this process

    void stop() {
        if (fd >= 0) ::close(fd);
        fd = -1;
        if (pid > 0) {
            ::kill(pid, SIGKILL);
            while (::waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
        }
        pid = 0;
    }
    bool start() {
        int pair[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) != 0) return false;
        const pid_t child = ::fork();
        if (child < 0) { ::close(pair[0]); ::close(pair[1]); return false; }
        if (child == 0) {
            // It ends when its socket closes (the program ended), not on a
            // parent-death signal, which would follow the thread that forked.
            int own = pair[1];
            if (own != 3) { ::dup2(own, 3); own = 3; }
            // The system call itself: musl has no close_range() wrapper.
            if (::syscall(SYS_close_range, 4u, ~0U, 0u) != 0)
                for (int other = 4; other < 1024; ++other) ::close(other);
            for (int sig : {SIGINT, SIGTERM, SIGHUP, SIGPIPE}) ::signal(sig, SIG_DFL);
            workerMain(own);
        }
        ::close(pair[1]);
        pid = child;
        fd = pair[0];
        return true;
    }
    ~AsmWorker() { stop(); }
};

AsmWorker& asmWorker() {
    static AsmWorker* worker = new AsmWorker;   // never destroyed: other statics may assemble at exit
    return *worker;
}

// ks_asm in the worker process; nullopt when there is no worker (assemble
// in this process). A request that does not finish within its deadline,
// or a worker that dies (an LLVM abort), is an error, and the next call
// starts a new worker.
std::optional<std::expected<IsolatedResult, std::string>> workerAssemble(ce::AsmArch arch, const std::string& code,
                                                                        uintptr_t address) {
    const char* inProcess = std::getenv("WOLFCE_ASM_IN_PROCESS");
    if (inProcess && std::strcmp(inProcess, "1") == 0) return std::nullopt;
    auto& worker = asmWorker();
    std::lock_guard lock(worker.mutex);
    if (worker.failed) return std::nullopt;
    if (worker.pid <= 0 && !worker.start()) { worker.failed = true; return std::nullopt; }
    const uint32_t request[2] = {static_cast<uint32_t>(arch), static_cast<uint32_t>(code.size())};
    const uint64_t at = address;
    // Two seconds, or WOLFCE_ASM_DEADLINE_MS (50 to 60000; the fuzzers use a
    // short one), plus time for a long script.
    static const int deadlineMs = [] {
        const char* text = std::getenv("WOLFCE_ASM_DEADLINE_MS");
        const long value = text ? std::strtol(text, nullptr, 10) : 2000;
        return static_cast<int>(std::clamp<long>(value, 50, 60000));
    }();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(deadlineMs) +
                          std::chrono::milliseconds(code.size() / 64);
    uint64_t header[3] = {};
    auto sendRequest = [&] {
        return sendAll(worker.fd, request, sizeof request) && sendAll(worker.fd, &at, sizeof at) &&
               sendAll(worker.fd, code.data(), code.size());
    };
    bool ok = sendRequest();
    if (!ok) {   // a worker that ended since the last call: start another once
        worker.stop();
        if (!worker.start()) { worker.failed = true; return std::nullopt; }
        ok = sendRequest();
    }
    ok = ok && recvAll(worker.fd, header, sizeof header, deadline);
    IsolatedResult out;
    if (ok && header[0] == 0) {
        if (header[2] > (64u << 20)) ok = false;
        else {
            out.bytes.resize(static_cast<size_t>(header[2]));
            ok = recvAll(worker.fd, out.bytes.data(), out.bytes.size(), deadline);
        }
    }
    if (!ok) {
        int status = 0;
        const bool died = worker.pid > 0 && ::waitpid(worker.pid, &status, WNOHANG) == worker.pid;
        if (died) worker.pid = 0;
        worker.stop();
        return std::unexpected(died ? "Assembly error: the assembler stopped on this line (malformed input)"
                                    : "Assembly error: the assembler did not finish this line (malformed input)");
    }
    if (header[0] == 2) return std::unexpected("Failed to initialize Keystone");
    if (header[0] != 0) return std::unexpected(std::string("Assembly error: ") + ks_strerror(static_cast<ks_err>(header[1])));
    out.statements = static_cast<size_t>(header[1]);
    return out;
}
} // namespace

namespace ce {

Assembler::Assembler(AsmArch arch) : arch_(arch) {
    ks_arch ka;
    ks_mode km;
    switch (arch) {
        case AsmArch::X86_32: ka = KS_ARCH_X86;   km = KS_MODE_32; break;
        case AsmArch::X86_64: ka = KS_ARCH_X86;   km = KS_MODE_64; break;
        case AsmArch::ARM32:  ka = KS_ARCH_ARM;   km = KS_MODE_ARM; break;
        case AsmArch::ARM64:  ka = KS_ARCH_ARM64; km = KS_MODE_LITTLE_ENDIAN; break;
        case AsmArch::ARMThumb: ka = KS_ARCH_ARM; km = KS_MODE_THUMB; break;
        case AsmArch::ARM32_BE: ka = KS_ARCH_ARM; km = static_cast<ks_mode>(KS_MODE_ARM | KS_MODE_BIG_ENDIAN); break;
        case AsmArch::ARMThumb_BE: ka = KS_ARCH_ARM; km = static_cast<ks_mode>(KS_MODE_THUMB | KS_MODE_BIG_ENDIAN); break;
        default: throw std::invalid_argument("Unknown assembler architecture");
    }

    ks_engine* ks;
    if (ks_open(ka, km, &ks) != KS_ERR_OK)
        throw std::runtime_error("Failed to initialize Keystone");

    // NASM syntax matches CE's assembler style; it applies to x86 only (ARM uses its
    // own syntax, and setting NASM on an ARM engine is rejected).
    if (arch == AsmArch::X86_32 || arch == AsmArch::X86_64)
        ks_option(ks, KS_OPT_SYNTAX, KS_OPT_SYNTAX_NASM);
    handle_ = reinterpret_cast<size_t>(ks);
}

Assembler::~Assembler() {
    if (handle_)
        ks_close(reinterpret_cast<ks_engine*>(handle_));
}

std::expected<std::vector<uint8_t>, std::string>
Assembler::assemble(const std::string& code, uintptr_t address) {
    size_t stmts;
    return assembleEx(code, address, stmts);
}

std::expected<std::vector<uint8_t>, std::string>
Assembler::assembleEx(const std::string& code, uintptr_t address, size_t& statementsOut) {
    auto* ks = reinterpret_cast<ks_engine*>(handle_);
    unsigned char* encoded = nullptr;
    size_t size = 0;
    size_t count = 0;

    std::string normalized = stripShortJumpHint(stripPtrKeyword(code));
    if (arch_ == AsmArch::X86_32 || arch_ == AsmArch::X86_64) normalized = normalizeCeNumbers(normalized);
    auto prefix = normalized.substr(0, 9);
    for (auto& c : prefix) c = std::tolower(static_cast<unsigned char>(c));
    if ((arch_ == AsmArch::X86_32 || arch_ == AsmArch::X86_64) && prefix == "jmp near ") {
        auto target = ExpressionParser().parse(normalized.substr(9));
        if (!target || address > UINTPTR_MAX - 5)
            return std::unexpected("Unresolved near jump destination");
        uintptr_t next = address + 5;
        uint32_t bits;
        if (arch_ == AsmArch::X86_32) {
            if (*target > UINT32_MAX || next > uint64_t(UINT32_MAX) + 1)
                return std::unexpected("Near jump exceeds the 32-bit address space");
            bits = static_cast<uint32_t>(*target) - static_cast<uint32_t>(next);
        } else {
            uint64_t distance = *target >= next ? *target - next : next - *target;
            if (distance > (*target >= next ? uint64_t(INT32_MAX) : uint64_t(INT32_MAX) + 1))
                return std::unexpected("Near jump destination is outside the 2 GiB range");
            bits = static_cast<uint32_t>(*target >= next ? int64_t(distance) : -int64_t(distance));
        }
        statementsOut = 1;
        return std::vector<uint8_t>{0xe9, static_cast<uint8_t>(bits), static_cast<uint8_t>(bits >> 8),
                                   static_cast<uint8_t>(bits >> 16), static_cast<uint8_t>(bits >> 24)};
    }
    // Keystone's NASM parser inconsistently treats numeric memory destinations:
    // MOV can encode the number as a RIP displacement while other instructions
    // encode an absolute destination. Retain destinations and verify/fix each
    // emitted instruction, including blocks with labels and multiple operands.
    std::vector<std::optional<uintptr_t>> memoryTargets;
    bool hasMemoryTarget = false;
    if (arch_ == AsmArch::X86_64) {
        size_t statementStart = 0;
        while (statementStart < normalized.size()) {
            size_t statementEnd = normalized.find_first_of(";\n", statementStart);
            if (statementEnd == std::string::npos) statementEnd = normalized.size();
            auto statement = normalized.substr(statementStart, statementEnd - statementStart);
            auto first = statement.find_first_not_of(" \t\r");
            // A label does not consume an instruction in the decoded output.
            while (first != std::string::npos) {
                auto colon = statement.find(':', first);
                auto space = statement.find_first_of(" \t[", first);
                if (colon == std::string::npos || (space != std::string::npos && space < colon)) break;
                first = statement.find_first_not_of(" \t\r", colon + 1);
            }
            if (first != std::string::npos) {
                std::optional<uintptr_t> target;
                auto open = statement.find('[', first), close = statement.find(']', open);
                if (open != std::string::npos && close != std::string::npos) {
                    auto expression = statement.substr(open + 1, close - open - 1);
                    auto begin = expression.find_first_not_of(" \t");
                    auto end = expression.find_last_not_of(" \t");
                    expression = begin == std::string::npos ? "" : expression.substr(begin, end - begin + 1);
                    auto keyword = expression.substr(0, 3);
                    for (auto& c : keyword) c = std::tolower(static_cast<unsigned char>(c));
                    bool relative = keyword == "rel" && expression.size() > 3 && std::isspace(static_cast<unsigned char>(expression[3]));
                    bool absolute = keyword == "abs" && expression.size() > 3 && std::isspace(static_cast<unsigned char>(expression[3]));
                    if (relative || absolute) expression = expression.substr(4);
                    // Bare NASM decimal literals differ from CE expression numbers.
                    bool decimal = !expression.empty() && std::all_of(expression.begin(), expression.end(),
                        [](unsigned char c) { return std::isdigit(c); });
                    if (relative || absolute || decimal || expression.starts_with("0x") || expression.starts_with("0X"))
                        target = ExpressionParser().parse(decimal && !relative && !absolute ? "#" + expression : expression);
                    if ((relative || absolute) && !target)
                        return std::unexpected("Unresolved memory destination");
                    // An address a 32-bit absolute operand cannot hold (2 GiB
                    // and up, under Wine often): RIP-relative, as CE assembles
                    // it, when the code is within 2 GiB of it. "abs" keeps it absolute.
                    if (!relative && !absolute && target && arch_ == AsmArch::X86_64) {
                        const auto signedTarget = static_cast<int64_t>(*target);
                        if (signedTarget > INT32_MAX || signedTarget < INT32_MIN) relative = true;
                    }
                    if (relative) statement.replace(open + 1, close - open - 1, "rip+0");
                }
                hasMemoryTarget |= target.has_value();
                memoryTargets.push_back(target);
            }
            normalized.replace(statementStart, statementEnd - statementStart, statement);
            statementEnd = statementStart + statement.size();
            statementStart = statementEnd + 1;
        }
    }
    if (auto hang = keystoneWouldHang(normalized, arch_ != AsmArch::X86_32 && arch_ != AsmArch::X86_64))
        return std::unexpected(*hang);
    // Keystone still loops or aborts on some malformed lines the checks above
    // let through: it runs in a worker process with a deadline, so such a
    // line costs an error, not the program.
    auto isolated = workerAssemble(arch_, normalized, address);
    const bool own = isolated.has_value();
    if (own) {
        if (!*isolated) return std::unexpected(isolated->error());
        auto& done = **isolated;
        encoded = done.bytes.empty() ? nullptr : static_cast<unsigned char*>(std::malloc(done.bytes.size()));
        if (encoded) std::memcpy(encoded, done.bytes.data(), done.bytes.size());
        size = done.bytes.size();
        count = done.statements;
    } else {
        int r = ks_asm(ks, normalized.c_str(), address, &encoded, &size, &count);
        if (r != 0) {
            auto err = ks_errno(ks);
            return std::unexpected(std::string("Assembly error: ") + ks_strerror(err));
        }
    }

    // Free the Keystone-allocated buffer on every exit path, including if the
    // vector construction below throws (OOM).
    struct EncodedGuard {
        unsigned char* p;
        bool own;
        ~EncodedGuard() { if (p) { if (own) std::free(p); else ks_free(p); } }
    } guard{encoded, own};

    // Keystone can return KS_ERR_OK yet emit zero bytes for input it silently
    // rejects (e.g. some Capstone-style "qword ptr [reg+disp], reg64" forms).
    // Treat "non-blank input assembled to nothing" as a failure — otherwise
    // callers see success with an empty buffer (the GUI would then NOP-pad over
    // the original instruction, corrupting code).
    if (size == 0) {
        bool hasContent = code.find_first_not_of(" \t\r\n") != std::string::npos;
        if (hasContent)
            return std::unexpected(std::string(
                "Assembly produced no output (unsupported or invalid syntax)"));
    }

    std::vector<uint8_t> result(encoded, encoded + size);
    if (hasMemoryTarget) {
        if (size > UINTPTR_MAX - address)
            return std::unexpected("Assembly range exceeds the address space");
        Disassembler dis(Arch::X86_64);
        auto instructions = dis.disassemble(address, result);
        if (instructions.size() != memoryTargets.size() || instructions.empty() ||
            instructions.back().address + instructions.back().size != address + size)
            return std::unexpected("Cannot verify memory destinations in this assembly block");
        for (size_t i = 0; i < instructions.size(); ++i) {
            if (!memoryTargets[i]) continue;
            const auto& inst = instructions[i];
            uintptr_t target = *memoryTargets[i];
            if (!inst.memory.ripRelative) {
                if (!inst.memory.present || inst.memory.disp != static_cast<int64_t>(target))
                    return std::unexpected("Absolute memory destination cannot be represented by this instruction");
                continue;
            }
            if (inst.dispSize != 4 || size_t(inst.dispOffset) + 4 > inst.bytes.size())
                return std::unexpected("Cannot encode this relative memory operand");
            uintptr_t next = inst.address + inst.size;
            uint64_t distance = target >= next ? target - next : next - target;
            if (distance > (target >= next ? uint64_t(INT32_MAX) : uint64_t(INT32_MAX) + 1))
                return std::unexpected("Relative memory destination is outside the 2 GiB range");
            int64_t displacement = target >= next ? int64_t(distance) : -int64_t(distance);
            uint32_t bits = static_cast<uint32_t>(displacement);
            size_t offset = inst.address - address + inst.dispOffset;
            for (size_t j = 0; j < 4; ++j) result[offset + j] = static_cast<uint8_t>(bits >> (8 * j));
        }
    }
    // A relative jmp/call/jcc to a numeric destination (labels are numbers by
    // now): Keystone wraps a displacement it cannot represent instead of
    // failing, and the branch lands somewhere else. Decode it and compare.
    if ((arch_ == AsmArch::X86_32 || arch_ == AsmArch::X86_64) && count == 1 && !result.empty()) {
        std::string statement = normalized;
        while (!statement.empty() && std::isspace(static_cast<unsigned char>(statement.front()))) statement.erase(0, 1);
        const auto space = statement.find_first_of(" \t");
        std::string mnemonic = statement.substr(0, space);
        for (auto& c : mnemonic) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        const bool branch = mnemonic == "jmp" || mnemonic == "call" || (mnemonic.size() >= 2 && mnemonic[0] == 'j');
        if (branch && space != std::string::npos) {
            if (auto target = ExpressionParser().parse(statement.substr(space + 1))) {
                const uint8_t* b = result.data();
                const size_t n = result.size();
                std::optional<int64_t> rel;
                size_t length = 0;
                if ((b[0] == 0xE8 || b[0] == 0xE9) && n >= 5) { int32_t v; std::memcpy(&v, b + 1, 4); rel = v; length = 5; }
                else if ((b[0] == 0xEB || (b[0] >= 0x70 && b[0] <= 0x7F)) && n >= 2) { rel = static_cast<int8_t>(b[1]); length = 2; }
                else if (b[0] == 0x0F && n >= 6 && b[1] >= 0x80 && b[1] <= 0x8F) { int32_t v; std::memcpy(&v, b + 2, 4); rel = v; length = 6; }
                if (rel && length == n) {
                    uint64_t landed = static_cast<uint64_t>(address) + length + static_cast<uint64_t>(*rel);
                    uint64_t wanted = *target;
                    if (arch_ == AsmArch::X86_32) { landed &= 0xFFFFFFFFu; wanted &= 0xFFFFFFFFu; }
                    if (landed != wanted)
                        return std::unexpected("Branch destination is out of reach of a relative " + mnemonic +
                                               " from this address (more than 2 GiB away)");
                }
            }
        }
    }
    statementsOut = count;
    return result;
}

} // namespace ce

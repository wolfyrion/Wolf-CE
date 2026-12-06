#include "core/crash_report.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
// glibc's backtrace(); musl (Alpine) has none, and a crash report there
// says so instead of listing the stack.
#if __has_include(<execinfo.h>)
#include <execinfo.h>
#define WOLFCE_HAVE_BACKTRACE 1
#endif
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <vector>

namespace ce {
namespace {

// Prepared when the handler is installed: the handler only copies them.
char g_folder[1024];
char g_header[4096];
size_t g_headerLength = 0;

void writeAll(int fd, const char* text, size_t length) {
    while (length > 0) {
        const ssize_t done = ::write(fd, text, length);
        if (done <= 0) { if (done < 0 && errno == EINTR) continue; return; }
        text += done;
        length -= static_cast<size_t>(done);
    }
}
void writeText(int fd, const char* text) { writeAll(fd, text, std::strlen(text)); }

// Decimal digits without the C library's formatting (not signal-safe).
void writeNumber(int fd, unsigned long value) {
    char digits[24];
    int at = sizeof digits;
    do { digits[--at] = static_cast<char>('0' + value % 10); value /= 10; } while (value && at > 0);
    writeAll(fd, digits + at, sizeof digits - at);
}

const char* signalName(int sig) {
    switch (sig) {
    case SIGSEGV: return "SIGSEGV (invalid memory access)";
    case SIGBUS: return "SIGBUS (bus error)";
    case SIGILL: return "SIGILL (illegal instruction)";
    case SIGFPE: return "SIGFPE (arithmetic error)";
    case SIGABRT: return "SIGABRT (aborted)";
    default: return "signal";
    }
}

void onCrash(int sig, siginfo_t* info, void*) {
    // The report's name from the time and the process, built by hand.
    char path[1200];
    size_t used = 0;
    auto append = [&](const char* text) {
        for (; *text && used + 1 < sizeof path; ++text) path[used++] = *text;
    };
    auto appendNumber = [&](unsigned long value) {
        char digits[24];
        int at = sizeof digits;
        do { digits[--at] = static_cast<char>('0' + value % 10); value /= 10; } while (value && at > 0);
        for (; at < static_cast<int>(sizeof digits) && used + 1 < sizeof path; ++at) path[used++] = digits[at];
    };
    append(g_folder);
    append("/crash-");
    appendNumber(static_cast<unsigned long>(::time(nullptr)));
    append("-");
    appendNumber(static_cast<unsigned long>(::getpid()));
    append(".txt");
    path[used] = '\0';
    const int fd = ::open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd >= 0) {
        writeText(fd, "Wolf CE crashed: ");
        writeText(fd, signalName(sig));
        writeText(fd, "\n");
        writeAll(fd, g_header, g_headerLength);
        if (info && (sig == SIGSEGV || sig == SIGBUS)) {
            writeText(fd, "fault address: 0x");
            char hex[2 * sizeof(void*)];
            auto value = reinterpret_cast<uintptr_t>(info->si_addr);
            for (int i = sizeof hex - 1; i >= 0; --i) { hex[i] = "0123456789abcdef"[value & 15]; value >>= 4; }
            writeAll(fd, hex, sizeof hex);
            writeText(fd, "\n");
        }
        writeText(fd, "\nstack:\n");
#ifdef WOLFCE_HAVE_BACKTRACE
        void* frames[64];
        const int count = ::backtrace(frames, 64);
        ::backtrace_symbols_fd(frames, count, fd);
        writeText(fd, "(");
        writeNumber(fd, static_cast<unsigned long>(count));
        writeText(fd, " frames)\n");
#else
        writeText(fd, "(not available: this C library has no backtrace)\n");
#endif
        ::close(fd);
    }
    // Then as the signal would have ended the program (SA_RESETHAND put
    // the default action back).
    ::raise(sig);
}

std::string readOsRelease() {
    std::ifstream in("/etc/os-release");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("PRETTY_NAME=", 0) == 0) {
            std::string value = line.substr(12);
            if (value.size() >= 2 && (value.front() == '"' || value.front() == '\'')) value = value.substr(1, value.size() - 2);
            return value;
        }
    }
    return "unknown";
}

std::string percentEncode(std::string_view text) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(text.size() * 3);
    for (unsigned char c : text) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') out += static_cast<char>(c);
        else { out += '%'; out += hex[c >> 4]; out += hex[c & 15]; }
    }
    return out;
}

} // namespace

std::string crashSystemLines() {
    std::string lines = "system: " + readOsRelease() + "\n";
    struct utsname name {};
    if (::uname(&name) == 0) lines += std::string("kernel: ") + name.release + " (" + name.machine + ")\n";
    return lines;
}

bool installCrashHandler(const std::string& folder, const CrashReportHeader& header) {
    std::error_code error;
    std::filesystem::create_directories(folder, error);
    if (error || folder.size() + 1 > sizeof g_folder) return false;
    std::memcpy(g_folder, folder.c_str(), folder.size() + 1);
    std::string text = "program: " + header.program + " " + header.version + "\n";
    if (!header.qt.empty()) text += "Qt: " + header.qt + "\n";
    text += crashSystemLines() + header.extra;
    if (!text.empty() && text.back() != '\n') text += '\n';
    text.resize(std::min(text.size(), sizeof g_header));
    std::memcpy(g_header, text.data(), text.size());
    g_headerLength = text.size();
    // backtrace() loads libgcc the first time, which may allocate: not in
    // the handler.
#ifdef WOLFCE_HAVE_BACKTRACE
    void* warm[2];
    (void)::backtrace(warm, 2);
#endif
    // Its own stack, for a crash that overflowed the main one.
    static std::vector<char> altStack(64 * 1024);
    stack_t alt {};
    alt.ss_sp = altStack.data();
    alt.ss_size = altStack.size();
    (void)::sigaltstack(&alt, nullptr);
    struct sigaction action {};
    action.sa_sigaction = onCrash;
    action.sa_flags = SA_SIGINFO | SA_RESETHAND | SA_ONSTACK;
    sigemptyset(&action.sa_mask);
    for (int sig : {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT}) ::sigaction(sig, &action, nullptr);
    return true;
}

std::string withoutHome(std::string text, const std::string& home) {
    if (home.size() < 2) return text;
    for (size_t at = text.find(home); at != std::string::npos; at = text.find(home, at + 1)) {
        const size_t end = at + home.size();
        if (end < text.size() && text[end] != '/' && text[end] != '\n' && text[end] != ' ' && text[end] != ')' && text[end] != '(')
            continue;   // "/home/ann" in "/home/anna": another folder
        text.replace(at, home.size(), "~");
    }
    return text;
}

std::optional<CrashReport> pendingCrashReport(const std::string& folder, const std::string& home) {
    namespace fs = std::filesystem;
    std::error_code error;
    std::optional<fs::path> newest;
    fs::file_time_type newestTime {};
    for (fs::directory_iterator it(folder, error), end; !error && it != end; it.increment(error)) {
        const auto& entry = *it;
        const std::string name = entry.path().filename().string();
        if (name.rfind("crash-", 0) != 0 || entry.path().extension() != ".txt") continue;
        const auto time = entry.last_write_time(error);
        if (error) { error.clear(); continue; }
        if (!newest || time > newestTime) { newest = entry.path(); newestTime = time; }
    }
    if (!newest) return std::nullopt;
    std::ifstream in(*newest, std::ios::binary);
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    text.resize(std::min<size_t>(text.size(), 64 * 1024));
    std::string user = home;
    if (user.empty()) if (const char* env = std::getenv("HOME")) user = env;
    while (user.size() > 1 && user.back() == '/') user.pop_back();
    return CrashReport{newest->string(), withoutHome(std::move(text), user)};
}

void markCrashReportSeen(const std::string& path) {
    std::error_code error;
    std::filesystem::path seen(path);
    seen.replace_extension(".seen");
    std::filesystem::rename(path, seen, error);
}

std::string crashIssueUrl(std::string_view repository, const CrashReport& report) {
    std::string title = report.text.substr(0, report.text.find('\n'));
    if (title.empty()) title = "Wolf CE crashed";
    std::string body = "What I was doing when it crashed:\n\n\n```\n" + report.text + "\n```\n";
    std::string url;
    // GitHub refuses addresses much longer than 8 KB: the stack is cut first.
    for (size_t keep = body.size();; keep = keep * 3 / 4) {
        std::string cut = body;
        if (keep < body.size()) cut = body.substr(0, keep) + "\n... (cut)\n```\n";
        url = "https://github.com/" + std::string(repository) + "/issues/new?title=" + percentEncode(title) +
              "&body=" + percentEncode(cut);
        if (url.size() <= 8000 || keep < 200) break;
    }
    return url;
}

} // namespace ce

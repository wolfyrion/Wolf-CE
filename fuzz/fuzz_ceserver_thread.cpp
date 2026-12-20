// The ceserver's CMD_CREATETHREAD (platform/linux/ceserver_server.cpp) from a
// hostile client: each 21-byte record of the input is one request, with a
// handle (the opened process's or a made-up one), a start address and a
// parameter, a request cut short, or a CLOSEHANDLE in between.
//
// Only one process is ever opened: a child this harness starts, a small shell
// spinning in a loop (the server refuses a parameter other than 0 and an
// entry outside executable memory; a start at the child's own getpid runs and
// returns). A made-up start can crash the child, which is started again; the
// harness and the server must not. Nothing else on the machine is opened.
#include "platform/linux/ceserver_server.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <fstream>
#include <link.h>
#include <string>

namespace {

constexpr uint8_t kOpenProcess = 3, kCloseHandle = 7, kCreateThread = 28;

ce::os::CeserverServer* g_server = nullptr;
uint16_t g_port = 0;
pid_t g_child = 0;

uintptr_t g_getpid = 0;   // getpid in the child

// The start of the mapping of `path` at file offset 0 in `pid`, or 0.
uintptr_t mappedBase(pid_t pid, const std::string& path) {
    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    std::string line;
    while (std::getline(maps, line)) {
        if (line.size() < path.size() || line.compare(line.size() - path.size(), path.size(), path) != 0) continue;
        unsigned long begin = 0, offset = 0;
        if (std::sscanf(line.c_str(), "%lx-%*lx %*s %lx", &begin, &offset) == 2 && offset == 0) return begin;
    }
    return 0;
}

void spawnChild() {
    if (g_child > 0) {
        // No waitpid while the child lives: the server's ptrace thread is its
        // tracer, and a wait from any thread of this process takes that
        // thread's ptrace stop notices too (the kernel treats a tracer in the
        // real parent's own thread group as the parent; __WNOTHREAD does not
        // help). The server then waits for a stop it never sees, the child
        // stays stopped, and the harness hangs when it exits. The child's
        // state is read from /proc instead, and only a zombie is reaped.
        std::ifstream stat("/proc/" + std::to_string(g_child) + "/stat");
        std::string line;
        std::getline(stat, line);
        const auto close = line.rfind(')');
        if (close != std::string::npos && close + 2 < line.size() && line[close + 2] != 'Z') return;   // still running
        siginfo_t info{};
        ::waitid(P_PID, static_cast<id_t>(g_child), &info, WEXITED | WNOHANG);
        g_child = 0;
    }
    const pid_t child = ::fork();
    if (child == 0) {
        ::prctl(PR_SET_PDEATHSIG, SIGKILL);
        ::execl("/bin/sh", "sh", "-c", "while :; do :; done", static_cast<char*>(nullptr));
        ::_exit(127);
    }
    g_child = child;
    ::usleep(30000);   // running its loop
    // getpid in the child: the same libc file, at the child's own base.
    g_getpid = 0;
    // libc's own getpid (not a sanitizer's interceptor of the same name).
    void* libc = ::dlopen("libc.so.6", RTLD_NOW | RTLD_NOLOAD);
    void* own = libc ? ::dlsym(libc, "getpid") : nullptr;
    Dl_info info{};
    if (own && ::dladdr(own, &info) && info.dli_fname && info.dli_fbase) {
        const uintptr_t base = mappedBase(child, info.dli_fname);
        if (base) g_getpid = base + (reinterpret_cast<uintptr_t>(own) - reinterpret_cast<uintptr_t>(info.dli_fbase));
    }
}

bool sendAll(int fd, const void* data, size_t size) {
    const auto* bytes = static_cast<const uint8_t*>(data);
    while (size) {
        const ssize_t n = ::send(fd, bytes, size, MSG_NOSIGNAL);
        if (n <= 0) return false;
        bytes += n;
        size -= static_cast<size_t>(n);
    }
    return true;
}

bool recvAll(int fd, void* data, size_t size) {
    auto* bytes = static_cast<uint8_t*>(data);
    while (size) {
        const ssize_t n = ::recv(fd, bytes, size, 0);
        if (n <= 0) return false;
        bytes += n;
        size -= static_cast<size_t>(n);
    }
    return true;
}

int connectServer() {
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(g_port);
    timeval timeout{15, 0};   // a created thread is waited for up to ten seconds
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    if (fd >= 0 && ::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof address) == 0) return fd;
    if (fd >= 0) ::close(fd);
    return -1;
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    ::signal(SIGPIPE, SIG_IGN);
    g_server = new ce::os::CeserverServer;
    g_port = g_server->start(0);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!g_port || size > 21 * 16) return 0;
    spawnChild();
    if (g_child <= 0) return 0;
    const int fd = connectServer();
    if (fd < 0) return 0;
    int32_t handle = 0;
    const int32_t pid = g_child;
    if (!sendAll(fd, &kOpenProcess, 1) || !sendAll(fd, &pid, 4) || !recvAll(fd, &handle, 4)) { ::close(fd); return 0; }
    for (size_t at = 0; at + 21 <= size; at += 21) {
        const uint8_t kind = data[at];
        uint64_t start = 0, parameter = 0;
        int32_t made = 0;
        std::memcpy(&start, data + at + 1, 8);
        std::memcpy(&parameter, data + at + 9, 8);
        std::memcpy(&made, data + at + 17, 4);
        if (kind & 0x10) {   // closed, then used: the server must refuse the stale handle
            const int32_t closing = handle;
            int32_t closed = 0;
            if (!sendAll(fd, &kCloseHandle, 1) || !sendAll(fd, &closing, 4) || !recvAll(fd, &closed, 4)) break;
        }
        const int32_t which = (kind & 1) ? handle : made;
        if ((kind & 4) && g_getpid) start = g_getpid;
        if (kind & 8) parameter = 0;
        uint8_t request[21];
        request[0] = kCreateThread;
        std::memcpy(request + 1, &which, 4);
        std::memcpy(request + 5, &start, 8);
        std::memcpy(request + 13, &parameter, 8);
        if (kind & 2) {   // cut short: the server drops the connection
            (void)sendAll(fd, request, 1 + (kind >> 5) % 20);
            break;
        }
        int32_t thread = 0;
        if (!sendAll(fd, request, sizeof request) || !recvAll(fd, &thread, 4)) break;
        // A thread runs only for a zero parameter into executable memory.
        if (thread && parameter != 0) __builtin_trap();
        spawnChild();
    }
    ::close(fd);
    return 0;
}

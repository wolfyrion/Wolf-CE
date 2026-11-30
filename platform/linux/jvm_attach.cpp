#include "platform/linux/jvm_attach.hpp"

#include "core/ns_attach.hpp"

#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <sstream>
#include <thread>

namespace ce::os {

namespace {
constexpr size_t kMaxAnswer = size_t(32) << 20;

struct Fd {
    int fd = -1;
    ~Fd() { if (fd >= 0) ::close(fd); }
};

// Connects to the JVM's attach socket; true when it answered and is the
// target process.
bool connectSocket(Fd& socket, const std::string& path, pid_t pid) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path)) { errno = ENAMETOOLONG; return false; }
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    socket.fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (socket.fd < 0) return false;
    if (::connect(socket.fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
        ::close(socket.fd);
        socket.fd = -1;
        return false;
    }
    ucred peer{};
    socklen_t size = sizeof(peer);
    if (::getsockopt(socket.fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) < 0 || peer.pid != pid) {
        ::close(socket.fd);
        socket.fd = -1;
        errno = ESTALE;
        return false;
    }
    return true;
}

// "Lcom/game/Player;" -> "com.game.Player"
std::string signatureToName(const std::string& signature) {
    if (signature.size() > 2 && signature.front() == 'L' && signature.back() == ';') {
        std::string name = signature.substr(1, signature.size() - 2);
        for (auto& c : name) if (c == '/') c = '.';
        return name;
    }
    return signature;
}

bool sendAll(int fd, const std::string& data) {
    size_t sent = 0;
    while (sent < data.size()) {
        const ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
} // namespace

bool isJavaProcess(pid_t pid) {
    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    std::string line;
    while (std::getline(maps, line))
        if (line.size() >= 10 && line.compare(line.size() - 10, 10, "/libjvm.so") == 0) return true;
    return false;
}

bool javaCommandAllowed(const std::string& commandLine) {
    std::istringstream words(commandLine);
    std::string command;
    words >> command;
    for (const char* allowed : {"VM.version", "VM.uptime", "VM.command_line", "VM.system_properties", "VM.flags",
                                "GC.class_histogram", "GC.heap_info", "Thread.print", "VM.classloader_stats", "help"})
        if (command == allowed) {
            // Options only (-all, -l, ...): no file names or values to set.
            std::string option;
            while (words >> option)
                if (option.empty() || option[0] != '-' || option.find_first_of("=/") != std::string::npos) return false;
            return true;
        }
    return false;
}

namespace {
// One attach request: its name and three arguments, the answer's text after
// the result line. Starts the JVM's attach listener first when needed.
std::expected<std::string, std::string> attachRequest(pid_t pid, const char* name, const std::string (&args)[3], int timeoutMs) {
    for (const auto& arg : args)
        if (arg.find('\0') != std::string::npos || arg.size() > 1024) return std::unexpected("invalid request");
    if (!isJavaProcess(pid)) return std::unexpected("not a Java (HotSpot) process");
    const pid_t inner = nsInnerPid(pid);
    const std::string proc = "/proc/" + std::to_string(pid);
    const std::string socketPath = proc + "/root/tmp/.java_pid" + std::to_string(inner);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    Fd socket;
    if (!connectSocket(socket, socketPath, pid)) {
        // Ask the JVM to start its attach listener: it looks for this file
        // in its working directory (then /tmp) when SIGQUIT arrives.
        std::string trigger = proc + "/cwd/.attach_pid" + std::to_string(inner);
        int made = ::open(trigger.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
        if (made < 0) {
            trigger = proc + "/root/tmp/.attach_pid" + std::to_string(inner);
            made = ::open(trigger.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
        }
        if (made < 0 && errno != EEXIST) return std::unexpected("cannot ask the JVM to listen: " + std::string(std::strerror(errno)));
        if (made >= 0) ::close(made);
        if (!isJavaProcess(pid)) { ::unlink(trigger.c_str()); return std::unexpected("the process has changed"); }
        ::kill(pid, SIGQUIT);
        bool connected = false;
        while (std::chrono::steady_clock::now() < deadline) {
            if (connectSocket(socket, socketPath, pid)) { connected = true; break; }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        if (made >= 0) ::unlink(trigger.c_str());
        if (!connected)
            return std::unexpected("the JVM did not open its attach socket (the game may run with -XX:+DisableAttachMechanism, "
                                   "or as another user)");
    }
    std::string request("1", 1);
    request.push_back('\0');
    request += name;
    request.push_back('\0');
    for (const auto& arg : args) {
        request += arg;
        request.push_back('\0');
    }
    if (!sendAll(socket.fd, request)) return std::unexpected("the JVM closed the connection");
    std::string answer;
    char buffer[65536];
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) return std::unexpected("the JVM did not answer in time");
        pollfd wait{socket.fd, POLLIN, 0};
        const int ready = ::poll(&wait, 1, static_cast<int>(std::min<long long>(left, 1000)));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) continue;
        const ssize_t n = ::recv(socket.fd, buffer, sizeof buffer, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return std::unexpected("reading the JVM's answer: " + std::string(std::strerror(errno)));
        if (n == 0) break;
        answer.append(buffer, static_cast<size_t>(n));
        if (answer.size() > kMaxAnswer) return std::unexpected("the JVM's answer is too long");
    }
    // The first line is the attach result (0: done), then the command's text.
    const size_t end = answer.find('\n');
    const std::string code = answer.substr(0, end);
    std::string text = end == std::string::npos ? std::string() : answer.substr(end + 1);
    if (code != "0") return std::unexpected("the JVM refused the request (" + code + "): " + text.substr(0, 400));
    return text;
}
} // namespace

std::expected<std::string, std::string> javaCommand(pid_t pid, const std::string& commandLine, int timeoutMs) {
    if (!javaCommandAllowed(commandLine)) return std::unexpected("not a read-only JVM command: " + commandLine);
    return attachRequest(pid, "jcmd", {commandLine, "", ""}, timeoutMs);
}

std::expected<std::string, std::string> javaAgentRequest(pid_t pid, const std::string& agentPath,
                                                         const std::vector<std::string>& words, int timeoutMs) {
    if (agentPath.empty() || agentPath[0] != '/') return std::unexpected("the Java helper (libwolfce_java_agent.so) was not found");
    if (words.empty() || words.size() > 5) return std::unexpected("invalid helper request");
    for (const auto& word : words)
        if (word.empty() || word.find_first_of(std::string("\n\0", 2)) != std::string::npos || word.size() > 200)
            return std::unexpected("invalid helper request");
    // The answer file, named in the game's own /tmp (also inside a Steam
    // runtime container) and read through /proc/<pid>/root.
    char name[64];
    std::snprintf(name, sizeof name, "/tmp/wolfce-java-%d-%08x.txt", static_cast<int>(::getpid()),
                  static_cast<unsigned>(std::chrono::steady_clock::now().time_since_epoch().count()));
    const std::string seen = "/proc/" + std::to_string(pid) + "/root" + name;
    std::string options = name;
    for (const auto& word : words) { options += '\n'; options += word; }
    auto loaded = attachRequest(pid, "load", {agentPath, "true", options}, timeoutMs);
    std::ifstream in(seen);
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    ::unlink(seen.c_str());
    if (!loaded) return std::unexpected(loaded.error());
    if (text.size() < 4 || text.compare(text.size() - 4, 4, "END\n") != 0)
        return std::unexpected("the Java helper did not answer (" + loaded->substr(0, 200) + ")");
    text.resize(text.size() - 4);
    if (text.rfind("E\t", 0) == 0) return std::unexpected(text.substr(2, text.find('\n') - 2));
    return text;
}

std::vector<JavaFieldValue> parseJavaAgentFields(const std::string& text) {
    std::vector<JavaFieldValue> fields;
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line) && fields.size() < 4096) {
        std::vector<std::string> parts;
        size_t start = 0;
        for (size_t tab; (tab = line.find('\t', start)) != std::string::npos; start = tab + 1) parts.push_back(line.substr(start, tab - start));
        parts.push_back(line.substr(start));
        if (parts[0] == "F" && parts.size() >= 5)
            fields.push_back({parts[1], parts[2], parts[3] == "1", std::string(), javaSourceClassName(signatureToName(parts[4]))});
    }
    return fields;
}

std::vector<JavaObjectValues> parseJavaAgentObjects(const std::string& text, std::vector<JavaFieldValue>* statics) {
    std::vector<JavaObjectValues> objects;
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        std::vector<std::string> parts;
        size_t start = 0;
        for (size_t tab; (tab = line.find('\t', start)) != std::string::npos && parts.size() < 3; start = tab + 1)
            parts.push_back(line.substr(start, tab - start));
        parts.push_back(line.substr(start));
        if (parts[0] == "O" && parts.size() >= 2) {
            if (objects.size() >= 4096) break;
            objects.push_back({std::strtoll(parts[1].c_str(), nullptr, 10), {}});
        } else if ((parts[0] == "V" || parts[0] == "S") && parts.size() >= 4) {
            JavaFieldValue value{parts[1], parts[2], parts[0] == "S", parts[3], std::string()};
            if (parts[0] == "S") { if (statics) statics->push_back(std::move(value)); }
            else if (!objects.empty() && objects.back().fields.size() < 512) objects.back().fields.push_back(std::move(value));
        }
    }
    return objects;
}

std::string javaTypeName(const std::string& signature) {
    std::string jvm = signature;
    for (auto& c : jvm) if (c == '/') c = '.';
    if (!jvm.empty() && jvm[0] == '[') return javaSourceClassName(jvm);
    const std::string array = javaSourceClassName("[" + jvm);   // "I" -> "int[]"
    if (array.size() > 2 && array.compare(array.size() - 2, 2, "[]") == 0 && array[0] != '[') return array.substr(0, array.size() - 2);
    return jvm;
}

std::string javaSourceClassName(const std::string& jvmName) {
    size_t dims = 0;
    while (dims < jvmName.size() && jvmName[dims] == '[') ++dims;
    if (!dims) return jvmName;
    std::string base = jvmName.substr(dims);
    if (base.size() == 1) {
        switch (base[0]) {
            case 'Z': base = "boolean"; break;
            case 'B': base = "byte"; break;
            case 'C': base = "char"; break;
            case 'S': base = "short"; break;
            case 'I': base = "int"; break;
            case 'J': base = "long"; break;
            case 'F': base = "float"; break;
            case 'D': base = "double"; break;
            default: return jvmName;
        }
    } else if (base.size() > 2 && base.front() == 'L' && base.back() == ';') {
        base = base.substr(1, base.size() - 2);
    } else {
        return jvmName;
    }
    for (size_t i = 0; i < dims; ++i) base += "[]";
    return base;
}

std::vector<JavaClassCount> parseJavaClassHistogram(const std::string& text) {
    std::vector<JavaClassCount> rows;
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        // "   1:         12345         678900  com.game.Player (module)"
        std::istringstream fields(line);
        std::string rank, name;
        unsigned long long instances = 0, bytes = 0;
        if (!(fields >> rank) || rank.size() < 2 || rank.back() != ':') continue;
        bool digits = true;
        for (size_t i = 0; i + 1 < rank.size(); ++i) digits = digits && std::isdigit(static_cast<unsigned char>(rank[i]));
        if (!digits || !(fields >> instances >> bytes >> name)) continue;
        rows.push_back({javaSourceClassName(name), instances, bytes});
        if (rows.size() >= 200000) break;
    }
    return rows;
}

} // namespace ce::os

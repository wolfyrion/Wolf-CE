#include "analysis/coreclr_dac.hpp"
#include "analysis/mono_dissector.hpp"   // findCompanionLibrary

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <vector>

extern char** environ;

namespace ce {

namespace {

constexpr size_t kMaxReply = size_t(256) << 20;

bool writeAll(int fd, const void* data, size_t size) {
    auto* p = static_cast<const char*>(data);
    while (size) {
        const ssize_t n = ::send(fd, p, size, MSG_NOSIGNAL);   // no SIGPIPE when the helper is gone
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        size -= static_cast<size_t>(n);
    }
    return true;
}

// A path of the game as Wolf CE can open it (a game in a container sees its
// own root).
std::string hostPath(pid_t pid, const std::string& path) {
    std::error_code ec;
    if (std::filesystem::exists(path, ec)) return path;
    const std::string inside = "/proc/" + std::to_string(pid) + "/root" + path;
    return std::filesystem::exists(inside, ec) ? inside : path;
}

}  // namespace

DacHelperLine parseDacHelperLine(std::string_view line) {
    DacHelperLine out;
    if (line.starts_with("READ ")) {
        // "READ <hex address> <hex size>", nothing else.
        const std::string rest(line.substr(5));
        unsigned long long address = 0, size = 0;
        int used = 0;
        if (std::sscanf(rest.c_str(), "%llx %llx%n", &address, &size, &used) == 2 &&
            static_cast<size_t>(used) == rest.size() && size <= kDacHelperMaxRead) {
            out.kind = DacHelperLine::Kind::Read;
            out.address = address;
            out.size = size;
        }
        return out;
    }
    if (line.starts_with("OK ")) { out.kind = DacHelperLine::Kind::Ok; out.text = std::string(line.substr(3)); return out; }
    if (line.starts_with("ERR ")) { out.kind = DacHelperLine::Kind::Err; out.text = std::string(line.substr(4)); return out; }
    return out;
}

std::string coreClrRuntimePath(pid_t pid) {
    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    for (std::string line; std::getline(maps, line);) {
        const auto slash = line.find('/');
        if (slash == std::string::npos) continue;
        const std::string path = line.substr(slash);
        if (path.ends_with("/libcoreclr.so")) return path;
    }
    return {};
}

std::expected<std::unique_ptr<CoreClrDac>, std::string> CoreClrDac::start(ProcessHandle& proc) {
    const pid_t game = proc.pid();
    const std::string runtime = coreClrRuntimePath(game);
    if (runtime.empty()) return std::unexpected("no .NET runtime (libcoreclr.so) in this process: it is not a .NET game, or .NET has not loaded yet");
    const std::string dac = hostPath(game, runtime.substr(0, runtime.rfind('/')) + "/libmscordaccore.so");
    if (::access(dac.c_str(), R_OK) != 0)
        return std::unexpected("the game's .NET runtime has no libmscordaccore.so beside libcoreclr.so");
    const std::string helper = findCompanionLibrary("wolfce-dotnet-helper");
    if (helper.empty() || ::access(helper.c_str(), X_OK) != 0) return std::unexpected("wolfce-dotnet-helper is not installed");

    // One socket for both directions (stdin and stdout of the helper): a
    // write to a helper that ended fails instead of raising SIGPIPE.
    int sockets[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) != 0) return std::unexpected("socketpair failed");
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, sockets[1], 0);
    posix_spawn_file_actions_adddup2(&actions, sockets[1], 1);
    posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0);
    // A plain environment: no LD_PRELOAD or other loader settings reach it.
    std::vector<std::string> envText{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"};
    std::vector<char*> env;
    for (auto& e : envText) env.push_back(e.data());
    env.push_back(nullptr);
    std::vector<std::string> argText{helper, dac};
    std::vector<char*> argv;
    for (auto& a : argText) argv.push_back(a.data());
    argv.push_back(nullptr);
    pid_t pid = -1;
    const int spawned = posix_spawn(&pid, helper.c_str(), &actions, nullptr, argv.data(), env.data());
    posix_spawn_file_actions_destroy(&actions);
    ::close(sockets[1]);
    if (spawned != 0) { ::close(sockets[0]); return std::unexpected("cannot start wolfce-dotnet-helper"); }

    std::unique_ptr<CoreClrDac> self(new CoreClrDac);
    self->proc_ = &proc;
    self->gamePid_ = game;
    self->pid_ = pid;
    self->toHelper_ = sockets[0];
    self->fromHelper_ = sockets[0];
    // The game's modules (for GetImageBase), then its bitness.
    std::ostringstream init;
    std::map<std::string, uintptr_t> bases;
    std::ifstream maps("/proc/" + std::to_string(game) + "/maps");
    for (std::string line; std::getline(maps, line);) {
        const auto slash = line.find('/');
        if (slash == std::string::npos) continue;
        const uintptr_t start = std::strtoull(line.c_str(), nullptr, 16);
        const std::string path = line.substr(slash);
        if (path.find('\n') != std::string::npos) continue;
        auto [it, added] = bases.emplace(path, start);
        if (!added && start < it->second) it->second = start;
    }
    for (const auto& [path, base] : bases) init << "MODULE " << std::hex << base << ' ' << path << '\n';
    init << "BITS " << (proc.pointerWidth() == 4 ? "32" : "64") << "\nEND\n";
    const std::string text = init.str();
    if (!writeAll(self->toHelper_, text.data(), text.size())) return std::unexpected("wolfce-dotnet-helper ended at once");
    auto ready = self->reply(std::chrono::seconds(30));
    if (!ready) return std::unexpected(ready.error());
    return self;
}

CoreClrDac::~CoreClrDac() { stop(); }

void CoreClrDac::stop() {
    if (toHelper_ >= 0) { (void)::send(toHelper_, "quit\n", 5, MSG_NOSIGNAL); ::close(toHelper_); }
    toHelper_ = fromHelper_ = -1;
    if (pid_ > 0) {
        ::kill(pid_, SIGKILL);
        int status = 0;
        while (::waitpid(pid_, &status, 0) < 0 && errno == EINTR) {}
        pid_ = -1;
    }
}

// Reads lines from the helper, answering its READ requests from the game,
// until "OK ..." (the JSON text) or "ERR ...".
std::expected<std::string, std::string> CoreClrDac::reply(std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::vector<uint8_t> data;
    for (;;) {
        const auto newline = buffer_.find('\n');
        if (newline == std::string::npos) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
            if (left <= 0) { stop(); return std::unexpected("the .NET helper did not answer in time"); }
            pollfd ready{fromHelper_, POLLIN, 0};
            const int r = ::poll(&ready, 1, static_cast<int>(std::min<long long>(left, 1000)));
            if (r < 0 && errno == EINTR) continue;
            if (r == 0) continue;
            char chunk[65536];
            const ssize_t n = ::read(fromHelper_, chunk, sizeof chunk);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { stop(); return std::unexpected("the .NET helper ended (the game's .NET library failed)"); }
            buffer_.append(chunk, static_cast<size_t>(n));
            if (buffer_.size() > kMaxReply) { stop(); return std::unexpected("the .NET helper's answer is too large"); }
            continue;
        }
        std::string line = buffer_.substr(0, newline);
        buffer_.erase(0, newline + 1);
        const DacHelperLine parsed = parseDacHelperLine(line);
        if (parsed.kind == DacHelperLine::Kind::Read) {
            data.assign(parsed.size, 0);
            size_t got = 0;
            if (auto read = proc_->read(static_cast<uintptr_t>(parsed.address), data.data(), data.size())) got = *read;
            char header[32];
            const int length = std::snprintf(header, sizeof header, "%zx\n", got);
            if (!writeAll(toHelper_, header, static_cast<size_t>(length)) || (got && !writeAll(toHelper_, data.data(), got))) {
                stop();
                return std::unexpected("the .NET helper went away");
            }
            continue;
        }
        if (parsed.kind == DacHelperLine::Kind::Ok) return parsed.text;
        if (parsed.kind == DacHelperLine::Kind::Err) return std::unexpected(parsed.text.substr(0, 1000));
        stop();
        return std::unexpected("the .NET helper sent something unexpected");
    }
}

std::expected<json::Value, std::string> CoreClrDac::command(const std::string& line, std::chrono::milliseconds timeout) {
    if (pid_ <= 0) return std::unexpected("the .NET helper is not running");
    if (line.find('\n') != std::string::npos || line.size() > 256) return std::unexpected("bad command");
    const std::string text = line + "\n";
    if (!writeAll(toHelper_, text.data(), text.size())) { stop(); return std::unexpected("the .NET helper went away"); }
    auto answer = reply(timeout);
    if (!answer) return std::unexpected(answer.error());
    json::Value value;
    if (!json::parse(*answer, value)) return std::unexpected("the .NET helper's answer is not JSON");
    return value;
}

namespace {
uint64_t jsonNumber(const json::Value* v) {
    return v && v->isNumber() ? std::strtoull(v->stringValue.c_str(), nullptr, 10) : 0;
}
} // namespace

std::optional<DotNetType> dotNetTypeFromJson(const json::Value& type) {
    if (!type.isObject()) return std::nullopt;
    DotNetType out;
    out.name = type.getString("name").value_or("");
    out.baseSize = jsonNumber(type.get("baseSize"));
    const json::Value* fields = type.get("fields");
    if (!fields || !fields->isArray()) return std::nullopt;
    for (const auto& f : fields->arrayValue) {
        if (!f.isObject() || f.getBool("static").value_or(false) || f.getBool("threadStatic").value_or(false)) continue;
        const uint64_t offset = jsonNumber(f.get("offset"));
        if (offset > (1u << 20)) continue;   // the helper is untrusted
        out.fields.push_back({f.getString("name").value_or(""), static_cast<size_t>(offset),
                              static_cast<uint8_t>(jsonNumber(f.get("type")) & 0xff)});
    }
    return out;
}

std::expected<DotNetType, std::string> dotNetTypeOf(CoreClrDac& dac, uintptr_t object) {
    char command[48];
    std::snprintf(command, sizeof command, "object %llx", static_cast<unsigned long long>(object));
    auto reply = dac.command(command);
    if (!reply) return std::unexpected(reply.error());
    auto type = dotNetTypeFromJson(*reply);
    if (!type) return std::unexpected("the helper's answer has no type");
    return *type;
}

std::expected<DotNetType, std::string> dotNetTypeNamed(CoreClrDac& dac, const std::string& name) {
    auto modules = dac.command("modules");
    if (!modules) return std::unexpected(modules.error());
    if (!modules->isArray()) return std::unexpected("the helper's answer has no modules");
    // An exact full name wins; a bare name counts when only one type has it.
    std::vector<std::pair<uint64_t, uint64_t>> bare;
    bool exact = false;
    for (const auto& module : modules->arrayValue) {
        if (exact) break;
        const uint64_t handle = jsonNumber(module.get("handle"));
        if (!handle) continue;
        char command[48];
        std::snprintf(command, sizeof command, "types %llx", static_cast<unsigned long long>(handle));
        auto types = dac.command(command);
        if (!types || !types->isArray()) continue;
        for (const auto& t : types->arrayValue) {
            const std::string full = t.getString("name").value_or("");
            const size_t dot = full.rfind('.');
            const std::string shortName = dot == std::string::npos ? full : full.substr(dot + 1);
            const uint64_t token = jsonNumber(t.get("token"));
            if (full == name) { bare.assign(1, {handle, token}); exact = true; break; }
            if (shortName == name) bare.emplace_back(handle, token);
        }
    }
    if (bare.empty()) return std::unexpected("no type named " + name);
    if (bare.size() > 1) return std::unexpected("more than one type is named " + name + ": give its namespace too");
    char command[64];
    std::snprintf(command, sizeof command, "fields %llx %llx", static_cast<unsigned long long>(bare.front().first),
                  static_cast<unsigned long long>(bare.front().second));
    auto reply = dac.command(command);
    if (!reply) return std::unexpected(reply.error());
    auto type = dotNetTypeFromJson(*reply);
    if (!type) return std::unexpected("the helper's answer has no type");
    return *type;
}

} // namespace ce

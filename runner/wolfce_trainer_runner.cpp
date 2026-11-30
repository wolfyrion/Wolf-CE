// The Wolf CE trainer runner: the one fixed program every program trainer
// starts with (core/trainer_data.hpp). It reads the trainer's data from the
// end of its own file, checks the author's signature when the system has
// OpenSSL, says what the trainer does and asks before it touches the game.
// The data is only interpreted: keep a value at an address or pointer path,
// or patch bytes found by a pattern (and put them back). Nothing in it runs.
//
// Usage: a trainer file [--launch <game command...>] [<pid>]
#include "core/trainer_data.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <linux/input.h>
#include <signal.h>
#include <string>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <vector>

using namespace ce;

namespace {

pid_t g_pid = 0;
int g_ptrSize = 8;
volatile sig_atomic_t g_running = 1;
void onSignal(int) { g_running = 0; }

// ── The signature, through the system's libcrypto when there is one ──
enum class Signed { No, Valid, Invalid, CannotCheck };

Signed checkSignature(const std::string& runner, const std::string& data, const TrainerFooter& footer, std::string& fingerprint) {
    if (!footer.isSigned()) return Signed::No;
    void* lib = nullptr;
    for (const char* name : {"libcrypto.so.4", "libcrypto.so.3", "libcrypto.so"})
        if ((lib = dlopen(name, RTLD_NOW | RTLD_LOCAL))) break;
    if (!lib) return Signed::CannotCheck;
    using NewPub = void* (*)(int, void*, const unsigned char*, size_t);
    using CtxNew = void* (*)();
    using CtxFree = void (*)(void*);
    using VerifyInit = int (*)(void*, void**, const void*, void*, void*);
    using Verify = int (*)(void*, const unsigned char*, size_t, const unsigned char*, size_t);
    using PkeyFree = void (*)(void*);
    using Digest = int (*)(const void*, size_t, unsigned char*, unsigned int*, const void*, void*);
    using Md = const void* (*)();
    auto newPub = reinterpret_cast<NewPub>(dlsym(lib, "EVP_PKEY_new_raw_public_key"));
    auto ctxNew = reinterpret_cast<CtxNew>(dlsym(lib, "EVP_MD_CTX_new"));
    auto ctxFree = reinterpret_cast<CtxFree>(dlsym(lib, "EVP_MD_CTX_free"));
    auto verifyInit = reinterpret_cast<VerifyInit>(dlsym(lib, "EVP_DigestVerifyInit"));
    auto verify = reinterpret_cast<Verify>(dlsym(lib, "EVP_DigestVerify"));
    auto pkeyFree = reinterpret_cast<PkeyFree>(dlsym(lib, "EVP_PKEY_free"));
    auto digest = reinterpret_cast<Digest>(dlsym(lib, "EVP_Digest"));
    auto sha256 = reinterpret_cast<Md>(dlsym(lib, "EVP_sha256"));
    if (!newPub || !ctxNew || !ctxFree || !verifyInit || !verify || !pkeyFree || !digest || !sha256) return Signed::CannotCheck;
    std::array<uint8_t, 32> hash{};
    unsigned int len = 0;
    if (digest(runner.data(), runner.size(), hash.data(), &len, sha256(), nullptr) != 1 || len != 32) return Signed::CannotCheck;
    // The key's short name, as Wolf CE writes it: the first 8 bytes of its SHA-256.
    std::array<uint8_t, 32> keyHash{};
    if (digest(footer.publicKey.data(), footer.publicKey.size(), keyHash.data(), &len, sha256(), nullptr) == 1) {
        char b[3];
        for (int i = 0; i < 8; ++i) {
            if (i && i % 2 == 0) fingerprint += ' ';
            std::snprintf(b, sizeof b, "%02X", keyHash[static_cast<size_t>(i)]);
            fingerprint += b;
        }
    }
    const auto message = trainerSignedMessage(hash, data);
    constexpr int kEd25519 = 1087;   // NID_ED25519
    void* key = newPub(kEd25519, nullptr, footer.publicKey.data(), footer.publicKey.size());
    void* ctx = ctxNew();
    int ok = 0;
    if (key && ctx && verifyInit(ctx, nullptr, nullptr, nullptr, key) == 1)
        ok = verify(ctx, footer.signature.data(), footer.signature.size(), message.data(), message.size());
    if (ctx) ctxFree(ctx);
    if (key) pkeyFree(key);
    return ok == 1 ? Signed::Valid : Signed::Invalid;
}

// ── The game's memory ──
bool readMem(uintptr_t addr, void* buf, size_t n) {
    iovec l{buf, n}, r{reinterpret_cast<void*>(addr), n};
    return process_vm_readv(g_pid, &l, 1, &r, 1, 0) == static_cast<ssize_t>(n);
}

// Data through process_vm_writev; code pages (not writable) through
// /proc/<pid>/mem, as a debugger writes them, with the same permission.
bool writeMem(uintptr_t addr, const void* buf, size_t n) {
    iovec l{const_cast<void*>(buf), n}, r{reinterpret_cast<void*>(addr), n};
    if (process_vm_writev(g_pid, &l, 1, &r, 1, 0) == static_cast<ssize_t>(n)) return true;
    const std::string path = "/proc/" + std::to_string(g_pid) + "/mem";
    const int fd = open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0) return false;
    const ssize_t done = pwrite(fd, buf, n, static_cast<off_t>(addr));
    close(fd);
    return done == static_cast<ssize_t>(n);
}

struct Mapping {
    uintptr_t start = 0, end = 0;
    bool readable = false, executable = false;
    std::string file;   // the file name, without its folder
};

std::vector<Mapping> mappings() {
    std::vector<Mapping> out;
    std::ifstream f("/proc/" + std::to_string(g_pid) + "/maps");
    for (std::string line; std::getline(f, line);) {
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        int at = 0;
        if (std::sscanf(line.c_str(), "%llx-%llx %7s %*s %*s %*s %n", &s, &e, perms, &at) < 3) continue;
        Mapping m;
        m.start = s;
        m.end = e;
        m.readable = perms[0] == 'r';
        m.executable = perms[2] == 'x';
        if (at > 0 && static_cast<size_t>(at) < line.size()) {
            const std::string path = line.substr(static_cast<size_t>(at));
            m.file = path.substr(path.find_last_of('/') + 1);
        }
        out.push_back(std::move(m));
    }
    return out;
}

uintptr_t moduleBase(const std::string& module) {
    uintptr_t best = 0;
    for (const auto& m : mappings())
        if (!m.file.empty() && strcasecmp(m.file.c_str(), module.c_str()) == 0 && (!best || m.start < best)) best = m.start;
    return best;
}

uintptr_t aobScan(const TrainerScan& scan) {
    const size_t n = scan.pattern.size();
    constexpr size_t kChunk = size_t(1) << 20;
    std::vector<uint8_t> buf(kChunk + n);
    for (const auto& m : mappings()) {
        if (!m.readable) continue;
        if (scan.module.empty() ? !m.executable : (m.file.empty() || strcasecmp(m.file.c_str(), scan.module.c_str()) != 0)) continue;
        for (uintptr_t chunk = m.start; chunk < m.end; chunk += kChunk) {
            const size_t want = std::min<uintptr_t>(kChunk + n - 1, m.end - chunk);
            if (want < n || !readMem(chunk, buf.data(), want)) break;
            for (size_t off = 0; off + n <= want && off < kChunk; ++off) {
                size_t i = 0;
                while (i < n && (buf[off + i] & scan.mask[i]) == (scan.pattern[i] & scan.mask[i])) ++i;
                if (i == n) return chunk + off;
            }
        }
    }
    return 0;
}

void detectPointerSize(const std::string& program) {
    g_ptrSize = 8;
    const uintptr_t base = moduleBase(program);
    unsigned char head[0x40];
    if (!base || !readMem(base, head, sizeof head)) return;
    if (head[0] == 'M' && head[1] == 'Z') {
        uint32_t pe = 0;
        unsigned char sig[6];
        std::memcpy(&pe, head + 0x3c, 4);
        if (pe < 0x1000 && readMem(base + pe, sig, sizeof sig) && sig[0] == 'P' && sig[1] == 'E')
            g_ptrSize = (sig[4] == 0x4c && sig[5] == 0x01) ? 4 : 8;   // IMAGE_FILE_MACHINE_I386
    } else if (head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F') {
        g_ptrSize = head[4] == 1 ? 4 : 8;
    }
}

uintptr_t resolve(const TrainerFreeze& f) {
    uintptr_t a = f.offset;
    if (!f.module.empty()) {
        const uintptr_t base = moduleBase(f.module);
        if (!base) return 0;
        a += base;
    }
    for (int64_t off : f.path) {
        uint64_t p = 0;
        if (!readMem(a, &p, static_cast<size_t>(g_ptrSize)) || !p) return 0;
        a = static_cast<uintptr_t>(p) + static_cast<uintptr_t>(off);
    }
    return a;
}

// The current value compared with the kept one: <0, 0 or >0.
int compareValue(const std::string& type, const uint8_t* now, const uint8_t* kept) {
    auto cmp = [](auto x, auto y) { return x < y ? -1 : x > y ? 1 : 0; };
    auto as = [](auto zero, const uint8_t* p) { decltype(zero) v; std::memcpy(&v, p, sizeof v); return v; };
    if (type == "u8") return cmp(now[0], kept[0]);
    if (type == "i16") return cmp(as(int16_t{}, now), as(int16_t{}, kept));
    if (type == "i32") return cmp(as(int32_t{}, now), as(int32_t{}, kept));
    if (type == "u32") return cmp(as(uint32_t{}, now), as(uint32_t{}, kept));
    if (type == "i64") return cmp(as(int64_t{}, now), as(int64_t{}, kept));
    if (type == "f32") return cmp(as(float{}, now), as(float{}, kept));
    if (type == "f64") return cmp(as(double{}, now), as(double{}, kept));
    return 0;
}

// ── Cheats ──
struct Cheat {
    TrainerDataCheat data;
    bool on = false;
    std::string status;
    std::vector<uintptr_t> at;                  // patch: where each write went
    std::vector<std::vector<uint8_t>> original; // patch: the game's bytes there
    char terminalKey = 0;                       // a cheat without a hotkey: 1 to 9
};

bool patchOn(Cheat& c) {
    const auto& p = *c.data.patch;
    std::vector<uintptr_t> found;
    for (const auto& s : p.scans) {
        const uintptr_t a = aobScan(s);
        if (!a) return false;
        found.push_back(a);
    }
    c.at.clear();
    c.original.clear();
    for (const auto& w : p.writes) {
        uintptr_t a = w.offset;
        if (w.scan >= 0) a += found[static_cast<size_t>(w.scan)];
        else if (!w.module.empty()) {
            const uintptr_t base = moduleBase(w.module);
            if (!base) return false;
            a += base;
        }
        std::vector<uint8_t> old(w.bytes.size());
        if (!readMem(a, old.data(), old.size())) return false;
        c.at.push_back(a);
        c.original.push_back(std::move(old));
    }
    for (size_t i = 0; i < p.writes.size(); ++i)
        if (!writeMem(c.at[i], p.writes[i].bytes.data(), p.writes[i].bytes.size())) {
            for (size_t k = i; k-- > 0;) writeMem(c.at[k], c.original[k].data(), c.original[k].size());
            return false;
        }
    return true;
}

void patchOff(Cheat& c) {
    for (size_t k = c.at.size(); k-- > 0;) writeMem(c.at[k], c.original[k].data(), c.original[k].size());
    c.at.clear();
    c.original.clear();
}

bool g_dirty = true;

void toggle(Cheat& c) {
    g_dirty = true;
    if (c.data.patch) {
        if (c.on) { patchOff(c); c.on = false; c.status.clear(); return; }
        if (g_pid <= 0) { c.status = " (the game is not running)"; return; }
        if (patchOn(c)) { c.on = true; c.status.clear(); }
        else c.status = " (its code was not found in this game version)";
        return;
    }
    c.on = !c.on;
    c.status.clear();
}

void freezeAll(std::vector<Cheat>& cheats) {
    for (auto& c : cheats) {
        if (!c.on || !c.data.freeze) continue;
        const auto& f = *c.data.freeze;
        const uintptr_t a = resolve(f);
        const std::string status = a ? "" : " (not found now)";
        if (status != c.status) { c.status = status; g_dirty = true; }
        if (!a) continue;
        if (f.direction) {
            std::vector<uint8_t> now(f.bytes.size());
            if (!readMem(a, now.data(), now.size())) continue;
            const int order = compareValue(f.compare, now.data(), f.bytes.data());
            if ((f.direction > 0 && order >= 0) || (f.direction < 0 && order <= 0)) continue;
        }
        writeMem(a, f.bytes.data(), f.bytes.size());
    }
}

// A process named `name`: its comm (cut to 15 characters by the kernel, so a
// Wine game's long .exe name matches on its first 15) or its argv[0]'s file
// name (a Windows path under Wine).
pid_t findProcess(const std::string& name) {
    DIR* dir = opendir("/proc");
    if (!dir) return 0;
    pid_t found = 0;
    while (dirent* ent = readdir(dir)) {
        char* end = nullptr;
        const long pid = std::strtol(ent->d_name, &end, 10);
        if (!end || *end || pid <= 0 || pid == getpid()) continue;
        std::string comm, cmd;
        { std::ifstream f(std::string("/proc/") + ent->d_name + "/comm"); std::getline(f, comm); }
        { std::ifstream f(std::string("/proc/") + ent->d_name + "/cmdline"); std::getline(f, cmd, '\0'); }
        const std::string base = cmd.substr(cmd.find_last_of("/\\") + 1);
        if (strcasecmp(base.c_str(), name.c_str()) == 0 || strcasecmp(comm.c_str(), name.c_str()) == 0 ||
            (name.size() > 15 && comm.size() == 15 && strncasecmp(comm.c_str(), name.c_str(), 15) == 0)) {
            found = static_cast<pid_t>(pid);
            break;
        }
    }
    closedir(dir);
    return found;
}

// Keyboards, for hotkeys while the game has focus (read access to /dev/input).
std::vector<int> openKeyboards() {
    std::vector<int> out;
    for (int i = 0; i < 64 && out.size() < 16; ++i) {
        const std::string path = "/dev/input/event" + std::to_string(i);
        const int fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;
        unsigned long bits[(KEY_MAX + 1) / (8 * sizeof(unsigned long)) + 1] = {0};
        constexpr size_t kBits = 8 * sizeof(unsigned long);
        if (ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(bits)), bits) >= 0 && ((bits[KEY_A / kBits] >> (KEY_A % kBits)) & 1)) out.push_back(fd);
        else close(fd);
    }
    return out;
}

// A hotkey the terminal can see: one character, Ctrl+X or Shift+X.
bool terminalKeyMatches(unsigned char c, const std::string& spec) {
    if (spec.size() == 1) return std::tolower(c) == std::tolower(static_cast<unsigned char>(spec[0]));
    if (spec.size() == 6 && spec.rfind("Ctrl+", 0) == 0) return c == (std::tolower(static_cast<unsigned char>(spec[5])) & 0x1f);
    if (spec.size() == 7 && spec.rfind("Shift+", 0) == 0) return c == std::toupper(static_cast<unsigned char>(spec[6]));
    return false;
}

void printScreen(const TrainerData& d, const std::vector<Cheat>& cheats, bool keyboards) {
    std::printf("\033[2J\033[H%s trainer\n", d.title.c_str());
    if (g_pid > 0) std::printf("Game: %s (pid %d)\n", d.programs.empty() ? "" : d.programs[0].c_str(), g_pid);
    else std::printf("Waiting for %s to start...\n", d.programs.empty() ? "the game" : d.programs[0].c_str());
    std::printf(keyboards ? "Hotkeys work while the game has focus.\n\n"
                          : "Hotkeys work in this window (for keys in the game, add yourself to the 'input' group).\n\n");
    for (const auto& c : cheats) {
        const std::string key = !c.data.hotkey.empty() ? c.data.hotkey : c.terminalKey ? std::string(1, c.terminalKey) : "-";
        std::printf("  [%c] %-12s %s%s\n", c.on ? 'x' : ' ', key.c_str(), c.data.name.c_str(), c.status.c_str());
    }
    std::printf("\nCtrl+C quits and switches every cheat off.\n");
    std::fflush(stdout);
    g_dirty = false;
}

} // namespace

int main(int argc, char** argv) {
    // The trainer's data, from the end of this program's own file.
    std::string self;
    {
        std::ifstream f("/proc/self/exe", std::ios::binary);
        self.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    }
    TrainerFooter footer;
    if (self.size() < kTrainerFooterSize ||
        !decodeFooter(reinterpret_cast<const uint8_t*>(self.data() + self.size() - kTrainerFooterSize), footer)) {
        std::printf("This is the Wolf CE trainer runner. Wolf CE puts a trainer's cheats after it when it exports\n"
                    "a program trainer; on its own it does nothing.\n");
        return 2;
    }
    // Compared with what is left, never summed: a crafted size near 2^64 must not wrap around.
    if (footer.runnerSize == 0 || footer.dataSize == 0 || footer.dataSize > kTrainerMaxData ||
        footer.dataSize > self.size() - kTrainerFooterSize ||
        footer.runnerSize != self.size() - kTrainerFooterSize - footer.dataSize) {
        std::fprintf(stderr, "This trainer is damaged or was changed: its parts do not add up.\n");
        return 3;
    }
    const std::string runner = self.substr(0, footer.runnerSize);
    const std::string text = self.substr(footer.runnerSize, footer.dataSize);
    TrainerData data;
    std::string error;
    if (!readTrainerData(text, data, error)) {
        std::fprintf(stderr, "This trainer's data is not valid: %s.\n", error.c_str());
        return 3;
    }
    std::string fingerprint;
    const Signed sig = checkSignature(runner, text, footer, fingerprint);
    std::printf("%s trainer, made with Wolf CE %s%s%s\n", data.title.c_str(), data.wolfce.empty() ? "(version not given)" : data.wolfce.c_str(),
                data.made.empty() ? "" : " on ", data.made.c_str());
    const TrainerSignature state = sig == Signed::Valid ? TrainerSignature::Valid : sig == Signed::Invalid ? TrainerSignature::Invalid
                                 : sig == Signed::CannotCheck ? TrainerSignature::CannotCheck : TrainerSignature::None;
    if (state == TrainerSignature::Invalid) {
        std::fprintf(stderr, "%s\n", trainerSignatureLine(state, fingerprint, data.author).c_str());
        return 4;
    }
    std::printf("%s\n", trainerSignatureLine(state, fingerprint, data.author).c_str());
    std::string programs;
    for (size_t i = 0; i < data.programs.size(); ++i) programs += (i ? ", " : "") + data.programs[i];
    std::printf("\nIt changes the memory of: %s\n", programs.empty() ? "(no program named)" : programs.c_str());
    for (const auto& line : describeTrainerCheats(data)) std::printf("  %s\n", line.c_str());
    if (data.programs.empty()) { std::fprintf(stderr, "It names no game program, so it cannot run.\n"); return 3; }

    const bool tty = isatty(0);
    if (!tty) {
        std::fprintf(stderr, "\nStart it from a terminal: it asks before it changes the game.\n");
        return 5;
    }
    std::printf("\nStart it and let it change %s? [y/N] ", programs.c_str());
    std::fflush(stdout);
    std::string answer;
    if (!std::getline(std::cin, answer) || (answer != "y" && answer != "Y" && answer != "yes")) {
        std::printf("Not started.\n");
        return 0;
    }

    pid_t fixedPid = 0, launched = 0;
    if (argc >= 3 && std::strcmp(argv[1], "--launch") == 0) {
        // The game as this trainer's child: allowed to change it under Yama ptrace_scope 1.
        launched = fork();
        if (launched == 0) { execvp(argv[2], argv + 2); _exit(127); }
    } else if (argc >= 2) {
        fixedPid = static_cast<pid_t>(std::atoi(argv[1]));
    }
    signal(SIGINT, onSignal);
    signal(SIGTERM, onSignal);
    termios oldt{}, newt{};
    tcgetattr(0, &oldt);
    newt = oldt;
    newt.c_lflag &= ~static_cast<tcflag_t>(ICANON | ECHO);
    tcsetattr(0, TCSANOW, &newt);

    std::vector<Cheat> cheats;
    char next = '1';
    for (auto& d : data.cheats) {
        Cheat c;
        c.data = d;
        if (d.hotkey.empty() && next <= '9') c.terminalKey = next++;
        cheats.push_back(std::move(c));
    }
    const std::vector<int> keyboards = openKeyboards();
    bool ctrl = false, shift = false, alt = false;
    while (g_running) {
        if (launched > 0 && waitpid(launched, nullptr, WNOHANG) == launched) {
            if (g_pid == launched) g_pid = -1;
            launched = 0;
        }
        if (g_pid != 0 && (g_pid < 0 || kill(g_pid, 0) != 0)) {
            g_pid = 0;
            for (auto& c : cheats) { c.on = false; c.status.clear(); c.at.clear(); c.original.clear(); }   // its patches went with it
            g_dirty = true;
            if (fixedPid) break;
        }
        if (g_pid == 0) {
            pid_t found = fixedPid;
            for (size_t k = 0; !found && k < data.programs.size(); ++k) found = findProcess(data.programs[k]);
            if (found > 0) { g_pid = found; detectPointerSize(data.programs[0]); g_dirty = true; }
        }
        if (g_dirty) printScreen(data, cheats, !keyboards.empty());
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(0, &fds);
        int top = 0;
        for (int fd : keyboards) { FD_SET(fd, &fds); top = std::max(top, fd); }
        timeval tv{0, 100000};
        const int ready = select(top + 1, &fds, nullptr, nullptr, &tv);
        if (ready < 0 && errno != EINTR) break;
        if (ready > 0 && FD_ISSET(0, &fds)) {
            unsigned char c = 0;
            const ssize_t got = read(0, &c, 1);
            if (got == 0) break;
            if (got > 0)
                for (auto& cheat : cheats) {
                    if (cheat.terminalKey && c == static_cast<unsigned char>(cheat.terminalKey)) toggle(cheat);
                    // A hotkey the keyboards report is not taken a second time here.
                    else if (!cheat.data.hotkey.empty() && (keyboards.empty() || !cheat.data.key) && terminalKeyMatches(c, cheat.data.hotkey)) toggle(cheat);
                }
        }
        for (int fd : keyboards) {
            if (ready <= 0 || !FD_ISSET(fd, &fds)) continue;
            input_event ev{};
            while (read(fd, &ev, sizeof ev) == static_cast<ssize_t>(sizeof ev)) {
                if (ev.type != EV_KEY) continue;
                if (ev.code == KEY_LEFTCTRL || ev.code == KEY_RIGHTCTRL) ctrl = ev.value != 0;
                else if (ev.code == KEY_LEFTSHIFT || ev.code == KEY_RIGHTSHIFT) shift = ev.value != 0;
                else if (ev.code == KEY_LEFTALT || ev.code == KEY_RIGHTALT) alt = ev.value != 0;
                else if (ev.value == 1)
                    for (auto& cheat : cheats)
                        if (cheat.data.key && cheat.data.key->code == ev.code && cheat.data.key->ctrl == ctrl &&
                            cheat.data.key->shift == shift && cheat.data.key->alt == alt)
                            toggle(cheat);
            }
        }
        if (g_pid > 0) freezeAll(cheats);
    }
    if (g_pid > 0)
        for (auto& c : cheats)
            if (c.on && c.data.patch) patchOff(c);
    tcsetattr(0, TCSANOW, &oldt);
    std::printf("\nTrainer ended; its changes to the game's code were put back.\n");
    return 0;
}

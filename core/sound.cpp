#include "core/sound.hpp"

#include "core/table_files.hpp"

#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace ce {

namespace {

// Runs `argv` detached: a double fork, so the player is re-parented to init
// and the intermediate child is reaped here (no zombies), with its output
// thrown away. Each alternative program is tried in turn.
void runDetached(const std::vector<std::vector<std::string>>& alternatives) {
    const pid_t pid = fork();
    if (pid == 0) {
        if (fork() != 0) _exit(0);
        const int devnull = ::open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, 1); dup2(devnull, 2); }
        for (const auto& args : alternatives) {
            std::vector<char*> argv;
            for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
            argv.push_back(nullptr);
            execvp(argv[0], argv.data());
        }
        _exit(127);
    }
    if (pid > 0) while (::waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
}

std::filesystem::path soundCache() {
    const char* cache = std::getenv("XDG_CACHE_HOME");
    const char* home = std::getenv("HOME");
    std::filesystem::path base = cache && *cache ? std::filesystem::path(cache)
                                 : home && *home ? std::filesystem::path(home) / ".cache"
                                                 : std::filesystem::temp_directory_path();
    return base / "WolfCE" / "sounds";
}

void put16(std::string& out, uint16_t v) { out += static_cast<char>(v & 0xFF); out += static_cast<char>(v >> 8); }
void put32(std::string& out, uint32_t v) { for (int i = 0; i < 4; ++i) out += static_cast<char>((v >> (8 * i)) & 0xFF); }

// A 16-bit mono WAV: a short rising (on) or falling (off) pair of tones.
std::string toneWav(bool activate) {
    constexpr int rate = 22050;
    const double first = activate ? 660.0 : 880.0, second = activate ? 880.0 : 523.0;
    std::vector<int16_t> samples;
    for (double frequency : {first, second}) {
        const int count = rate * 70 / 1000;
        for (int i = 0; i < count; ++i) {
            const double envelope = std::min(1.0, std::min(i, count - i) / 200.0);
            samples.push_back(static_cast<int16_t>(9000 * envelope * std::sin(2 * M_PI * frequency * i / rate)));
        }
    }
    std::string out = "RIFF";
    put32(out, static_cast<uint32_t>(36 + samples.size() * 2));
    out += "WAVEfmt ";
    put32(out, 16); put16(out, 1); put16(out, 1); put32(out, rate); put32(out, rate * 2); put16(out, 2); put16(out, 16);
    out += "data";
    put32(out, static_cast<uint32_t>(samples.size() * 2));
    for (int16_t s : samples) put16(out, static_cast<uint16_t>(s));
    return out;
}

bool writeFile(const std::filesystem::path& path, const std::string& data) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    const auto temporary = path.string() + ".tmp";
    {
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        if (!out.write(data.data(), static_cast<std::streamsize>(data.size()))) return false;
    }
    std::filesystem::rename(temporary, path, ec);
    return !ec;
}

std::string lower(std::string text) {
    for (auto& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}

} // namespace

void playSoundFile(const std::string& path) {
    if (path.empty()) return;
    runDetached({{"paplay", "--", path}, {"aplay", "-q", "--", path}});
}

void speakText(const std::string& text, bool english) {
    if (text.empty()) return;
    std::vector<std::string> args{"spd-say"};
    if (english) { args.push_back("-l"); args.push_back("en"); }
    args.push_back("--");
    args.push_back(text);
    runDetached({args, {"espeak-ng", text}, {"espeak", text}});
}

std::string builtinToneFile(bool activate) {
    const auto path = soundCache() / (activate ? "activate.wav" : "deactivate.wav");
    std::error_code ec;
    if (std::filesystem::exists(path, ec)) return path.string();
    return writeFile(path, toneWav(activate)) ? path.string() : std::string();
}

std::string hotkeySoundFile(const std::string& name, const std::string& rawSectionsXml) {
    if (name.empty()) return {};
    const auto files = tableFilesFromXml(rawSectionsXml);
    for (const auto& candidate : {name, name + ".wav", name + ".WAV"}) {
        auto it = files.find(candidate);
        if (it == files.end()) continue;
        auto data = decodeTableFile(it->second, 16u << 20);
        if (!data) return {};
        // By the content's hash, so two tables' "Activate" do not mix.
        const auto path = soundCache() / ("table-" + std::to_string(std::hash<std::string>{}(*data)) + ".wav");
        std::error_code ec;
        if (std::filesystem::exists(path, ec) || writeFile(path, *data)) return path.string();
        return {};
    }
    const std::string key = lower(name);
    if (key == "activate") return builtinToneFile(true);
    if (key == "deactivate") return builtinToneFile(false);
    return {};
}

void playHotkeySound(const std::string& name, bool speak, const std::string& rawSectionsXml) {
    if (name.empty()) return;
    if (speak) { speakText(name, true); return; }
    playSoundFile(hotkeySoundFile(name, rawSectionsXml));
}

} // namespace ce

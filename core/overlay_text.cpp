// The overlay text file: see overlay_text.hpp.
#include "core/overlay_text.hpp"

#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <unistd.h>

namespace ce {

std::string overlayTextPath() {
    if (const char* p = std::getenv("WOLFCE_OVERLAY_FILE"); p && *p) return p;
    if (const char* run = std::getenv("XDG_RUNTIME_DIR"); run && *run) return std::string(run) + "/wolfce-overlay.txt";
    return {};
}

static std::string ascii(const std::string& s, size_t max) {
    std::string out;
    for (size_t i = 0; i < s.size() && out.size() < max; ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c >= 0x80) {
            while (i + 1 < s.size() && (static_cast<unsigned char>(s[i + 1]) & 0xC0) == 0x80) ++i;
            out += '?';
        } else if (c >= 32 && c < 127) {
            out += static_cast<char>(c);
        } else if (c == '\t') {
            out += ' ';
        }
    }
    return out;
}

std::string composeOverlayText(const std::string& title, const std::vector<std::string>& activeCheats,
                               const std::string& message, size_t maxCheats,
                               const std::vector<std::pair<std::string, std::string>>& values,
                               const std::vector<OverlayHotkey>& hotkeys) {
    std::string text = title.empty() ? "Wolf CE" : "Wolf CE: " + ascii(title, 50);
    text += "\n";
    size_t shown = 0;
    for (const auto& cheat : activeCheats) {
        if (shown == maxCheats) break;
        text += "On: " + ascii(cheat, 56) + "\n";
        ++shown;
    }
    if (activeCheats.size() > shown) text += "+" + std::to_string(activeCheats.size() - shown) + " more\n";
    if (activeCheats.empty() && values.empty() && hotkeys.empty()) text += "No cheats on\n";
    for (size_t i = 0; i < values.size() && i < 6; ++i)
        text += ascii(values[i].first, 36) + ": " + ascii(values[i].second, 20) + "\n";
    for (size_t i = 0; i < hotkeys.size() && i < 12; ++i)
        text += std::string(hotkeys[i].on ? "+" : "-") + (hotkeys[i].key.empty() ? "" : "[" + ascii(hotkeys[i].key, 16) + "] ") +
                ascii(hotkeys[i].name, 40) + "\n";
    if (!message.empty()) text += ascii(message, 60) + "\n";
    return text;
}

bool writeOverlayText(const std::string& path, const std::string& text) {
    if (path.empty()) return false;
    if (text.empty()) return ::unlink(path.c_str()) == 0;
    const std::string tmp = path + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    size_t done = 0;
    while (done < text.size()) {
        const ssize_t n = ::write(fd, text.data() + done, text.size() - done);
        if (n <= 0) { ::close(fd); ::unlink(tmp.c_str()); return false; }
        done += static_cast<size_t>(n);
    }
    ::close(fd);
    return std::rename(tmp.c_str(), path.c_str()) == 0;
}

} // namespace ce

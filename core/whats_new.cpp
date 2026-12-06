#include "core/whats_new.hpp"

#include "core/app_update.hpp"

#include <cctype>

namespace ce {

namespace {
std::string_view trimmed(std::string_view text) {
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front()))) text.remove_prefix(1);
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.remove_suffix(1);
    return text;
}

// "v2.2.17: title (2026-12-06)" or "2.2.17 ..." after "## ".
bool parseHeading(std::string_view heading, ReleaseNotes& notes) {
    if (!heading.empty() && (heading[0] == 'v' || heading[0] == 'V')) heading.remove_prefix(1);
    size_t end = 0;
    int dots = 0;
    while (end < heading.size() && (std::isdigit(static_cast<unsigned char>(heading[end])) || heading[end] == '.')) {
        if (heading[end] == '.') ++dots;
        ++end;
    }
    if (dots < 1 || end == 0 || !std::isdigit(static_cast<unsigned char>(heading[0])) || heading[end - 1] == '.') return false;
    notes.version = std::string(heading.substr(0, end));
    std::string_view rest = heading.substr(end);
    if (!rest.empty() && rest.front() == ':') rest.remove_prefix(1);
    rest = trimmed(rest);
    // A date in brackets at the end: "(2026-12-06)".
    if (rest.size() >= 12 && rest.back() == ')') {
        const size_t open = rest.rfind('(');
        const std::string_view inside = open == std::string_view::npos ? std::string_view{} : rest.substr(open + 1, rest.size() - open - 2);
        if (inside.size() == 10 && inside[4] == '-' && inside[7] == '-') {
            notes.date = std::string(inside);
            rest = trimmed(rest.substr(0, open));
        }
    }
    notes.title = std::string(rest);
    return true;
}
} // namespace

std::vector<ReleaseNotes> changelogReleases(std::string_view changelog) {
    std::vector<ReleaseNotes> releases;
    ReleaseNotes* current = nullptr;
    bool inFence = false;
    size_t at = 0;
    while (at < changelog.size()) {
        size_t end = changelog.find('\n', at);
        if (end == std::string_view::npos) end = changelog.size();
        const std::string_view line = changelog.substr(at, end - at);
        at = end + 1;
        if (line.rfind("```", 0) == 0) inFence = !inFence;
        if (!inFence && line.rfind("## ", 0) == 0) {
            ReleaseNotes notes;
            if (parseHeading(trimmed(line.substr(3)), notes)) {
                releases.push_back(std::move(notes));
                current = &releases.back();
            } else {
                current = nullptr;   // "Unreleased", or a heading of another kind
            }
            continue;
        }
        if (!inFence && line.rfind("# ", 0) == 0) { current = nullptr; continue; }
        if (current) {
            current->text.append(line);
            current->text.push_back('\n');
        }
    }
    for (auto& notes : releases) notes.text = std::string(trimmed(notes.text));
    return releases;
}

std::vector<ReleaseNotes> releaseNotesSince(std::string_view changelog, std::string_view lastSeen, std::string_view current, size_t most) {
    std::vector<ReleaseNotes> picked;
    for (auto& notes : changelogReleases(changelog)) {
        if (compareVersions(notes.version, current) > 0) continue;
        if (lastSeen.empty() ? compareVersions(notes.version, current) != 0 : compareVersions(notes.version, lastSeen) <= 0) continue;
        if (picked.size() >= most) break;
        picked.push_back(std::move(notes));
    }
    return picked;
}

} // namespace ce

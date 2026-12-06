#include "core/app_update.hpp"

#include "core/json.hpp"
#include "core/signing.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <system_error>

#include <sys/stat.h>
#include <unistd.h>

namespace ce {

namespace {
std::string lowered(std::string_view text) {
    std::string out(text);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

// One line of printable text, at most `most` bytes.
std::string oneLine(std::string_view text, size_t most) {
    std::string out;
    for (const unsigned char c : text) {
        if (out.size() >= most) break;
        if (c >= 0x20 && c != 0x7f) out.push_back(static_cast<char>(c));
    }
    return out;
}

bool endsWith(std::string_view text, std::string_view tail) {
    return text.size() >= tail.size() && text.substr(text.size() - tail.size()) == tail;
}

// A file name as a release has them: letters, digits, dots, dashes, underscores, plus.
bool plainFileName(std::string_view name) {
    if (name.empty() || name.size() > 200 || name.front() == '.') return false;
    return std::all_of(name.begin(), name.end(), [](unsigned char c) { return std::isalnum(c) || c == '.' || c == '-' || c == '_' || c == '+'; });
}

struct UrlParts { std::string scheme, host; bool plain = false; };
// scheme://host/path with no user, password or port.
UrlParts splitUrl(std::string_view url) {
    UrlParts parts;
    const size_t colon = url.find("://");
    if (colon == std::string_view::npos || url.size() > 2048) return parts;
    parts.scheme = lowered(url.substr(0, colon));
    std::string_view rest = url.substr(colon + 3);
    const size_t slash = rest.find_first_of("/?#");
    const std::string_view authority = rest.substr(0, slash);
    if (authority.empty() || authority.find('@') != std::string_view::npos || authority.find(':') != std::string_view::npos) return parts;
    if (!std::all_of(authority.begin(), authority.end(), [](unsigned char c) { return std::isalnum(c) || c == '.' || c == '-'; })) return parts;
    if (std::any_of(url.begin(), url.end(), [](unsigned char c) { return c <= 0x20 || c == 0x7f || c == '\\'; })) return parts;
    parts.host = lowered(authority);
    parts.plain = true;
    return parts;
}
} // namespace

std::string latestReleaseUrl(std::string_view repository) {
    return "https://api.github.com/repos/" + std::string(repository) + "/releases/latest";
}

std::expected<ReleaseInfo, std::string> parseReleaseInfo(std::string_view text) {
    if (text.size() > kMaxReleaseJson) return std::unexpected("the release description is larger than 2 MiB");
    json::Value root;
    if (!json::parse(std::string(text), root) || !root.isObject()) return std::unexpected("not a release description");
    ReleaseInfo info;
    info.tag = oneLine(root.getString("tag_name").value_or(""), 64);
    if (info.tag.empty()) {
        // GitHub answers a missing release or a missing permission with a message.
        const std::string message = oneLine(root.getString("message").value_or(""), 200);
        return std::unexpected(message.empty() ? std::string("the release has no version") : "GitHub says: " + message);
    }
    info.version = info.tag[0] == 'v' || info.tag[0] == 'V' ? info.tag.substr(1) : info.tag;
    if (info.version.empty() || !std::isdigit(static_cast<unsigned char>(info.version[0])) ||
        !std::all_of(info.version.begin(), info.version.end(), [](unsigned char c) { return std::isalnum(c) || c == '.' || c == '-' || c == '+'; }))
        return std::unexpected("the release's version is not a number: " + info.tag);
    if (root.getBool("draft").value_or(false) || root.getBool("prerelease").value_or(false))
        return std::unexpected("the latest release is a draft or a test release");
    info.title = oneLine(root.getString("name").value_or(""), 200);
    info.notes = root.getString("body").value_or("");
    if (info.notes.size() > kMaxReleaseNotes) info.notes.resize(kMaxReleaseNotes);
    info.page = oneLine(root.getString("html_url").value_or(""), 400);
    if (!updateUrlAllowed(info.page)) info.page.clear();
    info.published = oneLine(root.getString("published_at").value_or(""), 10);   // the day of "2026-11-30T05:38:00Z"
    if (const json::Value* assets = root.get("assets"); assets && assets->isArray())
        for (const json::Value& entry : assets->arrayValue) {
            if (info.assets.size() >= kMaxReleaseAssets) break;
            if (!entry.isObject()) continue;
            ReleaseAsset asset;
            asset.name = entry.getString("name").value_or("");
            asset.url = entry.getString("browser_download_url").value_or("");
            asset.apiUrl = entry.getString("url").value_or("");
            const int64_t size = entry.getInt("size").value_or(0);
            if (!plainFileName(asset.name) || size <= 0 || static_cast<uint64_t>(size) > kMaxUpdateBytes) continue;
            if (!updateUrlAllowed(asset.url)) asset.url.clear();
            if (!updateUrlAllowed(asset.apiUrl)) asset.apiUrl.clear();
            if (asset.url.empty() && asset.apiUrl.empty()) continue;
            asset.size = static_cast<uint64_t>(size);
            info.assets.push_back(std::move(asset));
        }
    return info;
}

int compareVersions(std::string_view a, std::string_view b) {
    auto parts = [](std::string_view text) {
        std::array<uint64_t, 4> out{};
        if (!text.empty() && (text[0] == 'v' || text[0] == 'V')) text.remove_prefix(1);
        size_t at = 0;
        for (size_t part = 0; part < out.size() && at < text.size(); ++part) {
            if (!std::isdigit(static_cast<unsigned char>(text[at]))) break;
            uint64_t value = 0;
            while (at < text.size() && std::isdigit(static_cast<unsigned char>(text[at]))) {
                if (value < 1'000'000'000) value = value * 10 + static_cast<uint64_t>(text[at] - '0');
                ++at;
            }
            out[part] = value;
            if (at >= text.size() || text[at] != '.') break;
            ++at;
        }
        return out;
    };
    const auto left = parts(a), right = parts(b);
    for (size_t i = 0; i < left.size(); ++i)
        if (left[i] != right[i]) return left[i] < right[i] ? -1 : 1;
    return 0;
}

bool updateUrlAllowed(std::string_view url) {
    const UrlParts parts = splitUrl(url);
    if (!parts.plain || parts.scheme != "https") return false;
    return parts.host == "github.com" || parts.host == "api.github.com" || parts.host == "githubusercontent.com" ||
           endsWith(parts.host, ".githubusercontent.com");
}

bool updateTokenAllowed(std::string_view url) {
    const UrlParts parts = splitUrl(url);
    return parts.plain && parts.scheme == "https" && parts.host == "api.github.com";
}

UpdateSchedule updateScheduleFrom(std::string_view text, bool oldAtStart) {
    if (text == "off") return UpdateSchedule::Off;
    if (text == "start") return UpdateSchedule::AtStart;
    if (text == "hourly") return UpdateSchedule::Hourly;
    return oldAtStart ? UpdateSchedule::AtStart : UpdateSchedule::Off;
}

std::string updateScheduleName(UpdateSchedule schedule) {
    switch (schedule) {
        case UpdateSchedule::Off: return "off";
        case UpdateSchedule::AtStart: return "start";
        case UpdateSchedule::Hourly: return "hourly";
    }
    return "start";
}

bool updateCheckDue(UpdateSchedule schedule, bool atStart, long long secondsSinceLast) {
    if (schedule == UpdateSchedule::Off) return false;
    if (!atStart && schedule != UpdateSchedule::Hourly) return false;
    if (secondsSinceLast < 0) return true;
    // The timer fires every hour; a minute's slack keeps a tick from missing its hour.
    return secondsSinceLast >= (atStart ? 10 * 60 : 59 * 60);
}

InstallKind installKindOf(const InstallFacts& facts) {
    if (!facts.appImage.empty()) return InstallKind::AppImage;
    if (facts.portableReadme) return InstallKind::Portable;
    // A package's program is under /usr; a build installed with cmake --install is not.
    if (facts.program.rfind("/usr/", 0) == 0 && facts.program.rfind("/usr/local/", 0) != 0) {
        if (facts.dpkgOwns) return InstallKind::Deb;
        if (facts.pacmanOwns) return InstallKind::ArchPackage;
    }
    return InstallKind::Local;
}

std::string versionOfPackageEntry(std::string_view entry, std::string_view package) {
    if (entry.size() <= package.size() + 1 || entry.substr(0, package.size()) != package || entry[package.size()] != '-') return {};
    std::string_view rest = entry.substr(package.size() + 1);
    const size_t release = rest.rfind('-');
    if (release == std::string_view::npos || release == 0) return {};
    rest = rest.substr(0, release);
    // An epoch ("1:2.2.16") is not part of the version Wolf CE knows.
    if (const size_t colon = rest.find(':'); colon != std::string_view::npos) rest = rest.substr(colon + 1);
    if (rest.empty() || !std::isdigit(static_cast<unsigned char>(rest[0]))) return {};
    return std::string(rest);
}

std::string dpkgVersionOf(std::string_view status, std::string_view package) {
    bool inPackage = false;
    size_t at = 0;
    while (at < status.size()) {
        size_t end = status.find('\n', at);
        if (end == std::string_view::npos) end = status.size();
        const std::string_view line = status.substr(at, end - at);
        at = end + 1;
        if (line.empty()) { inPackage = false; continue; }
        if (line.rfind("Package: ", 0) == 0) inPackage = line.substr(9) == package;
        else if (inPackage && line.rfind("Version: ", 0) == 0) {
            std::string_view version = line.substr(9);
            if (const size_t colon = version.find(':'); colon != std::string_view::npos) version = version.substr(colon + 1);
            if (const size_t debian = version.rfind('-'); debian != std::string_view::npos) version = version.substr(0, debian);
            return std::string(version);
        }
    }
    return {};
}

std::string shadowedPackageNote(const InstallFacts& facts, std::string_view running) {
    const bool packaged = facts.program.rfind("/usr/", 0) == 0 && facts.program.rfind("/usr/local/", 0) != 0;
    // This copy is the package's, and another one comes first in PATH: the
    // command `wolfce` (and the menu entry installed with it) start that one.
    if (packaged && !facts.firstInPath.empty() && facts.firstInPath.rfind("/usr/", 0) != 0)
        return "Another Wolf CE (" + facts.firstInPath + ") comes before this one in PATH, so the command wolfce, and the menu entry "
               "installed with it, start that copy instead of this " + std::string(running) +
               ". Remove it to use this one: for a copy installed from source, run `xargs rm -v < build/install_manifest.txt` "
               "in the folder it was built in (docs/INSTALL.md).";
    if (facts.packageVersion.empty() || !(facts.pacmanOwns || facts.aurOwns || facts.dpkgOwns)) return {};
    const InstallKind kind = installKindOf(facts);
    if (kind == InstallKind::Deb || kind == InstallKind::ArchPackage) return {};
    // The AUR package's program is under /usr too, and is then this copy.
    if (packaged) return {};
    if (compareVersions(facts.packageVersion, running) <= 0) return {};
    std::string note = "Wolf CE " + facts.packageVersion + " is installed by the system's package manager (/usr/bin/wolfce), but this older copy (" +
                       std::string(running) + ", " + facts.program + ") started instead.";
    if (kind == InstallKind::Local)
        note += " It was installed from source and comes first in PATH and in the menu. Remove it to use the package: "
                "run `xargs rm -v < build/install_manifest.txt` in the folder it was built in (docs/INSTALL.md).";
    else
        note += " Remove this copy to use the package.";
    return note;
}

InstallFacts installFacts() {
    namespace fs = std::filesystem;
    InstallFacts facts;
    std::error_code ec;
    facts.program = fs::read_symlink("/proc/self/exe", ec).string();
    if (const char* image = std::getenv("APPIMAGE"); image && *image == '/' && fs::is_regular_file(image, ec)) facts.appImage = image;
    facts.dpkgOwns = fs::is_regular_file("/var/lib/dpkg/info/wolfce.list", ec);
    if (fs::is_directory("/var/lib/pacman/local", ec))
        for (const auto& entry : fs::directory_iterator("/var/lib/pacman/local", ec)) {
            const std::string name = entry.path().filename().string();
            // "wolf-ce-2.2.0-1": the package's name, then its version.
            if (name.rfind("wolf-ce-", 0) == 0 && name.size() > 8 && std::isdigit(static_cast<unsigned char>(name[8]))) {
                facts.pacmanOwns = true;
                facts.packageVersion = versionOfPackageEntry(name, "wolf-ce");
                break;
            }
            // "wolf-ce-bin-2.2.2-1": the AUR package, which the AUR updates, not Wolf CE.
            if (name.rfind("wolf-ce-bin-", 0) == 0 && name.size() > 12 && std::isdigit(static_cast<unsigned char>(name[12]))) {
                facts.aurOwns = true;
                facts.packageVersion = versionOfPackageEntry(name, "wolf-ce-bin");
            }
        }
    // The first wolfce in PATH, when it is another file than this program.
    if (const char* path = std::getenv("PATH")) {
        std::string_view rest = path;
        while (!rest.empty()) {
            const size_t colon = rest.find(':');
            const std::string_view folder = rest.substr(0, colon);
            rest = colon == std::string_view::npos ? std::string_view{} : rest.substr(colon + 1);
            if (folder.empty() || folder[0] != '/') continue;
            const fs::path candidate = fs::path(folder) / "wolfce";
            if (!fs::is_regular_file(candidate, ec) || access(candidate.c_str(), X_OK) != 0) continue;
            const fs::path real = fs::canonical(candidate, ec);
            if (!ec && real != fs::path(facts.program)) facts.firstInPath = real.string();
            break;
        }
    }
    if (facts.dpkgOwns) {
        std::ifstream status("/var/lib/dpkg/status");
        std::string text;
        // The status file lists every package; a few MiB at most.
        if (status) text.assign(std::istreambuf_iterator<char>(status), {});
        facts.packageVersion = dpkgVersionOf(text, "wolfce");
    }
    // The portable folder: <folder>/usr/bin/wolfce with the build's README.txt at its top.
    const fs::path top = fs::path(facts.program).parent_path().parent_path().parent_path();
    if (!top.empty()) {
        std::ifstream readme(top / "README.txt");
        std::string first;
        if (readme && std::getline(readme, first)) facts.portableReadme = first.find("portable build") != std::string::npos;
    }
    return facts;
}

std::string installKindText(InstallKind kind) {
    switch (kind) {
        case InstallKind::AppImage: return "the AppImage";
        case InstallKind::Portable: return "the portable folder";
        case InstallKind::Deb: return "the .deb package";
        case InstallKind::ArchPackage: return "the Arch Linux package";
        case InstallKind::Local: return "a build from source";
    }
    return "";
}

bool fileOfVersion(std::string_view name, std::string_view version) {
    if (version.empty()) return false;
    for (size_t at = name.find(version); at != std::string_view::npos; at = name.find(version, at + 1)) {
        const size_t end = at + version.size();
        const bool before = at > 0 && (name[at - 1] == '-' || name[at - 1] == '_');
        const bool after = end < name.size() && (name[end] == '-' || name[end] == '_');
        if (before && after) return true;
    }
    return false;
}

std::optional<UpdateFiles> updateFilesFor(const ReleaseInfo& release, InstallKind kind) {
    std::string_view tail;
    switch (kind) {
        case InstallKind::AppImage: tail = "-x86_64.AppImage"; break;
        case InstallKind::Portable: tail = "-x86_64-portable.tar.gz"; break;
        case InstallKind::Deb: tail = "_amd64.deb"; break;
        case InstallKind::ArchPackage: tail = "-x86_64.pkg.tar.zst"; break;
        case InstallKind::Local: return std::nullopt;
    }
    for (const auto& asset : release.assets) {
        if (!endsWith(asset.name, tail)) continue;
        // The file must be this version's by its name: a signature binds the
        // checksum to a file name, and the name to a version only here. An
        // older signed package under a newer tag is not an update.
        if (!fileOfVersion(asset.name, release.version)) continue;
        for (const auto& other : release.assets)
            if (other.name == asset.name + ".sha256" && other.size <= 4096) {
                UpdateFiles files{asset, other, std::nullopt};
                for (const auto& third : release.assets)
                    if (third.name == other.name + ".sig" && third.size <= 1024) files.signature = third;
                return files;
            }
    }
    return std::nullopt;
}

namespace {
std::string_view trimmed(std::string_view text) {
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front()))) text.remove_prefix(1);
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.remove_suffix(1);
    return text;
}
} // namespace

std::optional<ReleaseKey> parseReleaseKey(std::string_view text) {
    text = trimmed(text);
    if (text.size() != 64) return std::nullopt;
    return sign::fromHex<32>(lowered(std::string(text)));
}

std::optional<std::vector<ReleaseKey>> parseReleaseKeys(std::string_view text) {
    std::vector<ReleaseKey> keys;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string_view::npos) end = text.size();
        std::string_view line = trimmed(text.substr(pos, end - pos));
        pos = end + 1;
        if (line.empty() || line.front() == '#') continue;
        size_t at = 0;
        while (at < line.size()) {
            while (at < line.size() && (line[at] == ',' || std::isspace(static_cast<unsigned char>(line[at])))) ++at;
            size_t stop = at;
            while (stop < line.size() && line[stop] != ',' && !std::isspace(static_cast<unsigned char>(line[stop]))) ++stop;
            if (stop == at) break;
            const auto key = parseReleaseKey(line.substr(at, stop - at));
            if (!key || keys.size() >= 16) return std::nullopt;
            if (std::find(keys.begin(), keys.end(), *key) == keys.end()) keys.push_back(*key);
            at = stop;
        }
    }
    if (keys.empty()) return std::nullopt;
    return keys;
}

std::expected<std::vector<ReleaseKey>, std::string> releaseKeysFrom(const char* defined) {
    if (!defined) return std::vector<ReleaseKey>{};
    auto keys = parseReleaseKeys(defined);
    if (!keys) return std::unexpected("this build's release keys cannot be read (at most 16 keys of 64 hex digits)");
    return *keys;
}

std::expected<std::vector<ReleaseKey>, std::string> releaseKeys() {
#ifdef WOLFCE_RELEASE_KEY
    return releaseKeysFrom(WOLFCE_RELEASE_KEY);
#else
    return releaseKeysFrom(nullptr);
#endif
}

std::optional<ReleaseSignature> parseSignatureFile(std::string_view text) {
    text = trimmed(text);
    if (text.size() != 128) return std::nullopt;
    return sign::fromHex<64>(lowered(std::string(text)));
}

std::vector<uint8_t> releaseSignedBytes(std::string_view checksumFile) {
    static constexpr std::string_view kHead = "wolfce-release 1\n";
    std::vector<uint8_t> bytes(kHead.begin(), kHead.end());
    bytes.insert(bytes.end(), checksumFile.begin(), checksumFile.end());
    return bytes;
}

bool checksumSigned(const ReleaseKey& key, std::string_view checksumFile, std::string_view signatureFile) {
    const auto signature = parseSignatureFile(signatureFile);
    return signature && sign::verify(key, releaseSignedBytes(checksumFile), *signature);
}

bool checksumSignedByAny(const std::vector<ReleaseKey>& keys, std::string_view checksumFile, std::string_view signatureFile) {
    return std::any_of(keys.begin(), keys.end(), [&](const ReleaseKey& key) { return checksumSigned(key, checksumFile, signatureFile); });
}

bool checksumNames(std::string_view checksumFile, std::string_view name) {
    std::string_view line = trimmed(checksumFile);
    if (const size_t end = line.find('\n'); end != std::string_view::npos) return false;   // one file, one line
    if (line.size() < 64 + 2 + name.size() || name.empty()) return false;
    line.remove_prefix(64);
    if (line.front() != ' ') return false;
    line.remove_prefix(1);
    if (line.front() == ' ' || line.front() == '*') line.remove_prefix(1);   // sha256sum's text and binary marks
    return line == name;
}

std::optional<std::string> signChecksum(const std::array<uint8_t, 32>& secret, std::string_view checksumFile) {
    const auto signature = sign::sign(secret, releaseSignedBytes(checksumFile));
    if (!signature) return std::nullopt;
    return sign::toHex(*signature) + "\n";
}

std::optional<std::array<uint8_t, 32>> parseSha256File(std::string_view text) {
    size_t start = 0;
    while (start < text.size() && std::isspace(static_cast<unsigned char>(text[start]))) ++start;
    if (text.size() - start < 64) return std::nullopt;
    const std::string digits(text.substr(start, 64));
    if (text.size() - start > 64 && std::isxdigit(static_cast<unsigned char>(text[start + 64]))) return std::nullopt;   // a longer number
    return sign::fromHex<32>(lowered(digits));
}

bool sha256Matches(const uint8_t* data, size_t size, const std::array<uint8_t, 32>& expected) {
    const auto digest = sign::sha256(data, size);
    return digest && std::equal(digest->begin(), digest->end(), expected.begin());
}

bool fileSha256Matches(const std::string& path, const std::array<uint8_t, 32>& expected) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) return false;
    const std::streamoff size = file.tellg();
    if (size <= 0 || static_cast<uint64_t>(size) > kMaxUpdateBytes) return false;
    std::vector<uint8_t> bytes(static_cast<size_t>(size));
    file.seekg(0);
    file.read(reinterpret_cast<char*>(bytes.data()), size);
    return file.gcount() == size && sha256Matches(bytes.data(), bytes.size(), expected);
}

std::string packageInstallScript(const std::string& install) {
    // Root copies the file into a folder only root can write (mktemp -d: 0700,
    // owned by root), checks that copy and installs it. The values arrive as
    // positional arguments, never inside the script text. sha256sum's output
    // goes nowhere instead of --status, which busybox's sha256sum lacks.
    return "set -eu\n"
           "dir=$(mktemp -d)\n"
           "trap 'rm -rf \"$dir\"' EXIT\n"
           "cp -- \"$1\" \"$dir/$3\"\n"
           "printf '%s  %s\\n' \"$2\" \"$dir/$3\" | sha256sum -c >/dev/null 2>&1 || { echo 'the file changed after Wolf CE checked it: not installed' >&2; exit 3; }\n" +
           install + " \"$dir/$3\"\n";
}

UpdatePlan updatePlanFor(InstallKind kind, const InstallFacts& facts, const std::string& downloaded, const std::string& pkexec,
                         const std::string& sha256) {
    UpdatePlan plan;
    switch (kind) {
        case InstallKind::AppImage:
            plan.step = UpdatePlan::Step::ReplaceFile;
            plan.target = facts.appImage;
            plan.restart = true;
            plan.explain = "The new AppImage takes the place of " + facts.appImage + ". Wolf CE then starts again.";
            break;
        case InstallKind::Portable: {
            namespace fs = std::filesystem;
            plan.step = UpdatePlan::Step::ReplaceFolder;
            plan.target = fs::path(facts.program).parent_path().parent_path().parent_path().string();
            plan.restart = true;
            plan.explain = "The new version is unpacked beside " + plan.target + " and takes its place; the old folder is kept as " +
                           fs::path(plan.target).filename().string() + ".old. Wolf CE then starts again.";
            break;
        }
        case InstallKind::Deb:
        case InstallKind::ArchPackage: {
            const std::vector<std::string> install = kind == InstallKind::Deb
                ? std::vector<std::string>{"apt-get", "install", "-y", downloaded}
                : std::vector<std::string>{"pacman", "-U", "--noconfirm", downloaded};
            std::string typed;
            for (const auto& word : install) typed += (typed.empty() ? "" : " ") + word;
            if (pkexec.empty()) {
                plan.explain = "Install it in a terminal: sudo " + typed;
                break;
            }
            plan.step = UpdatePlan::Step::PackageManager;
            std::string manager;
            for (size_t i = 0; i + 1 < install.size(); ++i) manager += (manager.empty() ? "" : " ") + install[i];
            plan.command = {pkexec, "/bin/sh", "-c", packageInstallScript(manager), "wolfce-update", downloaded, lowered(sha256),
                            std::filesystem::path(downloaded).filename().string()};
            plan.restart = true;
            plan.explain = "The system's package manager installs it and asks for your password (" + typed + "). Close and start Wolf CE after it.";
            break;
        }
        case InstallKind::Local:
            if (facts.aurOwns && facts.program.rfind("/usr/", 0) == 0 && facts.program.rfind("/usr/local/", 0) != 0)
                plan.explain = "This Wolf CE was installed from the AUR (wolf-ce-bin): update it there, with your AUR helper.";
            else
                plan.explain = "This Wolf CE was built from source: update the source (git pull), build and install it again.";
            break;
    }
    return plan;
}

std::expected<void, std::string> replaceAppImage(const std::string& downloaded, const std::string& appImage) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::is_regular_file(downloaded, ec)) return std::unexpected("the downloaded file is gone");
    if (!fs::is_regular_file(appImage, ec)) return std::unexpected(appImage + " is not a file");
    // Beside the old one, so the rename is within one file system and cannot stop half way.
    const std::string staged = appImage + ".new";
    fs::remove(staged, ec);
    fs::copy_file(downloaded, staged, fs::copy_options::overwrite_existing, ec);
    if (ec) return std::unexpected("cannot write beside " + appImage + ": " + ec.message());
    fs::permissions(staged, fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec | fs::perms::others_read | fs::perms::others_exec,
                    fs::perm_options::replace, ec);
    if (ec) { fs::remove(staged, ec); return std::unexpected("cannot make the new file executable"); }
    fs::rename(staged, appImage, ec);
    if (ec) {
        const std::string why = ec.message();
        fs::remove(staged, ec);
        return std::unexpected("cannot replace " + appImage + ": " + why);
    }
    return {};
}

std::expected<void, std::string> replacePortableFolder(const std::string& unpacked, const std::string& folder) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::is_regular_file(fs::path(unpacked) / "usr" / "bin" / "wolfce", ec) || !fs::is_regular_file(fs::path(unpacked) / "wolf-ce", ec))
        return std::unexpected("the unpacked folder is not a portable Wolf CE");
    if (!fs::is_directory(folder, ec)) return std::unexpected(folder + " is not a folder");
    const std::string old = folder + ".old";
    fs::remove_all(old, ec);
    fs::rename(folder, old, ec);
    if (ec) return std::unexpected("cannot move " + folder + " aside: " + ec.message());
    fs::rename(unpacked, folder, ec);
    if (ec) {
        const std::string why = ec.message();
        fs::rename(old, folder, ec);   // back as it was
        return std::unexpected("cannot put the new folder in place: " + why);
    }
    return {};
}

} // namespace ce

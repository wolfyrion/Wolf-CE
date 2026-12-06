#pragma once
/// A newer Wolf CE: what a release says, whether it is newer than this
/// build, which of its files fits the way this copy was installed, and how
/// that file is put in place. No network code here: the caller fetches the
/// release's description and its files (the GUI with Qt Network) and hands
/// the bytes in.
///
/// Everything fetched is untrusted until checked: the description is parsed
/// with caps, download addresses are accepted only on GitHub's hosts over
/// https, and a file is used only when its SHA-256 equals the one the
/// release publishes beside it. Nothing is installed without the user's
/// word, and a package for the whole system is installed by the system's
/// own package manager, which asks for the password itself.
///
/// A build that carries the publisher's key (WOLFCE_RELEASE_KEY at build
/// time) also wants that key's signature on the checksum file, so a
/// release someone else put in the repository's place is refused.
#include <array>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ce {

struct ReleaseAsset {
    std::string name;       // "WolfCE-2.2.0-x86_64.AppImage"
    std::string url;        // where a browser downloads it (public releases)
    std::string apiUrl;     // the same file through the API (needed with a token)
    uint64_t size = 0;
};

struct ReleaseInfo {
    std::string tag;        // "v2.2.0"
    std::string version;    // "2.2.0"
    std::string title;
    std::string notes;      // the release's text, at most 64 KiB
    std::string page;       // the release's page on the web
    std::string published;  // "2026-11-30"
    std::vector<ReleaseAsset> assets;
};

inline constexpr size_t kMaxReleaseJson = size_t(2) << 20, kMaxReleaseAssets = 64, kMaxReleaseNotes = size_t(64) << 10;
/// The largest file an update downloads (the packages are about 50 MiB).
inline constexpr uint64_t kMaxUpdateBytes = uint64_t(512) << 20;

/// Where the latest release of `repository` ("owner/name") is described.
std::string latestReleaseUrl(std::string_view repository = "wolfyrion/Wolf-CE");

/// A release as GitHub's API describes it. An error says what was wrong
/// ("not a release description", "the release has no version").
std::expected<ReleaseInfo, std::string> parseReleaseInfo(std::string_view json);

/// "2.10.0" against "2.9.3": below 0 when `a` is older, 0 when equal, above
/// 0 when newer. A leading "v" and anything after the numbers ("-rc1") are
/// ignored; a missing part counts as 0.
int compareVersions(std::string_view a, std::string_view b);

/// Whether `url` may be fetched for an update: https, no user or port in
/// it, and a host of GitHub (github.com, api.github.com, or a host under
/// githubusercontent.com).
bool updateUrlAllowed(std::string_view url);
/// Whether the token may be sent with a request to `url`: only to
/// api.github.com. A download GitHub redirects to its file servers goes
/// there without it.
bool updateTokenAllowed(std::string_view url);

/// When Wolf CE looks for a newer version by itself (Settings > Network).
enum class UpdateSchedule {
    Off,       // only when the user asks (Help > Check for Updates...)
    AtStart,   // a while after each start (the default)
    Hourly,    // after each start and then every hour while it runs
};
/// The setting's text ("off", "start", "hourly"). Empty or unknown text
/// takes the setting of versions up to 2.2.16, a yes or no to "look at
/// start" (`oldAtStart`).
UpdateSchedule updateScheduleFrom(std::string_view text, bool oldAtStart);
std::string updateScheduleName(UpdateSchedule schedule);
/// Whether a check is due now. `atStart`: the check a while after start,
/// else the hourly timer. `secondsSinceLast`: since the last check, or
/// negative when there was none. A start soon after a check (ten minutes)
/// asks nothing, so a crash and restart loop does not ask GitHub each time.
bool updateCheckDue(UpdateSchedule schedule, bool atStart, long long secondsSinceLast);

/// How this copy of Wolf CE was installed, which decides what an update is.
enum class InstallKind {
    AppImage,      // one file the user can replace
    Portable,      // the unpacked portable folder
    Deb,           // the .deb, owned by dpkg
    ArchPackage,   // the pacman package
    Local,         // built from source and installed with cmake --install (or run from the build folder)
};
struct InstallFacts {
    std::string program;         // /proc/self/exe
    std::string appImage;        // $APPIMAGE, or empty
    bool dpkgOwns = false;       // /var/lib/dpkg/info/wolfce.list exists
    bool pacmanOwns = false;     // a /var/lib/pacman/local/wolf-ce-* folder exists
    bool aurOwns = false;        // a /var/lib/pacman/local/wolf-ce-bin-* folder exists: the AUR package
    bool portableReadme = false; // README.txt of the portable build two folders above the program
    std::string firstInPath;     // the first wolfce in PATH, resolved, when it is another file than `program`
    std::string packageVersion;  // the version of the wolf-ce, wolf-ce-bin or wolfce package installed, or empty
};
InstallKind installKindOf(const InstallFacts& facts);
/// The facts of this process, read from the system.
InstallFacts installFacts();
/// The version in a pacman database folder's name: "wolf-ce-bin-2.2.16-1"
/// gives "2.2.16" (the package release after the last '-' is left out).
std::string versionOfPackageEntry(std::string_view entry, std::string_view package);
/// The version of `package` in the text of dpkg's status file, or empty.
std::string dpkgVersionOf(std::string_view status, std::string_view package);
/// When an older copy started although the system's package holds a newer
/// Wolf CE (an earlier `cmake --install` into ~/.local comes first in PATH
/// and its menu entry hides the package's), or when this copy is the
/// package's and another one comes first in PATH: what to tell the user.
/// Empty when there is nothing to say.
std::string shadowedPackageNote(const InstallFacts& facts, std::string_view running);
/// "the AppImage", "the portable folder", "the .deb package", ...
std::string installKindText(InstallKind kind);

/// The release's file for an install of `kind` (and its ".sha256" beside
/// it); nothing for a local build, or when the release lacks the file.
struct UpdateFiles {
    ReleaseAsset package, checksum;
    std::optional<ReleaseAsset> signature;   // "<package>.sha256.sig", when the release has one
};
std::optional<UpdateFiles> updateFilesFor(const ReleaseInfo& release, InstallKind kind);
/// Whether a file's name carries exactly this version, between '-' or '_'
/// ("WolfCE-2.3.0-x86_64.AppImage", "wolfce_2.3.0_amd64.deb"). "2.3.0.1"
/// and "12.3.0" are other versions.
bool fileOfVersion(std::string_view name, std::string_view version);

/// The SHA-256 a ".sha256" file names (its first 64 hex digits).
std::optional<std::array<uint8_t, 32>> parseSha256File(std::string_view text);
/// Whether `data` has that SHA-256.
bool sha256Matches(const uint8_t* data, size_t size, const std::array<uint8_t, 32>& expected);
/// The same for a file, read in pieces. False when it cannot be read.
bool fileSha256Matches(const std::string& path, const std::array<uint8_t, 32>& expected);

/// Signed releases. The publisher signs each ".sha256" file with an
/// Ed25519 key; the signature (128 hex digits) is the release's
/// "<package>.sha256.sig". What is signed is the checksum file's bytes
/// after the line "wolfce-release 1", so a signature made for a trainer
/// with the same key is no signature of a release.
using ReleaseKey = std::array<uint8_t, 32>;
using ReleaseSignature = std::array<uint8_t, 64>;
/// A public key written as 64 hex digits (spaces around it allowed).
std::optional<ReleaseKey> parseReleaseKey(std::string_view text);
/// Several keys, one per line or separated by commas or spaces; lines
/// starting with "#" are notes. Nothing when any key is not 64 hex digits
/// or there is none. More than one lets the publisher change keys: a
/// release signed by any of them is accepted.
std::optional<std::vector<ReleaseKey>> parseReleaseKeys(std::string_view text);
/// The keys a build was given as text (WOLFCE_RELEASE_KEY, from
/// packaging/release-key.pub): none for no text, the SHA-256 alone then.
/// Text that does not parse is an error, never "no key": a build that was
/// meant to want signatures must not quietly take unsigned updates, so it
/// installs none (fail closed).
std::expected<std::vector<ReleaseKey>, std::string> releaseKeysFrom(const char* defined);
/// The same for this build.
std::expected<std::vector<ReleaseKey>, std::string> releaseKeys();
/// The signature a ".sig" file holds: exactly 128 hex digits.
std::optional<ReleaseSignature> parseSignatureFile(std::string_view text);
/// The bytes a release signature is made of for this checksum file.
std::vector<uint8_t> releaseSignedBytes(std::string_view checksumFile);
/// Whether `signatureFile` is `key`'s signature of `checksumFile`.
bool checksumSigned(const ReleaseKey& key, std::string_view checksumFile, std::string_view signatureFile);
/// Whether it is the signature of any of `keys`.
bool checksumSignedByAny(const std::vector<ReleaseKey>& keys, std::string_view checksumFile, std::string_view signatureFile);
/// Whether a checksum file is about the file called `name` (sha256sum's
/// "<digest>  <name>" line). A signed checksum of another version's file
/// must not pass for this one.
bool checksumNames(std::string_view checksumFile, std::string_view name);
/// The ".sig" file's text for a checksum file, signed with a secret key
/// (32 bytes); nothing when this build cannot sign.
std::optional<std::string> signChecksum(const std::array<uint8_t, 32>& secret, std::string_view checksumFile);

/// What installing a downloaded, checked file takes.
struct UpdatePlan {
    enum class Step {
        ReplaceFile,     // the AppImage: `target` takes the place of the running file
        ReplaceFolder,   // the portable folder: unpacked beside it, then swapped
        PackageManager,  // a program to run, which asks for the password itself
        None,            // nothing this build can do: `explain` says what the user does
    };
    Step step = Step::None;
    std::string target;                  // the file or folder that is replaced
    std::vector<std::string> command;    // PackageManager: the program and its arguments (no shell)
    std::string explain;                 // one or two sentences for the user
    bool restart = false;                // the new version runs after a restart
};
/// `downloaded` is the checked file; `pkexec` the path of pkexec, or empty
/// when the system has none (the plan then only explains). `sha256` is the
/// release's checksum in hex: the package manager runs as root on a copy
/// that root made in a folder of its own and checked against it, so a file
/// changed in the user's cache after Wolf CE checked it is never installed.
UpdatePlan updatePlanFor(InstallKind kind, const InstallFacts& facts, const std::string& downloaded, const std::string& pkexec,
                         const std::string& sha256 = {});
/// The script `sh -c` runs as root for a package: arguments are the file,
/// its SHA-256 in hex and the file's name; `install` is the package
/// manager's command, which gets the copy's path last.
std::string packageInstallScript(const std::string& install);

/// Put a checked AppImage in place of the running one: copied beside it,
/// made executable, renamed over it (the running program keeps its open
/// file). An error says what failed; the old file is untouched then.
std::expected<void, std::string> replaceAppImage(const std::string& downloaded, const std::string& appImage);

/// Swap the portable folder for the unpacked new one: `unpacked` (a folder
/// beside it holding the new version) takes its name, the old one is kept
/// as "<name>.old" (an earlier ".old" is removed first).
std::expected<void, std::string> replacePortableFolder(const std::string& unpacked, const std::string& folder);

} // namespace ce

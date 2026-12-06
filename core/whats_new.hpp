#pragma once
/// What is new in a version of Wolf CE, from the changelog built into the
/// program (CHANGELOG.md, copied in when CMake runs). Qt-free; the window is
/// gui/whats_new_dialog.
#include <string>
#include <string_view>
#include <vector>

namespace ce {

/// One release's section of the changelog: "## v2.2.17: title (2026-12-06)".
struct ReleaseNotes {
    std::string version;   // "2.2.17"
    std::string title;     // the heading's words after the version
    std::string date;      // "2026-12-06", or empty
    std::string text;      // the section's Markdown, without its heading
};

/// Every release section of `changelog`, newest first as the file has them.
/// "Unreleased" and headings that name no version are left out.
std::vector<ReleaseNotes> changelogReleases(std::string_view changelog);

/// The sections a user who last saw `lastSeen` gets on the first start of
/// `current`: newer than `lastSeen`, not newer than `current`, at most
/// `most` of them (the newest). An empty `lastSeen` gives `current`'s alone.
std::vector<ReleaseNotes> releaseNotesSince(std::string_view changelog, std::string_view lastSeen, std::string_view current,
                                            size_t most = 5);

/// The changelog this program was built with (empty when it was not found).
std::string_view builtInChangelog();

} // namespace ce

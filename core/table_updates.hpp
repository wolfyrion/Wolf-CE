#pragma once
/// Table update checks: a table's source page (the forum thread or file it
/// came from) is fetched now and then, and the table files listed on it are
/// compared with the last check. A new file there means a newer table.
///
/// This part has no network code: the caller fetches the page (the GUI with
/// Qt Network) and hands its text here. Only pages the user set or confirmed
/// are fetched, and nothing is downloaded or run from them.

#include <map>
#include <optional>
#include <string>
#include <vector>

namespace ce {

struct TableSource {
    std::string url;                  // the page to check
    std::vector<std::string> files;   // what the last check saw on it, sorted
    std::string checked;              // when, as YYYY-MM-DD HH:MM (local time)
    std::string status;               // the last check's result, as shown
    bool checkedOnce = false;
};

/// Links in a table (its comments, scripts and notes) that look like the
/// page it came from: forum threads on the table sites, GitHub, or a direct
/// link to a .CT file. Donation and video links are left out. Best first.
std::vector<std::string> suggestTableSources(const std::string& tableText);

/// Why `url` cannot be checked (not https, credentials in it, a local or
/// private address), or nothing when it can.
std::optional<std::string> tableSourceProblem(const std::string& url);

/// The table files a page lists: .CT and .CETRAINER names in links and link
/// text, and forum attachment ids (download/file.php?id=N). For a page that is
/// itself a table file (its text starts like one), a fingerprint of its
/// contents. Sorted, without repeats.
std::vector<std::string> tableFilesOnPage(const std::string& url, const std::string& body);

struct TableUpdateResult {
    bool first = false;                   // no earlier check to compare with
    std::vector<std::string> added, removed;
    bool changed() const { return !added.empty() || !removed.empty(); }
};

TableUpdateResult compareTableFiles(const std::vector<std::string>& before, const std::vector<std::string>& now);

/// Apply a check to a source: updates files, checked, status and checkedOnce.
TableUpdateResult recordTableCheck(TableSource& source, const std::vector<std::string>& now, const std::string& when);

/// The sources of every table, by table file name, kept in a JSON file.
std::map<std::string, TableSource> loadTableSources(const std::string& path);
bool saveTableSources(const std::string& path, const std::map<std::string, TableSource>& sources);

} // namespace ce

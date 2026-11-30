#pragma once
/// One table for several versions of a game. A cheat's script is written
/// for one build: its pattern, and its copy of the game's instructions,
/// follow that build's code. The table can keep, beside each script, the
/// scripts of other builds (a repair after an update keeps the old one; the
/// Steam and the GOG build are merged into one file). When the table meets
/// a game, each cheat takes the script whose patterns find their code
/// there.
///
/// The other versions are kept in the table file as a
/// <WolfCEScriptVersions> section, which Cheat Engine ignores: opened
/// there, the table is the plain table with the scripts it had when saved.
///
/// A table file is untrusted: records, versions and script sizes are capped.
#include "core/ct_file.hpp"
#include "platform/process_api.hpp"

#include <string>
#include <vector>

namespace ce {

struct ScriptVersion {
    std::string label;    // the game version it is for, as shown ("2.7.1.0", "GOG 1.5"); may be empty
    std::string script;
};

struct RecordScriptVersions {
    int recordId = 0;
    std::string current;                    // the label of the script the record has now; may be empty
    std::vector<ScriptVersion> others;      // its scripts for other game versions
};

inline constexpr size_t kMaxVersionedRecords = 4096, kMaxVersionsPerRecord = 16, kMaxVersionScriptBytes = size_t(1) << 20;

/// The other versions kept in `table` (none: an empty list). Entries for
/// records the table no longer has, or that are not scripts, are left out.
std::vector<RecordScriptVersions> tableScriptVersions(const CheatTable& table);
/// `table` with its kept versions replaced (records without other versions
/// and an empty list remove the section).
void setTableScriptVersions(CheatTable& table, const std::vector<RecordScriptVersions>& versions);

/// Keep the scripts of `other` in `table`: for every script record of
/// `table` that `other` has too (the same ID, else the same description)
/// with another script, `other`'s script is kept as a version labelled
/// `otherLabel`, and the record's own script is labelled `currentLabel`
/// when it had no label. Returns how many records gained a version.
/// A script already kept for the record is not kept twice.
size_t keepScriptVersions(CheatTable& table, const CheatTable& other, const std::string& otherLabel,
                          const std::string& currentLabel);

struct ScriptVersionSwitch {
    int recordId = 0;
    std::string cheat;        // the record's description
    std::string from, to;     // the labels of the script it had and the one it has now
};

/// For the running game: every cheat that is off, has other versions and
/// whose own script does not fit (a pattern finds nothing, or its
/// [DISABLE] would write back other bytes than the game's) takes the first
/// kept version that does; the script it had is kept in its place. A cheat
/// none of whose versions fits is left as it is. Only memory is read.
std::vector<ScriptVersionSwitch> chooseScriptVersions(ProcessHandle& process, CheatTable& table);

/// The kept versions as plain text, for `wolfce-cli table-versions` and the review.
std::string scriptVersionsReport(const CheatTable& table);

} // namespace ce

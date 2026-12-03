#pragma once
/// Crash reports: when Wolf CE itself crashes (a segfault, an abort), a
/// signal handler writes a short report into a folder of the user's: the
/// version, the system, the signal and the stack. The next start offers it
/// for a GitHub issue. Nothing is sent by itself, and the report holds no
/// personal data: the home folder in it is written as "~".
///
/// Qt-free. The handler uses only async-signal-safe calls; everything it
/// writes besides the stack is prepared when it is installed.

#include <optional>
#include <string>
#include <string_view>

namespace ce {

/// What a report says before its stack, one "name: value" per line.
struct CrashReportHeader {
    std::string program;    // "wolfce"
    std::string version;    // "2.2.13"
    std::string qt;         // Qt's version, or empty
    std::string extra;      // more lines, already formatted
};

/// The system lines of a report: PRETTY_NAME of /etc/os-release, the
/// kernel's release and the machine.
std::string crashSystemLines();

/// Installs the handler for SIGSEGV, SIGBUS, SIGILL, SIGFPE and SIGABRT. A
/// crash writes `folder`/crash-<time>-<pid>.txt and then ends the program as
/// the signal would. Returns false when the folder cannot be made.
bool installCrashHandler(const std::string& folder, const CrashReportHeader& header);

/// The newest report in `folder` not marked seen, its home folder written as
/// "~" (`home`, empty for $HOME).
struct CrashReport {
    std::string path;
    std::string text;
};
std::optional<CrashReport> pendingCrashReport(const std::string& folder, const std::string& home = {});
/// Marks a report seen, so the next start does not offer it again.
void markCrashReportSeen(const std::string& path);

/// A new GitHub issue for `repository` ("owner/name") with the report: its
/// first line (the signal) as the title, the report in the body, the whole
/// address within GitHub's length limit.
std::string crashIssueUrl(std::string_view repository, const CrashReport& report);

/// Replaces `home` (with a trailing slash or at a word's end) by "~".
std::string withoutHome(std::string text, const std::string& home);

} // namespace ce

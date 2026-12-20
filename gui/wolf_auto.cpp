#include "core/game_build.hpp"
#include "gui/app_paths.hpp"
// Wolf CE automation: a tables folder, matching a game to its table,
// watching for your games, restoring the cheats you had on (for tables you
// trust), the system tray, starting at login, and --launch for Steam.
// Nothing here changes system settings or runs an untrusted table by itself.
#include "gui/mainwindow.hpp"
#include "platform/linux/game_detect.hpp"
#include "platform/linux/linux_process.hpp"

#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QCryptographicHash>
#include <QDesktopServices>
#include <QProcessEnvironment>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QDateTime>
#include <QHash>
#include <QMenu>
#include <QProcess>
#include <QSettings>
#include <QStandardPaths>
#include <QStatusBar>
#include <QSystemTrayIcon>
#include <QTimer>
#include <QUrl>

#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

namespace ce::gui {

namespace {

QString tableKey(const QString& path) {
    return QString::fromLatin1(QCryptographicHash::hash(QFileInfo(path).absoluteFilePath().toUtf8(),
                                                        QCryptographicHash::Sha1).toHex().left(16));
}

uint64_t residentBytes(pid_t pid) {
    std::ifstream statm("/proc/" + std::to_string(pid) + "/statm");
    unsigned long size = 0, resident = 0;
    statm >> size >> resident;
    return (uint64_t)resident * (uint64_t)sysconf(_SC_PAGESIZE);
}

pid_t parentOf(pid_t pid) {
    std::ifstream st("/proc/" + std::to_string(pid) + "/stat");
    std::string text((std::istreambuf_iterator<char>(st)), std::istreambuf_iterator<char>());
    const size_t close = text.rfind(')');
    if (close == std::string::npos) return 0;
    char state = 0;
    long ppid = 0;
    if (std::sscanf(text.c_str() + close + 2, "%c %ld", &state, &ppid) != 2) return 0;
    return (pid_t)ppid;
}

bool descendsFrom(pid_t pid, pid_t root) {
    for (int depth = 0; pid > 1 && depth < 64; ++depth) {
        if (pid == root) return true;
        pid = parentOf(pid);
    }
    return false;
}

// A table's text, lowercased, cached by file time (tables are read often).
QByteArray tableText(const QString& path) {
    static QHash<QString, QPair<qint64, QByteArray>> cache;
    const QFileInfo info(path);
    if (!info.exists() || info.size() > (16 << 20)) return {};
    const qint64 stamp = info.lastModified().toMSecsSinceEpoch() ^ info.size();
    auto it = cache.find(info.absoluteFilePath());
    if (it != cache.end() && it->first == stamp) return it->second;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return {};
    QByteArray text = f.readAll().toLower();
    cache.insert(info.absoluteFilePath(), {stamp, text});
    return text;
}

QByteArray fileHash(const QString& path) {
    static QHash<QString, QPair<qint64, QByteArray>> cache;
    const QFileInfo info(path);
    const qint64 stamp = info.lastModified().toMSecsSinceEpoch() ^ info.size();
    auto it = cache.find(info.absoluteFilePath());
    if (it != cache.end() && it->first == stamp) return it->second;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return {};
    QCryptographicHash h(QCryptographicHash::Sha1);
    h.addData(&f);
    cache.insert(info.absoluteFilePath(), {stamp, h.result()});
    return h.result();
}

QStringList knownTables() {
    QStringList tables;
    for (const QFileInfo& f : QDir(MainWindow::tablesFolder()).entryInfoList({"*.wce", "*.WCE", "*.CT", "*.ct", "*.cetrainer", "*.CETRAINER", "*.pct"}, QDir::Files))
        tables << f.absoluteFilePath();
    for (const QString& recent : QSettings().value("recentTables").toStringList())
        if (!tables.contains(recent) && QFileInfo::exists(recent)) tables << recent;
    return tables;
}

} // namespace

// The settings key of a table file (also used by mainwindow_build_check.cpp).
QString tableSettingsKey(const QString& path) { return tableKey(path); }

// ── Tables folder and matching ──
QString MainWindow::tablesFolder() {
    const QString dir = wolfDataFolder() + "/tables";   // ~/.local/share/WolfCE/tables
    QDir().mkpath(dir);
    return dir;
}

QString MainWindow::importTable(const QString& source) {
    if (source.isEmpty() || !QFileInfo::exists(source)) return {};
    const QString folder = tablesFolder();
    QString target = folder + "/" + QFileInfo(source).fileName();
    if (QFileInfo(source).absoluteFilePath() == QFileInfo(target).absoluteFilePath()) return target;
    // The same table imported again: keep the one copy already there.
    const QByteArray hash = fileHash(source);
    for (const QFileInfo& f : QDir(folder).entryInfoList(QDir::Files))
        if (f.size() == QFileInfo(source).size() && fileHash(f.absoluteFilePath()) == hash) return f.absoluteFilePath();
    for (int n = 2; QFileInfo::exists(target); ++n)
        target = folder + "/" + QFileInfo(source).completeBaseName() + QString(" (%1).").arg(n) + QFileInfo(source).suffix();
    return QFile::copy(source, target) ? target : QString();
}

// The same table in several places (an imported copy and the original):
// the first one listed stays.
QStringList MainWindow::withoutDuplicateTables(const QStringList& paths) {
    QStringList kept;
    QList<QPair<qint64, QByteArray>> seen;
    for (const QString& path : paths) {
        const QFileInfo info(path);
        if (!info.exists()) { kept << path; continue; }
        const QPair<qint64, QByteArray> id{info.size(), fileHash(path)};
        if (seen.contains(id)) continue;
        seen << id;
        kept << path;
    }
    return kept;
}

QString MainWindow::gameKeyFor(pid_t pid, const QString& processName) const {
    if (auto game = ce::os::detectGame(pid); game && !game->appId.empty())
        return "steam-" + QString::fromStdString(game->appId);
    return "exe-" + processName.toLower();
}

// The table for a game: the one used with it before, else a table in the
// tables folder or the recent list whose text names the game's process
// (CE tables usually name it: "bb-probe.exe").
QString MainWindow::tableForGame(const QString& key, const QString& processName) {
    const QString chosen = tableForGameByName(key, processName);
    if (chosen.isEmpty() || !process_) return chosen;
    // After a game update: when the chosen table is known to be broken on the
    // running build and another table for this game (a repaired copy) was
    // checked whole on it, that one is opened (ce::tableForBuild).
    const auto build = ce::gameBuild(*process_);
    if (!build) return chosen;
    QStringList paths{chosen};
    for (const QString& path : knownTables())
        if (QFileInfo(path).absoluteFilePath() != QFileInfo(chosen).absoluteFilePath() && tableMentionsProcess(path, processName))
            paths << path;
    if (paths.size() < 2) return chosen;
    QSettings s;
    std::vector<ce::TableBuildRecord> records;
    for (const QString& path : paths) {
        const QString at = "tables/" + tableSettingsKey(path) + "/build/" + QString::fromStdString(build->program);
        ce::TableBuildRecord record;
        record.checkedBuild = s.value(at + "/id").toString().toStdString();
        if (!record.checkedBuild.empty()) record.broken = static_cast<int>(s.value(at + "/broken").toStringList().size());
        records.push_back(std::move(record));
    }
    return paths[static_cast<qsizetype>(ce::tableForBuild(records, 0, build->id))];
}

QString MainWindow::tableForGameByName(const QString& key, const QString& processName) {
    QSettings s;
    // Every table that names the game. A Windows game under Wine or Proton
    // (an .exe) prefers one made for Proton ("Blasphemous (Proton).CT"):
    // such a copy exists because the original does not work there.
    const bool windowsGame = processName.endsWith(".exe", Qt::CaseInsensitive) || key.startsWith("steam-");
    auto forProton = [](const QString& path) { return QFileInfo(path).fileName().contains("proton", Qt::CaseInsensitive); };
    QStringList matches;
    if (!processName.isEmpty())
        for (const QString& path : knownTables())
            if (tableMentionsProcess(path, processName)) matches << path;
    QString protonMatch;
    if (windowsGame)
        for (const QString& path : matches) if (forProton(path)) { protonMatch = path; break; }

    const QString remembered = s.value("games/" + key + "/table").toString();
    if (!remembered.isEmpty() && QFileInfo::exists(remembered)) {
        // A pairing counts when a cheat of it ran in this game, or the table
        // names the game. Others (a table merely open while the game was
        // attached, as importing does) are forgotten.
        if (s.value("games/" + key + "/confirmed").toBool() || tableMentionsProcess(remembered, processName)) {
            if (!protonMatch.isEmpty() && !forProton(remembered)) return protonMatch;
            return remembered;
        }
        s.remove("games/" + key + "/table");
    }
    if (!protonMatch.isEmpty()) return protonMatch;
    // A native game: a table made for Proton is the last choice.
    for (const QString& path : matches) if (!forProton(path)) return path;
    if (!matches.isEmpty()) return matches.first();
    if (processName.isEmpty()) return {};
    if (QString strict = tableNamingProcess(processName); !strict.isEmpty()) return strict;
    const QByteArray needle = processName.toLower().toUtf8();
    for (const QString& path : knownTables()) {
        const QByteArray text = tableText(path);
        if (text.contains(needle + ".exe") || text.contains("\"" + needle + "\"") || text.contains(needle + " ") ||
            text.contains("/" + needle) || text.contains("(" + needle))
            return path;
    }
    return {};
}

// Whether the table's text names the process ("bb-probe.exe", "Sam2.exe"),
// or the table's file has the game's name ("ARISTOS.CT" for ARISTOS.exe,
// "Sam2 (Proton).CT" for Sam2.exe).
bool MainWindow::tableMentionsProcess(const QString& path, const QString& processName) const {
    if (processName.isEmpty()) return false;
    QString base = processName.toLower();
    if (base.endsWith(".exe")) base.chop(4);
    if (base.size() >= 3) {
        QString file = QFileInfo(path).completeBaseName().toLower();
        if (const qsizetype paren = file.indexOf(" ("); paren > 0) file.truncate(paren);
        if (file.trimmed() == base) return true;
    }
    const QByteArray needle = base.toUtf8(), text = tableText(path);
    return text.contains(needle + ".exe") || text.contains("\"" + needle + "\"") || text.contains("'" + needle + "'") ||
           text.contains("/" + needle) || text.contains("(" + needle) || text.contains("<processname>" + needle);
}

// Only the clear ways a table names its target, so the watcher never picks
// an unrelated program: "bb-probe.exe" or openProcess("bb-probe").
QString MainWindow::tableNamingProcess(const QString& processName) {
    const QByteArray name = processName.toLower().toUtf8();
    if (name.size() < 3) return {};
    for (const QString& path : knownTables()) {
        const QByteArray text = tableText(path);
        if (text.contains(name + ".exe") || text.contains("openprocess(\"" + name) || text.contains("openprocess('" + name) ||
            text.contains("<processname>" + name))
            return path;
    }
    return {};
}

QStringList MainWindow::favoriteCheats(const QString& path) const {
    return path.isEmpty() ? QStringList() : QSettings().value("tables/" + tableKey(path) + "/favorites").toStringList();
}

void MainWindow::setFavoriteCheat(const QString& path, int id, bool on) {
    if (path.isEmpty()) return;
    QStringList ids = favoriteCheats(path);
    ids.removeAll(QString::number(id));
    if (on) ids << QString::number(id);
    QSettings().setValue("tables/" + tableKey(path) + "/favorites", ids);
}

qint64 MainWindow::tableLastUsed(const QString& path) {
    return path.isEmpty() ? 0 : QSettings().value("tables/" + tableKey(path) + "/lastUsed", 0).toLongLong();
}

void MainWindow::noteTableUsed(const QString& path) {
    if (!path.isEmpty()) QSettings().setValue("tables/" + tableKey(path) + "/lastUsed", QDateTime::currentSecsSinceEpoch());
}

bool MainWindow::tableTrusted(const QString& path) const {
    return !path.isEmpty() && QSettings().value("tables/" + tableKey(path) + "/trusted").toBool();
}

void MainWindow::setTableTrusted(const QString& path, bool trusted) {
    if (!path.isEmpty()) QSettings().setValue("tables/" + tableKey(path) + "/trusted", trusted);
}

bool MainWindow::tableIsForAnotherGame(const QString& path, const QString& key) const {
    if (path.isEmpty() || key.isEmpty()) return false;
    QSettings s;
    const QString wanted = QFileInfo(path).absoluteFilePath();
    if (s.value("games/" + key + "/table").toString() == wanted) return false;
    if (tableMentionsProcess(path, currentProcessName_)) return false;
    s.beginGroup("games");
    for (const QString& other : s.childGroups())
        if (other != key && s.value(other + "/table").toString() == wanted) return true;
    return false;
}

bool MainWindow::gameAutoLoad(const QString& key) const {
    return QSettings().value("games/" + key + "/auto", true).toBool();
}

void MainWindow::setGameAutoLoad(const QString& key, bool on) {
    QSettings().setValue("games/" + key + "/auto", on);
}

// After an attach: remember or find this game's table and load it when no
// other table is open; a trusted table then gets its cheats back.
void MainWindow::onGameAttached() {
    if (!process_ || currentPid_ <= 0) return;
    const QString key = gameKeyFor((pid_t)currentPid_, currentProcessName_);
    currentGameKey_ = key;
    if (wantedGameKey_ == key) wantedGameKey_.clear();
    {
        // Home lists the games used before: their name and when.
        QSettings s;
        QString title;
        if (auto game = ce::os::detectGame((pid_t)currentPid_); game) title = QString::fromStdString(game->title);
        if (!title.isEmpty()) s.setValue("games/" + key + "/name", title);
        s.setValue("games/" + key + "/process", currentProcessName_);
        s.setValue("games/" + key + "/lastPlayed", QDateTime::currentSecsSinceEpoch());
        if (!key.startsWith("steam-")) {
            // How this game was started, offered when the owner sets up Play for it.
            QFile cmd(QString("/proc/%1/cmdline").arg(currentPid_));
            if (cmd.open(QIODevice::ReadOnly)) {
                QStringList quoted;
                for (const QByteArray& part : cmd.read(8192).split('\0')) {
                    if (part.isEmpty()) continue;
                    QString arg = QString::fromLocal8Bit(part);
                    if (arg.contains(' ') || arg.contains('"')) arg = "\"" + arg.replace("\"", "\"\"\"") + "\"";
                    quoted << arg;
                }
                if (!quoted.isEmpty()) s.setValue("games/" + key + "/seenCommand", quoted.join(' '));
            }
            const QString dir = QFile::symLinkTarget(QString("/proc/%1/cwd").arg(currentPid_));
            if (!dir.isEmpty()) s.setValue("games/" + key + "/seenDir", dir);
        }
    }
    bool trusted = false;
    if (gameAutoLoad(key)) {
        bool tableOpen = !currentTablePath_.isEmpty() || !addressListModel_->entries().empty();
        const QString table = tableForGame(key, currentProcessName_);
        // The open table was for another game (it does not name this one) and
        // this game has its own: switch to it, after offering to save changes.
        // A table being made (no file) or one that names this game stays.
        const bool sameTable = !table.isEmpty() && !currentTablePath_.isEmpty() &&
                               QFileInfo(currentTablePath_).absoluteFilePath() == QFileInfo(table).absoluteFilePath();
        if (tableOpen && !table.isEmpty() && !sameTable && !currentTablePath_.isEmpty() &&
            !tableMentionsProcess(currentTablePath_, currentProcessName_) && maybeSaveTable()) {
            tableOpen = false;
        }
        if (!table.isEmpty() && (!tableOpen || QFileInfo(currentTablePath_).absoluteFilePath() == QFileInfo(table).absoluteFilePath())) {
            // Choosing favorites counts as trusting the table.
            trusted = tableTrusted(table) || !favoriteCheats(table).isEmpty();
            if (!tableOpen) {
                autoTrustedLoad_ = trusted;
                loadTableFromPath(table);
                autoTrustedLoad_ = false;
                notify(tr("Table loaded"), tr("%1 for %2").arg(QFileInfo(table).completeBaseName(), currentProcessName_));
            }
            QSettings().setValue("games/" + key + "/table", QFileInfo(table).absoluteFilePath());
        }
    }
    // The table against this game version (a game update breaks patterns).
    if (!needsAccess_) QTimer::singleShot(1500, this, [this]() { checkTableForGameBuild(false); });
    if (needsAccess_) {
        // No cheats until the game can be read: ask for access first (the
        // cheats then turn on from askForMemoryAccess).
        if (isVisible()) QTimer::singleShot(0, this, &MainWindow::askForMemoryAccess);
        else notify(tr("Wolf CE needs access to %1").arg(currentProcessName_),
                    tr("Click here to allow it, then your cheats turn on."));
        return;
    }
    // The cheats of a Wolf CE that did not close cleanly are still in this
    // run of the game: nothing is switched on over them.
    const QString marker = gameRunMarker(currentPid_);
    cheatsLeftInGame_ = !marker.isEmpty() && QSettings().value("session/patchedGame").toString() == marker;
    if (cheatsLeftInGame_) {
        notify(tr("Cheats are still in this game"),
               tr("Wolf CE did not close normally last time. Restart the game before using cheats again."));
        return;
    }
    if (trusted) {
        restoreAttempts_ = 0;
        QTimer::singleShot(1500, this, &MainWindow::restoreCheats);
    }
}

// The table becomes the attached game's table when it names the game, or
// (confirmed) when one of its cheats turned on in it. Merely being open while
// the game is attached (importing tables) is not enough.
void MainWindow::rememberGameTable(bool confirmed) {
    if (!process_ || currentPid_ <= 0 || currentTablePath_.isEmpty()) return;
    if (!confirmed && !tableMentionsProcess(currentTablePath_, currentProcessName_)) return;
    if (currentGameKey_.isEmpty()) currentGameKey_ = gameKeyFor((pid_t)currentPid_, currentProcessName_);
    QSettings s;
    const QString path = QFileInfo(currentTablePath_).absoluteFilePath();
    if (s.value("games/" + currentGameKey_ + "/table").toString() != path) s.remove("games/" + currentGameKey_ + "/confirmed");
    s.setValue("games/" + currentGameKey_ + "/table", path);
    if (confirmed) s.setValue("games/" + currentGameKey_ + "/confirmed", true);
}

// ── Saving and restoring the cheats that were on ──
void MainWindow::saveActiveCheats() {
    if (restoringCheats_ || currentTablePath_.isEmpty()) return;
    QStringList ids;
    for (const auto& e : addressListModel_->entries())
        if (e.active) ids << QString::number(e.id);
    QSettings().setValue("tables/" + tableKey(currentTablePath_) + "/active", ids);
    // A script on in the game: remember which run of the game it is in.
    bool scriptOn = false;
    for (const auto& e : addressListModel_->entries())
        if (e.active && !e.autoAsmScript.isEmpty()) { scriptOn = true; break; }
    QSettings s;
    if (scriptOn && process_ && currentPid_ > 0) {
        const QString marker = gameRunMarker(currentPid_);
        if (!marker.isEmpty() && s.value("session/patchedGame").toString() != marker) s.setValue("session/patchedGame", marker);
    } else if (!scriptOn && !cheatsLeftInGame_) {
        s.remove("session/patchedGame");
    }
}

// "1234:567890": the pid and its start time (field 22 of /proc/<pid>/stat),
// which a later process with the same pid does not share.
QString MainWindow::gameRunMarker(qint64 pid) {
    QFile stat(QString("/proc/%1/stat").arg(pid));
    if (pid <= 0 || !stat.open(QIODevice::ReadOnly)) return {};
    const QByteArray text = stat.readAll();
    const qsizetype close = text.lastIndexOf(')');
    const QList<QByteArray> fields = text.mid(close + 2).split(' ');
    return fields.size() > 19 ? QString::number(pid) + ":" + QString::fromLatin1(fields[19]) : QString();
}

// Closing Wolf CE takes its cheats out of the game. Left in, the next Wolf CE
// would put them in a second time on top (its table starts with everything
// off), and a script that copies the game's code would copy its own jump:
// Bloodborne crashed 17 seconds after such a second start. What
// was on stays saved, so a trusted table gets it back at the next attach.
void MainWindow::switchCheatsOffForExit() {
    if (!process_ || currentPid_ <= 0) return;
    restoringCheats_ = true;   // the saved list of what was on stays as it is
    bool allOff = true;
    for (int row = static_cast<int>(addressListModel_->entries().size()) - 1; row >= 0; --row) {
        if (row >= static_cast<int>(addressListModel_->entries().size())) continue;
        const auto e = addressListModel_->entries()[row];
        if (!e.active || e.autoAsmScript.isEmpty()) continue;
        addressListModel_->setData(addressListModel_->index(row, 0), Qt::Unchecked, Qt::CheckStateRole);
        const int now = addressListModel_->rowOfId(e.id);
        if (now >= 0 && addressListModel_->entries()[now].active) allOff = false;
    }
    restoringCheats_ = false;
    if (allOff && !cheatsLeftInGame_) QSettings().remove("session/patchedGame");
}

QStringList MainWindow::savedActiveCheats(const QString& path) const {
    return QSettings().value("tables/" + tableKey(path) + "/active").toStringList();
}

void MainWindow::restoreCheats() {
    if (!process_ || currentTablePath_.isEmpty() || needsAccess_) return;
    // Favorites when there are any, else (for a trusted table) what was on.
    QStringList wanted = favoriteCheats(currentTablePath_);
    if (wanted.isEmpty() && tableTrusted(currentTablePath_)) wanted = savedActiveCheats(currentTablePath_);
    if (wanted.isEmpty()) return;
    {
        // What heads a favorite goes on first: the script that sets it up
        // ("Open [ACTIVATE FIRST]") and headings that hide it while off.
        const auto& ents = addressListModel_->entries();
        for (size_t i = 0; i < ents.size(); ++i) {
            if (!wanted.contains(QString::number(ents[i].id))) continue;
            int indent = ents[i].indent;
            for (size_t j = i; j-- > 0 && indent > 0;) {
                if (ents[j].indent >= indent) continue;
                indent = ents[j].indent;
                // The heading's script, or a heading that hides the favorite
                // while it is off ("Scripts"); never one that would switch on
                // all of its children.
                const bool sets = !ents[j].autoAsmScript.isEmpty();
                const bool reveals = ents[j].isGroup && ents[j].optionsXml.contains("moHideChildren") &&
                                     !ents[j].activateChildren;
                if ((sets || reveals) && !wanted.contains(QString::number(ents[j].id)))
                    wanted << QString::number(ents[j].id);
            }
        }
    }
    restoringCheats_ = true;
    restoreErrors_.clear();
    QStringList turnedOn, failed;
    // Table order: an "Open" script heads the records it sets up.
    for (size_t i = 0; i < addressListModel_->entries().size(); ++i) {
        const auto e = addressListModel_->entries()[i];
        if (!wanted.contains(QString::number(e.id)) || e.active) continue;
        const int row = addressListModel_->rowOfId(e.id);
        if (row < 0) continue;
        addressListModel_->setData(addressListModel_->index(row, 0), Qt::Checked, Qt::CheckStateRole);
        const int now = addressListModel_->rowOfId(e.id);
        if (now >= 0 && addressListModel_->entries()[now].active) turnedOn << e.description;
        else failed << e.description;
    }
    restoringCheats_ = false;
    if (!failed.isEmpty() && ++restoreAttempts_ < 12) {
        // The game may not be ready yet (no character loaded): try again.
        QTimer::singleShot(5000, this, &MainWindow::restoreCheats);
        return;
    }
    if (!turnedOn.isEmpty() || !failed.isEmpty()) {
        QString text = turnedOn.isEmpty() ? QString() : tr("On: %1").arg(turnedOn.join(", "));
        if (!failed.isEmpty())
            text += (text.isEmpty() ? QString() : "\n") + tr("Could not turn on: %1").arg(failed.join(", "));
        notify(tr("Cheats restored"), text);
    }
}

// ── Watching for games ──
void MainWindow::watchGames() {
    if (process_ || scanInProgress_) return;
    const bool watching = QSettings().value("auto/watch", false).toBool();
    // CE's auto attach list: a table names its game (getAutoAttachList().add).
    QStringList listed;
    for (const auto& name : autoAttachNames(luaEngine_.state())) listed << QString::fromStdString(name).toLower();
    // A game started from Home is waited for (three minutes) without the watch switch.
    if (!wantedGameKey_.isEmpty() && QDateTime::currentSecsSinceEpoch() - wantedGameSince_ > 180) wantedGameKey_.clear();
    const QString wanted = wantedGameKey_;
    if (!watching && launchedRoot_ <= 0 && listed.isEmpty() && wanted.isEmpty()) return;
    os::LinuxProcessEnumerator enumerator;
    const uid_t me = geteuid();
    QSettings s;
    pid_t best = 0;
    QString bestName;
    uint64_t bestRss = 0;
    for (const auto& p : enumerator.list()) {
        if (p.pid == getpid()) continue;
        struct stat st{};
        if (::stat(("/proc/" + std::to_string(p.pid)).c_str(), &st) != 0 || st.st_uid != me) continue;
        const QString name = QString::fromStdString(p.name);
        if (ce::isGameHelperProcess(p.name)) continue;   // a crash reporter or Proton helper, not the game
        const bool launched = launchedRoot_ > 0 && descendsFrom(p.pid, launchedRoot_);
        // The kernel keeps 15 characters of a name: "VeryLongGameNa".
        const QString lowerName = name.toLower();
        bool known = std::any_of(listed.begin(), listed.end(), [&](const QString& wanted) {
            return wanted == lowerName || (lowerName.size() >= 15 && wanted.startsWith(lowerName));
        });
        if (!wanted.isEmpty() && !launched && !known && residentBytes(p.pid) >= (64u << 20))
            known = gameKeyFor(p.pid, name) == wanted;
        if (watching && !launched && !known) {
            const QString exeKey = "exe-" + name.toLower();
            known = s.contains("games/" + exeKey + "/table") && gameAutoLoad(exeKey);
            if (!known) {
                const uint64_t rss = residentBytes(p.pid);
                if (rss < (64u << 20)) continue;
                if (auto game = ce::os::detectGame(p.pid); game && !game->appId.empty()) {
                    const QString key = "steam-" + QString::fromStdString(game->appId);
                    known = s.contains("games/" + key + "/table") && gameAutoLoad(key);
                }
                if (!known && gameAutoLoad(exeKey)) {
                    // A game no table was used with yet: one a table names
                    // ("bb-probe.exe"). Looked at once per process.
                    auto it = watchChecked_.find(p.pid);
                    if (it == watchChecked_.end() || !it->startsWith(name + "|"))
                        it = watchChecked_.insert(p.pid, name + "|" + tableNamingProcess(name));
                    known = !it->endsWith("|");
                }
            }
        }
        if (!known && !launched) continue;
        const uint64_t rss = residentBytes(p.pid);
        if (launched && rss < (64u << 20)) continue;   // the launcher's helpers, not the game
        if (rss > bestRss) { best = p.pid; bestName = name; bestRss = rss; }
    }
    if (best <= 0) return;
    // A game that just started: give it a moment to map its memory.
    if (watchCandidate_ != best) { watchCandidate_ = best; return; }
    watchCandidate_ = 0;
    // Another trainer already works in this game (Aurora started it, WeMod is
    // in it): two trainers on one game can crash it, so the watcher leaves it
    // alone and says so once. File > Open Process still attaches.
    if (const std::string other = ce::os::otherTrainerIn(best); !other.empty()) {
        if (watchSkippedTrainerPid_ != best) {
            watchSkippedTrainerPid_ = best;
            notify(tr("Not attached: another trainer is active"),
                   tr("%1 runs with %2. Two trainers on one game can crash it, so Wolf CE leaves it alone. "
                      "Start the game without %2 to use Wolf CE, or attach by hand (File > Open Process...).")
                       .arg(bestName, QString::fromStdString(other)));
        }
        return;
    }
    quietAttach_ = true;
    attachToPid(best, bestName);
    quietAttach_ = false;
    if (process_ && currentPid_ == best) notify(tr("Attached"), tr("%1 (PID %2)").arg(bestName).arg(best));
}

// ── Tray, start at login, notifications ──
void MainWindow::notify(const QString& title, const QString& text) {
    statusBar()->showMessage(title + ": " + QString(text).replace('\n', "  "), 8000);
    if (tray_ && tray_->isVisible()) tray_->showMessage(title, text, QSystemTrayIcon::Information, 6000);
}

QString MainWindow::launcherPath() const {
    if (const QByteArray appImage = qgetenv("APPIMAGE"); !appImage.isEmpty()) return QString::fromLocal8Bit(appImage);
    const QString exe = QCoreApplication::applicationFilePath();
    const QString portable = QFileInfo(exe).absolutePath() + "/../../wolf-ce";   // the portable folder's launcher
    if (QFileInfo(portable).isExecutable()) return QFileInfo(portable).canonicalFilePath();
    return exe;
}

QString MainWindow::autostartFile() {
    return QStandardPaths::writableLocation(QStandardPaths::ConfigLocation) + "/autostart/wolf-ce.desktop";
}

bool MainWindow::startsAtLogin() const { return QFileInfo::exists(autostartFile()); }

void MainWindow::setStartAtLogin(bool on) {
    const QString file = autostartFile();
    if (!on) { QFile::remove(file); return; }
    QDir().mkpath(QFileInfo(file).absolutePath());
    QFile f(file);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return;
    f.write(QString("[Desktop Entry]\nType=Application\nName=Wolf CE\nComment=Watches for your games in the tray\n"
                    "Exec=\"%1\" --tray\nIcon=wolfce\nX-GNOME-Autostart-enabled=true\nTerminal=false\n")
                .arg(launcherPath()).toUtf8());
}

void MainWindow::setTrayEnabled(bool on) {
    QSettings().setValue("auto/tray", on);
    if (!on) { if (tray_) tray_->hide(); return; }
    if (!QSystemTrayIcon::isSystemTrayAvailable()) {
        statusBar()->showMessage(tr("No system tray found: on GNOME, the AppIndicator extension provides one."), 8000);
        return;
    }
    if (!tray_) {
        tray_ = new QSystemTrayIcon(windowIcon().isNull() ? QApplication::windowIcon() : windowIcon(), this);
        tray_->setToolTip(QStringLiteral("Wolf CE"));
        auto* menu = new QMenu(this);
        connect(menu, &QMenu::aboutToShow, this, [this, menu]() { fillTrayMenu(menu); });
        tray_->setContextMenu(menu);
        connect(tray_, &QSystemTrayIcon::messageClicked, this, [this]() {
            if (needsAccess_) askForMemoryAccess(); else showFromTray();
        });
        connect(tray_, &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason reason) {
            if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) showFromTray();
        });
    }
    tray_->show();
}

void MainWindow::showFromTray() {
    show();
    raise();
    activateWindow();
}

void MainWindow::fillTrayMenu(QMenu* menu) {
    menu->clear();
    menu->addAction(tr("Show Wolf CE"), this, &MainWindow::showFromTray);
    menu->addSeparator();
    menu->addAction(process_ ? tr("Attached: %1").arg(currentProcessName_) : tr("No game attached"))->setEnabled(false);
    // With a game: its favorites and whatever is on, nothing else.
    const QStringList favorites = process_ ? favoriteCheats(currentTablePath_) : QStringList();
    int listed = 0, more = 0;
    for (const auto& e : addressListModel_->entries()) {
        if (!process_ || e.autoAsmScript.isEmpty()) continue;
        if (!e.active && !favorites.contains(QString::number(e.id))) { ++more; continue; }
        if (listed >= 20) continue;
        const int row = addressListModel_->rowOfId(e.id);
        if (row < 0 || !(addressListModel_->flags(addressListModel_->index(row, 0)) & Qt::ItemIsEnabled)) continue;
        QAction* a = menu->addAction(e.description);
        a->setCheckable(true);
        a->setChecked(e.active);
        const int id = e.id;
        connect(a, &QAction::toggled, this, [this, id](bool checked) {
            const int r = addressListModel_->rowOfId(id);
            if (r >= 0) addressListModel_->setData(addressListModel_->index(r, 0), checked ? Qt::Checked : Qt::Unchecked, Qt::CheckStateRole);
        });
        ++listed;
    }
    if (process_ && more > 0)
        menu->addAction(tr("More cheats..."), this, [this]() { showFromTray(); showPage("game"); });
    menu->addSeparator();
    QAction* watch = menu->addAction(tr("Watch for my games"));
    watch->setCheckable(true);
    watch->setChecked(QSettings().value("auto/watch", false).toBool());
    connect(watch, &QAction::toggled, this, [](bool on) { QSettings().setValue("auto/watch", on); });
    QAction* login = menu->addAction(tr("Start at login"));
    login->setCheckable(true);
    login->setChecked(startsAtLogin());
    connect(login, &QAction::toggled, this, [this](bool on) { setStartAtLogin(on); });
    menu->addSeparator();
    menu->addAction(tr("Quit Wolf CE"), this, &MainWindow::quitApp);
}

// Quit for real, past the tray. Closing still offers to save the table: when
// the user cancels that, Wolf CE stays open.
void MainWindow::quitApp() {
    quitting_ = true;
    if (close()) qApp->quit();
    else quitting_ = false;
}

void MainWindow::quitFromSignal() {
    QSettings().sync();   // first, in case closing stops at a question
    quitApp();
}

bool MainWindow::hideToTray() {
    if (quitting_ || !tray_ || !tray_->isVisible()) return false;
    hide();
    if (!trayHintShown_) {
        trayHintShown_ = true;
        notify(tr("Still running"), tr("Wolf CE keeps watching for your games in the tray."));
    }
    return true;
}

// ── --launch: start a game as Wolf CE's child (no ptrace permission needed) ──
void MainWindow::launchGame(const QStringList& command, std::function<void()> onEnded) {
    if (command.isEmpty()) { if (onEnded) onEnded(); return; }
    auto* child = new QProcess(this);
    child->setProcessChannelMode(QProcess::ForwardedChannels);
    child->setProgram(command.first());
    child->setArguments(command.mid(1));
    QProcessEnvironment env = ce::gui::gameEnvironment();
    addOverlayEnvironment(env);   // the in-game overlay, when it is on
    child->setProcessEnvironment(env);
    connect(child, &QProcess::finished, this, [this, child, onEnded]() {
        launchedRoot_ = 0;
        child->deleteLater();
        // A launch handed over by a second start: that one waits, Wolf CE stays.
        if (onEnded) { onEnded(); return; }
        // Steam waits for the launched command: end with the game.
        quitting_ = true;
        close();
        qApp->quit();
    });
    child->start();
    if (!child->waitForStarted(10000)) {
        notify(tr("Could not start the game"), command.join(' '));
        if (onEnded) onEnded();
        return;
    }
    launchedRoot_ = (pid_t)child->processId();
    notify(tr("Game started"), tr("Wolf CE attaches when it has loaded."));
}

bool MainWindow::pressHotkey(const QString& keys) {
    // Read as a key sequence, so "ctrl+alt+shift+1" and "Ctrl+Alt+Shift+1" are the same.
    const QString wanted = QKeySequence(keys).toString(QKeySequence::PortableText);
    auto it = wanted.isEmpty() ? pressActions_.end() : pressActions_.find(wanted);
    if (it == pressActions_.end()) {
        statusBar()->showMessage(tr("No hotkey has the keys %1").arg(keys), 6000);
        return false;
    }
    const auto run = it.value();   // the action may rebuild the hotkeys
    run();
    return true;
}

void MainWindow::handleSecondStart(const QStringList& args, std::function<void()> onGameEnded) {
    const int launchAt = args.indexOf(QStringLiteral("--launch"));
    // "wolfce --press <keys>" from a desktop's own key binding: the hotkey's
    // action, and the window stays where it is.
    if (const int pressAt = args.indexOf(QStringLiteral("--press")); pressAt > 0 && (launchAt < 0 || pressAt < launchAt)) {
        if (pressAt + 1 < args.size()) pressHotkey(args.at(pressAt + 1));
        if (onGameEnded) onGameEnded();
        return;
    }
    // From the tray at login: nothing to show, this one already runs.
    if (!args.contains(QStringLiteral("--tray")) && launchAt < 0) {
        if (isMinimized()) showNormal();
        show();
        raise();
        activateWindow();
    }
    for (int i = 1; i < args.size() && (launchAt < 0 || i < launchAt); ++i) {
        const QString& arg = args.at(i);
        if (arg == QLatin1String("--trainer") && i + 1 < args.size()) {
            if (maybeSaveTable()) startTrainer(args.at(++i));
            else ++i;
        } else if (arg == QLatin1String("--pid") && i + 1 < args.size()) {
            bool ok = false;
            const long pid = args.at(++i).toLong(&ok);
            if (ok && pid > 0) attachToPid(static_cast<pid_t>(pid), QString());
        } else if (!arg.startsWith(QLatin1String("--")) && QFile::exists(arg)) {
            if (maybeSaveTable()) {   // a table opened from the file manager; a trainer opens as one
                if (isTrainerFile(arg)) startTrainer(arg);
                else loadTableFromPath(arg);
            }
        }
    }
    if (launchAt >= 0) {
        QStringList command = args.mid(launchAt + 1);
        if (!command.isEmpty() && command.first() == QLatin1String("--")) command.removeFirst();
        if (launchedRoot_) {
            notify(tr("A game is already running"), tr("Wolf CE starts one game at a time: %1").arg(command.join(' ')));
            if (onGameEnded) onGameEnded();
            return;
        }
        launchGame(command, onGameEnded ? onGameEnded : [] {});
    } else if (onGameEnded) {
        onGameEnded();
    }
}

void MainWindow::startAutomation() {
    auto* timer = new QTimer(this);
    connect(timer, &QTimer::timeout, this, &MainWindow::watchGames);
    timer->start(2500);
    if (QSettings().value("auto/tray", false).toBool()) setTrayEnabled(true);
}

} // namespace ce::gui

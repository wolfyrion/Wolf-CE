// MainWindow: the table checked against the running game version
// (core/game_build.hpp). After a table loads for a game, the game's build is
// fingerprinted; a build this table was not checked against yet gets every
// pattern checked in the background, and the result is kept per table and
// build, so a game update shows which cheats it broke.
#include <QAbstractButton>
#include <QCheckBox>
#include "core/script_versions.hpp"
#include "gui/mainwindow.hpp"

#include "core/game_build.hpp"
#include "core/ct_file_stream.hpp"
#include "core/table_repair.hpp"
#include "core/update_proof.hpp"
#include "core/base_signatures.hpp"
#include "core/pointer_table_repair.hpp"
#include "core/wce_file.hpp"
#include "platform/linux/linux_process.hpp"

#include <QApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSaveFile>
#include <QStatusBar>
#include <QVBoxLayout>
#include <QDateTime>
#include <QFileInfo>
#include <QPointer>
#include <QSettings>
#include <QTimer>

#include <sstream>
#include <thread>

namespace ce::gui {

QString tableSettingsKey(const QString& path);   // gui/wolf_auto.cpp

void MainWindow::checkTableForGameBuild(bool force) {
    if (!process_ || currentPid_ <= 0 || currentTablePath_.isEmpty() || buildCheck_.running) return;
    auto build = ce::gameBuild(*process_);
    if (!build) return;
    const CheatTable table = buildCheatTable();
    bool anyPattern = false;
    for (const auto& e : table.entries)
        if (QString::fromStdString(e.autoAsmScript).contains("aobscan", Qt::CaseInsensitive)) { anyPattern = true; break; }
    if (!anyPattern) return;

    const QString settingsKey = "tables/" + tableSettingsKey(currentTablePath_) + "/build/" + QString::fromStdString(build->program);
    QSettings s;
    const QString lastBuild = s.value(settingsKey + "/id").toString();
    const QString buildId = QString::fromStdString(build->id);
    buildCheck_.table = currentTablePath_;
    buildCheck_.program = QString::fromStdString(build->program);
    buildCheck_.label = QString::fromStdString(build->label());
    buildCheck_.before = s.value(settingsKey + "/label").toString();
    if (!force && lastBuild == buildId) {
        // This build was checked before: its result, without scanning again.
        buildCheck_.buildId = buildId;
        buildCheck_.patterns = s.value(settingsKey + "/patterns").toInt();
        buildCheck_.broken = s.value(settingsKey + "/broken").toStringList();
        buildCheck_.wrongRestore = s.value(settingsKey + "/wrongRestore").toStringList();
        buildCheck_.checkedAt = s.value(settingsKey + "/checked").toString();
        buildCheck_.repairable = s.value(settingsKey + "/repairable", -1).toInt();
        buildCheck_.updated = false;
        if (currentPageId() == "game") rebuildGamePage();
        return;
    }
    buildCheck_.running = true;
    // A result that came with a shared table was made on another PC, where the same
    // game version has another build id (it holds the file's time): not an update.
    buildCheck_.updated = !lastBuild.isEmpty() && lastBuild != buildId && !s.value(settingsKey + "/shared").toBool();
    if (currentPageId() == "game") rebuildGamePage();
    const pid_t pid = static_cast<pid_t>(currentPid_);
    QPointer<MainWindow> self(this);
    // Its own handle, so the scan never shares one with the GUI.
    const QString label = buildCheck_.label, before = buildCheck_.before;
    const QString tablePath = currentTablePath_;
    std::thread([self, pid, original = table, settingsKey, buildId, label, before, tablePath]() {
        std::vector<ce::BuildPatternCheck> checks;
        // A table that keeps scripts for several game versions: each cheat
        // takes the one that finds its code in this game, before the check.
        ce::CheatTable table = original;
        std::vector<ce::ScriptVersionSwitch> switched;
        try {
            ce::os::LinuxProcessHandle proc(pid);
            switched = ce::chooseScriptVersions(proc, table);
            checks = ce::checkTableInGame(proc, table);
        } catch (...) {}
        int patterns = 0, unreadable = 0;
        for (const auto& c : checks) {
            if (c.unreadable) ++unreadable;
            else if (!c.otherGame && c.matches >= 0) ++patterns;
        }
        QStringList broken;
        for (const auto& name : ce::brokenCheats(checks)) broken << QString::fromStdString(name);
        QStringList wrongRestore;
        for (const auto& name : ce::wrongRestoreCheats(checks)) wrongRestore << QString::fromStdString(name);
        // How many of the broken cheats a repaired copy would fix: known before anything is pressed.
        int repairable = -1;
        if (const auto brokenNames = ce::brokenCheats(checks); !brokenNames.empty())
            repairable = static_cast<int>(ce::repairedBrokenCheats(ce::repairTable(table, checks), brokenNames));
        // The scripts the switched cheats take, and the section that keeps the others.
        QList<std::tuple<int, QString, QString, QString>> taken;   // id, the new script, the earlier one, the label
        for (const auto& change : switched) {
            QString now, earlier;
            for (const auto& e : table.entries) if (e.id == change.recordId) now = QString::fromStdString(e.autoAsmScript);
            for (const auto& e : original.entries) if (e.id == change.recordId) earlier = QString::fromStdString(e.autoAsmScript);
            taken.append({change.recordId, now, earlier, QString::fromStdString(change.to)});
        }
        const std::string sections = table.rawSectionsXml;
        QMetaObject::invokeMethod(qApp, [self, settingsKey, buildId, label, before, patterns, broken, wrongRestore, unreadable, repairable,
                                         taken, sections, tablePath]() {
            if (!self) return;
            MainWindow& w = *self;
            w.buildCheck_.running = false;
            if (!taken.isEmpty() && w.currentTablePath_ == tablePath) w.applyScriptVersions(taken, sections);
            if (unreadable && !patterns) {
                // Nothing was read (no permission): no result, and none kept for this build.
                w.buildCheck_.buildId.clear();
                w.statusBar()->showMessage(tr("The table could not be checked against this game version: its memory "
                                              "could not be read."), 8000);
                if (w.currentPageId() == "game") w.rebuildGamePage();
                return;
            }
            w.buildCheck_.buildId = buildId;
            w.buildCheck_.patterns = patterns;
            w.buildCheck_.broken = broken;
            w.buildCheck_.wrongRestore = wrongRestore;
            w.buildCheck_.repairable = repairable;
            w.buildCheck_.checkedAt = QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm");
            QSettings s;
            s.setValue(settingsKey + "/id", buildId);
            s.setValue(settingsKey + "/label", label);
            s.remove(settingsKey + "/shared");   // from here on the result is this PC's own
            s.setValue(settingsKey + "/patterns", patterns);
            s.setValue(settingsKey + "/broken", broken);
            s.setValue(settingsKey + "/wrongRestore", wrongRestore);
            s.setValue(settingsKey + "/repairable", repairable);
            s.setValue(settingsKey + "/checked", w.buildCheck_.checkedAt);
            if (w.buildCheck_.updated && !broken.isEmpty())
                w.notify(tr("The game was updated"),
                         (!label.isEmpty() && !before.isEmpty() && label != before
                              ? tr("Now %1 (the table was last checked on %2). ").arg(label, before) : QString()) +
                         tr("%n cheat(s) of this table no longer find their code: %1", nullptr, static_cast<int>(broken.size()))
                             .arg(broken.mid(0, 5).join(", ")) +
                         (repairable > 0 ? QStringLiteral(" ") + tr("Repair a Copy on the Game page can fix %n of them.", nullptr, repairable)
                                         : QString()));
            // The repair, offered at once (not in the way: the window stays usable).
            if (w.buildCheck_.updated && !broken.isEmpty() && repairable > 0 && w.currentTablePath_ == tablePath) w.offerTableRepair(repairable, broken.size());
            if (w.currentPageId() == "game") w.rebuildGamePage();
        }, Qt::QueuedConnection);
    }).detach();
}

// The cheats that took another of their scripts for this game (a table
// that keeps scripts for several game versions): into the address list,
// with the section that keeps the others. All of them or none: a cheat
// whose script cannot be replaced now puts the earlier ones back.
void MainWindow::applyScriptVersions(const QList<std::tuple<int, QString, QString, QString>>& taken, const std::string& sections) {
    int done = 0;
    for (const auto& [id, now, earlier, label] : taken) {
        if (!addressListModel_->updateScriptEntryById(id, QString(), now)) break;
        ++done;
    }
    if (done != taken.size()) {
        for (int i = 0; i < done; ++i) addressListModel_->updateScriptEntryById(std::get<0>(taken[i]), QString(), std::get<2>(taken[i]));
        statusBar()->showMessage(tr("The table has scripts for this game version, but a cheat is busy: open the table again to use them."), 10000);
        return;
    }
    tableMetadata_.rawSectionsXml = sections;
    luaEngine_.setTableSections(sections);
    const QString label = std::get<3>(taken.first());
    statusBar()->showMessage(label.isEmpty()
        ? tr("%n cheat(s) use the script that fits this game version.", nullptr, static_cast<int>(taken.size()))
        : tr("%n cheat(s) use their script for %1.", nullptr, static_cast<int>(taken.size())).arg(label), 12000);
}

// After an update broke cheats that a repaired copy can fix: the repair, one click away.
void MainWindow::offerTableRepair(int repairable, int broken) {
    if (repairOffer_) repairOffer_->close();
    auto* box = new QMessageBox(QMessageBox::Information, tr("The game was updated"),
        tr("%n cheat(s) of this table no longer find their code in the new game version.", nullptr, broken), QMessageBox::NoButton, this);
    box->setInformativeText(tr("A repaired copy can fix %n of them. The table itself stays as it is.", nullptr, repairable));
    auto* repair = box->addButton(tr("Repair a Copy..."), QMessageBox::AcceptRole);
    box->addButton(tr("Later"), QMessageBox::RejectRole);
    box->setDefaultButton(repair);
    box->setAttribute(Qt::WA_DeleteOnClose);
    box->setModal(false);
    connect(box, &QMessageBox::buttonClicked, this, [this, box, repair](QAbstractButton* clicked) {
        if (clicked == repair) repairTableForGame();
    });
    repairOffer_ = box;
    box->show();
}

void MainWindow::repairTableForGame() {
    if (!process_ || currentPid_ <= 0 || currentTablePath_.isEmpty() || buildCheck_.running) return;
    const CheatTable table = buildCheatTable();
    for (const auto& e : table.entries)
        if (e.active && !e.autoAsmScript.empty()) {
            QMessageBox::information(this, tr("Repair a Copy"),
                                     tr("Switch the table's cheats off first, so the code they change is the game's own again."));
            return;
        }
    const pid_t pid = static_cast<pid_t>(currentPid_);
    const QString tablePath = currentTablePath_;
    QPointer<MainWindow> self(this);
    statusBar()->showMessage(tr("Looking for the closest code of each broken cheat and the moved base of each broken pointer..."));
    QApplication::setOverrideCursor(Qt::BusyCursor);
    std::thread([self, pid, table, tablePath]() {
        std::vector<ce::BuildPatternCheck> checks;
        auto repair = std::make_shared<ce::TableRepair>();
        bool read = false;
        try {
            ce::os::LinuxProcessHandle proc(pid);
            checks = ce::checkTableInGame(proc, table);
            *repair = ce::repairTable(table, checks);
            ce::addPointerRepairs(proc, *repair);   // and every broken pointer record
            read = true;
        } catch (...) {}   // the game ended: reported below
        QMetaObject::invokeMethod(qApp, [self, repair, tablePath, empty = !read]() {
            QApplication::restoreOverrideCursor();
            if (!self || self->currentTablePath_ != tablePath) return;
            self->statusBar()->clearMessage();
            if (empty) {
                QMessageBox::warning(self, tr("Repair a Copy"), tr("The game's memory could not be read."));
                return;
            }
            self->showTableRepair(*repair);
        }, Qt::QueuedConnection);
    }).detach();
}

// " (2.7.2.0)" where the game's program names its version, so the copy says
// which game version it is for; else " (repaired)".
QString MainWindow::repairedCopySuffix() {
    if (process_)
        if (const auto build = ce::gameBuild(*process_))
            if (const std::string version = ce::versionForFileName(build->version); !version.empty())
                return QStringLiteral(" (%1)").arg(QString::fromStdString(version));
    return tr(" (repaired)");
}

void MainWindow::showTableRepair(const ce::TableRepair& repair) {
    // The copy can keep the scripts it replaced, for the game version they
    // were written for: one table for both (core/script_versions.hpp).
    ce::CheatTable both = repair.table;
    const std::string earlier = buildCheck_.before.isEmpty() ? tr("before the update").toStdString() : buildCheck_.before.toStdString();
    const size_t kept = ce::keepScriptVersions(both, buildCheatTable(), earlier, buildCheck_.label.toStdString());
    reviewTableCopy(tr("Repair a Copy"), repair.table, !repair.changes.empty(), ce::repairReport(repair),
                    tr("A moved pattern finds the code the cheat was made for in most updates, but the game's "
                       "data may have changed too: test each repaired cheat, and keep the original table."),
                    tr("Save Repaired Copy..."), repairedCopySuffix(), kept ? &both : nullptr,
                    tr("Keep the earlier scripts in the copy too: it then works on both game versions (%n cheat(s))", nullptr,
                       static_cast<int>(kept)));
}

// Make Update-Proof Copy...: the records on a fixed module base use symbols
// that a script finds again from the game's code (core/update_proof.hpp).
void MainWindow::makeUpdateProofCopy() {
    if (!process_ || currentPid_ <= 0 || currentTablePath_.isEmpty()) {
        QMessageBox::information(this, tr("Make Update-Proof Copy"),
                                 tr("Open the table and attach to the game first: the game's code is read to find "
                                    "what points at each base."));
        return;
    }
    const CheatTable table = buildCheatTable();
    const pid_t pid = static_cast<pid_t>(currentPid_);
    const QString tablePath = currentTablePath_;
    QPointer<MainWindow> self(this);
    statusBar()->showMessage(tr("Reading the game's code for the instructions that read each base..."));
    QApplication::setOverrideCursor(Qt::BusyCursor);
    std::thread([self, pid, table, tablePath]() {
        auto result = std::make_shared<ce::UpdateProofResult>();
        bool read = true;
        try {
            ce::os::LinuxProcessHandle proc(pid);
            *result = ce::makeUpdateProof(proc, table);
        } catch (...) { read = false; }   // the game ended
        QMetaObject::invokeMethod(qApp, [self, result, tablePath, read]() {
            QApplication::restoreOverrideCursor();
            if (!self || self->currentTablePath_ != tablePath) return;
            self->statusBar()->clearMessage();
            if (!read) {
                QMessageBox::warning(self, tr("Make Update-Proof Copy"), tr("The game's memory could not be read."));
                return;
            }
            self->reviewTableCopy(tr("Make Update-Proof Copy"), result->table, !result->anchors.empty(),
                                  ce::updateProofReport(*result),
                                  tr("Each base is found from an instruction of the game that reads it. An update "
                                     "that changes that instruction needs a new copy: keep the original table."),
                                  tr("Save Update-Proof Copy..."), tr(" (update-proof)"));
        }, Qt::QueuedConnection);
    }).detach();
}

// Remember Bases for Repair...: a copy of the table that keeps, beside its
// plain addresses, the game's code that reads each base, so Repair a Copy...
// can move the records after an update (core/base_signatures.hpp).
void MainWindow::rememberBaseSignaturesCopy() {
    if (!process_ || currentPid_ <= 0 || currentTablePath_.isEmpty()) {
        QMessageBox::information(this, tr("Remember Bases for Repair"),
                                 tr("Open the table and attach to the game first, while the table works: the game's "
                                    "code that reads each base is remembered."));
        return;
    }
    const CheatTable table = buildCheatTable();
    const pid_t pid = static_cast<pid_t>(currentPid_);
    const QString tablePath = currentTablePath_;
    QPointer<MainWindow> self(this);
    statusBar()->showMessage(tr("Reading the game's code for the instructions that read each base..."));
    QApplication::setOverrideCursor(Qt::BusyCursor);
    std::thread([self, pid, table, tablePath]() {
        auto result = std::make_shared<ce::RememberBasesResult>();
        bool read = true;
        try {
            ce::os::LinuxProcessHandle proc(pid);
            *result = ce::rememberBaseSignatures(proc, table);
        } catch (...) { read = false; }   // the game ended
        QMetaObject::invokeMethod(qApp, [self, result, tablePath, read]() {
            QApplication::restoreOverrideCursor();
            if (!self || self->currentTablePath_ != tablePath) return;
            self->statusBar()->clearMessage();
            if (!read) {
                QMessageBox::warning(self, tr("Remember Bases for Repair"), tr("The game's memory could not be read."));
                return;
            }
            self->reviewTableCopy(tr("Remember Bases for Repair"), result->table, !result->added.empty(),
                                  ce::rememberBasesReport(*result),
                                  tr("The records keep their addresses; the copy also holds the code that reads each "
                                     "base. After a game update, Repair a Copy... uses it to move the records."),
                                  tr("Save Copy..."), tr(" (repairable)"));
        }, Qt::QueuedConnection);
    }).detach();
}

void MainWindow::reviewTableCopy(const QString& title, const ce::CheatTable& plainCopy, bool changed, const std::string& reportText,
                                 const QString& noteText, const QString& saveText, const QString& nameSuffix,
                                 const ce::CheatTable* withEarlier, const QString& earlierText) {
    QDialog dialog(this);
    dialog.setWindowTitle(title);
    auto* layout = new QVBoxLayout(&dialog);
    auto* intro = new QLabel(!changed
        ? tr("Nothing could be changed safely. What was found:")
        : tr("A copy of the table with these changes can be saved. The table itself stays as it is."));
    intro->setWordWrap(true);
    layout->addWidget(intro);
    auto* report = new QPlainTextEdit(QString::fromStdString(reportText));
    report->setReadOnly(true);
    report->setProperty("monospace", true);
    report->setLineWrapMode(QPlainTextEdit::WidgetWidth);
    layout->addWidget(report, 1);
    auto* note = new QLabel(noteText);
    note->setWordWrap(true);
    note->setProperty("secondary", true);
    layout->addWidget(note);
    QCheckBox* keepEarlier = nullptr;
    if (changed && withEarlier) {
        keepEarlier = new QCheckBox(earlierText);
        keepEarlier->setChecked(true);
        layout->addWidget(keepEarlier);
    }
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    QPushButton* save = nullptr;
    if (changed) {
        save = buttons->addButton(saveText, QDialogButtonBox::AcceptRole);
        save->setProperty("primary", true);
        save->setDefault(true);
    }
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    layout->addWidget(buttons);
    dialog.resize(QFontMetrics(report->font()).averageCharWidth() * 100, QFontMetrics(report->font()).height() * 30);
    if (dialog.exec() != QDialog::Accepted || !save) return;
    const ce::CheatTable& copy = keepEarlier && keepEarlier->isChecked() ? *withEarlier : plainCopy;

    QString saveTitle = saveText;
    saveTitle.remove("...");
    const QFileInfo info(currentTablePath_);
    const QString suffix = info.suffix().compare("wce", Qt::CaseInsensitive) == 0 ? "wce" : "CT";
    const QString path = QFileDialog::getSaveFileName(this, saveTitle,
        info.absoluteDir().filePath(info.completeBaseName() + nameSuffix + "." + suffix),
        tr("Cheat tables (*.CT *.ct *.wce)"));
    if (path.isEmpty()) return;
    if (QFileInfo(path).absoluteFilePath() == info.absoluteFilePath()) {
        QMessageBox::warning(this, saveTitle, tr("Choose another name: the original table is kept as it is."));
        return;
    }
    std::string text, error;
    bool ok = false;
    if (path.endsWith(".wce", Qt::CaseInsensitive)) {
        ok = ce::writeWce(copy, wceExtrasFor(path), text, &error);
    } else {
        std::ostringstream out;
        ok = ce::writeTableXml(copy, out);
        text = out.str();
    }
    QSaveFile file(path);
    file.setDirectWriteFallback(false);
    if (ok && file.open(QIODevice::WriteOnly)) {
        const QByteArray bytes = QByteArray::fromStdString(text);
        ok = file.write(bytes) == bytes.size() && file.commit();
        if (!ok) error = file.errorString().toStdString();
    } else if (ok) {
        ok = false;
        error = file.errorString().toStdString();
    }
    if (!ok) {
        QMessageBox::critical(this, saveTitle, tr("Could not save %1:\n%2").arg(path, QString::fromStdString(error)));
        return;
    }
    if (QMessageBox::question(this, saveTitle, tr("Saved %1. Open it now?").arg(QFileInfo(path).fileName()),
                              QMessageBox::Open | QMessageBox::Cancel, QMessageBox::Open) == QMessageBox::Open &&
        maybeSaveTable())
        loadTableFromPath(path);
}

} // namespace ce::gui

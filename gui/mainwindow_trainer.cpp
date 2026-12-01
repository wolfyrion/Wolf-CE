// MainWindow: sharing a table (core/table_share.hpp), exporting the picked
// cheats as a trainer (core/trainer_export.hpp), and trainer mode, which
// `wolfce --trainer file.wce` starts: only the Game page, attached to the
// trainer's game whenever it runs.
#include "gui/mainwindow.hpp"

#include "core/ct_file_stream.hpp"
#include "core/game_build.hpp"
#include "core/table_share.hpp"
#include "gui/table_browser.hpp"
#include "core/table_catalog.hpp"
#include "platform/linux/game_detect.hpp"
#include "core/trainer_export.hpp"
#include "core/trainer_pack.hpp"
#include "gui/secret_store.hpp"
#include "core/wce_file.hpp"
#include "gui/theme.hpp"
#include "platform/linux/process_watcher.hpp"

#include <QApplication>
#include <QButtonGroup>
#include <QCheckBox>
#include <QCoreApplication>
#include <QDate>
#include <QClipboard>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenuBar>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRadioButton>
#include <QSettings>
#include <QSaveFile>
#include <QStatusBar>
#include <QVBoxLayout>

#include <sstream>
#include <unistd.h>

namespace ce::gui {

namespace {

// Write a table as .wce or .CT, by the name's ending.
bool writeTableFile(const QString& path, const CheatTable& table, const ce::WceExtras& extras, QString& error) {
    std::string text, why;
    bool ok = false;
    if (path.endsWith(".wce", Qt::CaseInsensitive)) {
        ok = ce::writeWce(table, extras, text, &why);
    } else {
        std::ostringstream out;
        ok = ce::writeTableXml(table, out);
        text = out.str();
    }
    if (!ok) { error = why.empty() ? QObject::tr("Invalid table data.") : QString::fromStdString(why); return false; }
    QSaveFile file(path);
    file.setDirectWriteFallback(false);
    const QByteArray bytes = QByteArray::fromStdString(text);
    if (!file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size() || !file.commit()) {
        error = file.errorString();
        return false;
    }
    return true;
}

QString loginName() {
    const QString user = qEnvironmentVariable("USER");
    return user.isEmpty() ? QDir::home().dirName() : user;
}

} // namespace

// ── Share ──
// File > Browse Shared Tables...: the public list (gui/table_browser.hpp).
// A downloaded table is opened only on the user's yes, with what the review
// found in it shown first; its scripts ask before they run like any table's.
void MainWindow::onBrowseSharedTables() {
    // The open game, by everything it is known by: its program's names, and
    // from Steam its app ID and title.
    ce::RunningGame game;
    QString label;
    if (process_ && currentPid_ > 0) {
        game.processes = ce::os::processProgramNames(static_cast<pid_t>(currentPid_));
        if (const auto detected = ce::os::detectGame(static_cast<pid_t>(currentPid_))) {
            game.title = detected->title;
            game.steamAppId = std::strtoull(detected->appId.c_str(), nullptr, 10);
        }
        label = !game.title.empty() ? QString::fromStdString(game.title) : currentProcessName_;
    }
    auto* dialog = new TableBrowserDialog(game, label, this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    connect(dialog, &TableBrowserDialog::tableDownloaded, this, [this, dialog](const QString& path, const QString& review) {
        QMessageBox box(QMessageBox::Question, tr("Shared table"), tr("The table was saved as %1.").arg(path), QMessageBox::NoButton, dialog);
        box.setInformativeText(review.isEmpty()
                                   ? tr("Open it now? Its scripts ask before they run.")
                                   : tr("The check found this in it, and a person let it into the list anyway. Read it before you "
                                        "switch a cheat on:\n\n%1\nOpen it now?").arg(review));
        auto* open = box.addButton(tr("&Open"), QMessageBox::AcceptRole);
        box.addButton(tr("&Not Now"), QMessageBox::RejectRole);
        box.exec();
        if (box.clickedButton() == open) loadTableFromPath(path);
    });
    dialog->show();
    dialog->refreshOnOpen();
}

void MainWindow::onShareTable() {
    const CheatTable table = buildCheatTable();
    if (table.entries.empty()) {
        QMessageBox::information(this, tr("Share Table"), tr("The table is empty."));
        return;
    }
    const ce::ShareOptions options{QDir::homePath().toStdString(), loginName().toStdString()};
    const auto shared = ce::shareableTable(table, wceExtrasFor(currentTablePath_), options);
    const QString title = currentTablePath_.isEmpty() ? QString::fromStdString(table.gameName)
                                                      : QFileInfo(currentTablePath_).completeBaseName();
    const QString summary = QString::fromStdString(ce::shareSummary(shared.table, shared.extras, title.toStdString()));

    QDialog dialog(this);
    dialog.setWindowTitle(tr("Share Table"));
    auto* layout = new QVBoxLayout(&dialog);
    QString review;
    for (const auto& line : shared.changed) review += QString::fromStdString(line) + "\n";
    if (review.isEmpty()) review = tr("Nothing personal was found in the notes and names.") + "\n";
    if (!shared.warnings.empty()) {
        review += "\n" + tr("Look at these before sharing (scripts are not changed):") + "\n";
        for (const auto& line : shared.warnings) review += "  " + QString::fromStdString(line) + "\n";
    }
    // What the shared tables list's review will say (core/table_catalog), so
    // the sharer knows before sending it.
    const ce::TableReview listReview = ce::reviewTableScripts(shared.table);
    review += "\n";
    if (listReview.clean()) {
        review += tr("For the shared tables list (File > Browse Shared Tables...): its check finds nothing to hold this table for.") + "\n";
    } else {
        review += tr("For the shared tables list (File > Browse Shared Tables...): its check will hold this table until a person has read it, for:") + "\n";
        for (const auto& finding : listReview.findings)
            review += QStringLiteral("  %1: %2\n").arg(QString::fromStdString(finding.where), QString::fromStdString(finding.detail));
    }
    auto* intro = new QLabel(tr("The copy for sharing, compared with your table:"));
    intro->setWordWrap(true);
    layout->addWidget(intro);
    auto* reviewText = new QPlainTextEdit(review);
    reviewText->setObjectName("shareReview");
    reviewText->setReadOnly(true);
    layout->addWidget(reviewText, 1);
    layout->addWidget(new QLabel(tr("A summary to post with it:")));
    auto* summaryText = new QPlainTextEdit(summary);
    summaryText->setObjectName("shareSummary");
    summaryText->setProperty("monospace", true);
    layout->addWidget(summaryText, 1);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto* copy = buttons->addButton(tr("Copy Summary"), QDialogButtonBox::ActionRole);
    auto* save = buttons->addButton(tr("Save Copy for Sharing..."), QDialogButtonBox::AcceptRole);
    save->setProperty("primary", true);
    save->setDefault(true);
    connect(copy, &QPushButton::clicked, &dialog, [summaryText]() { QApplication::clipboard()->setText(summaryText->toPlainText()); });
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    dialog.resize(QFontMetrics(font()).averageCharWidth() * 90, QFontMetrics(font()).height() * 28);
    if (dialog.exec() != QDialog::Accepted) return;

    const QString base = ce::safeFileName((title.isEmpty() ? tr("Cheat table") : title).toStdString()).c_str();
    const QString path = QFileDialog::getSaveFileName(this, tr("Save Copy for Sharing"),
        QDir::home().filePath(base + ".wce"), tr("Wolf CE table (*.wce);;Cheat Engine table (*.CT)"));
    if (path.isEmpty()) return;
    QString error;
    if (!writeTableFile(path, shared.table, shared.extras, error)) {
        QMessageBox::critical(this, tr("Share Table"), tr("Could not save %1:\n%2").arg(path, error));
        return;
    }
    QApplication::clipboard()->setText(summaryText->toPlainText());
    statusBar()->showMessage(tr("Saved %1 for sharing; the summary is on the clipboard.").arg(QFileInfo(path).fileName()), 8000);
}

// ── Signing keys and signers ──
namespace {

const char* kKeyAccount = "trainer-signing-key";

// The signing key kept in the keyring (made the first time someone signs).
bool signingKey(ce::sign::SecretKey& secret, QString& author, bool make, QString* error) {
    ce::gui::SecretStore store(kKeyAccount);
    if (auto text = store.lookup(error)) {
        std::string name;
        if (ce::sign::parseKeyText(text->toStdString(), secret, name)) { author = QString::fromStdString(name); return true; }
    }
    if (!make) return false;
    std::string why;
    auto pair = ce::sign::generate(&why);
    if (!pair) { if (error) *error = QString::fromStdString(why); return false; }
    secret = pair->secretKey;
    store.store(QString::fromStdString(ce::sign::keyText(secret, author.toStdString())), error);   // kept in memory if no keyring
    return true;
}

// Trust on first use: the key each signer name came with before. A name seen
// with another key is the warning that matters (someone signing as "wolf").
QString signerNote(const QString& author, const QString& fingerprint, bool valid, bool* warn) {
    if (author.isEmpty() || fingerprint.isEmpty()) return {};
    QSettings s;
    const QString settingsKey = "trainers/signers/" + author.toLower().toUtf8().toHex();
    const QString known = s.value(settingsKey).toString();
    if (known.isEmpty()) {
        if (valid) s.setValue(settingsKey, fingerprint);
        return QObject::tr("This is the first trainer you open from %1 with this key.").arg(author);
    }
    if (known == fingerprint) return QObject::tr("You opened trainers from %1 with this key before.").arg(author);
    if (warn) *warn = true;
    return QObject::tr("Warning: trainers that call themselves %1 came with another key before (%2). This may be someone else.")
        .arg(author, known);
}

QString runnerPath() { return QString::fromStdString(ce::findTrainerRunner(QCoreApplication::applicationDirPath().toStdString())); }

} // namespace

bool MainWindow::isTrainerFile(const QString& path) {
    if (!path.endsWith(".wce", Qt::CaseInsensitive)) return false;
    CheatTable table;
    ce::WceExtras extras;
    return ce::loadWce(path.toStdString(), table, extras) && !extras.trainer.title.empty();
}

// ── Export a trainer ──
void MainWindow::onExportTrainer() {
    const CheatTable table = buildCheatTable();
    if (table.entries.empty()) {
        QMessageBox::information(this, tr("Export Trainer"), tr("The table is empty."));
        return;
    }
    const std::set<int> elsewhere = process_ ? cheatsForOtherGames() : std::set<int>{};
    const auto plans = ce::planTrainerCheats(table);
    const QString runner = runnerPath();
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Export Trainer"));
    auto* layout = new QVBoxLayout(&dialog);
    auto* asWce = new QRadioButton(tr("Wolf CE trainer (.wce): every cheat works; it opens in Wolf CE"));
    auto* asProgram = new QRadioButton(tr("Program: runs without Wolf CE; values and byte patches only"));
    asWce->setObjectName("trainerKindWce");
    asProgram->setObjectName("trainerKindProgram");
    asWce->setChecked(true);
    if (runner.isEmpty()) {
        asProgram->setEnabled(false);
        asProgram->setToolTip(tr("Wolf CE's trainer runner (wolfce-trainer-runner) is not installed next to Wolf CE."));
    }
    auto* kinds = new QButtonGroup(&dialog);
    kinds->addButton(asWce);
    kinds->addButton(asProgram);
    layout->addWidget(asWce);
    layout->addWidget(asProgram);
    auto* form = new QFormLayout;
    const QString defaultTitle = !currentTablePath_.isEmpty() ? QFileInfo(currentTablePath_).completeBaseName()
                               : QString::fromStdString(table.gameName);
    auto* title = new QLineEdit(defaultTitle);
    title->setObjectName("trainerTitle");
    form->addRow(tr("Name:"), title);
    layout->addLayout(form);
    auto* list = new QListWidget;
    list->setObjectName("trainerCheats");
    // A .wce takes top-level records (a group brings everything under it); a
    // program takes each cheat it can do, and says why it leaves the others.
    auto fill = [&, list, asProgram]() {
        list->clear();
        if (!asProgram->isChecked()) {
            for (const auto& e : table.entries) {
                if (e.parentId >= 0) continue;
                auto* item = new QListWidgetItem(QString::fromStdString(e.description) +
                                                 (e.hotkeyKeys.empty() ? QString() : "   [" + QString::fromStdString(e.hotkeyKeys) + "]"));
                item->setData(Qt::UserRole, e.id);
                item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
                item->setCheckState(elsewhere.count(e.id) ? Qt::Unchecked : Qt::Checked);
                list->addItem(item);
            }
            return;
        }
        for (const auto& p : plans) {
            const bool can = p.support.kind != ce::TrainerCheatSupport::Kind::Unsupported;
            auto* item = new QListWidgetItem(QString::fromStdString(p.support.name) +
                                             (p.hotkey.empty() ? QString() : "   [" + QString::fromStdString(p.hotkey) + "]") +
                                             (can ? QString() : "   " + tr("(left out: %1)").arg(QString::fromStdString(p.support.reason))));
            item->setData(Qt::UserRole, p.support.recordId);
            item->setFlags(can ? item->flags() | Qt::ItemIsUserCheckable : item->flags() & ~Qt::ItemIsEnabled);
            if (can) item->setCheckState(elsewhere.count(p.support.recordId) ? Qt::Unchecked : Qt::Checked);
            list->addItem(item);
        }
    };
    fill();
    connect(asProgram, &QRadioButton::toggled, &dialog, [fill](bool) { fill(); });
    layout->addWidget(list, 1);
    // Signing: the key lives in the keyring and is made the first time.
    ce::sign::SecretKey secret{};
    QString author;
    const bool haveKey = ce::sign::available() && signingKey(secret, author, false, nullptr);
    if (author.isEmpty()) author = loginName();
    auto* signRow = new QHBoxLayout;
    auto* sign = new QCheckBox(tr("Sign it as"));
    sign->setObjectName("trainerSign");
    auto* signer = new QLineEdit(author);
    signer->setObjectName("trainerSigner");
    signRow->addWidget(sign);
    signRow->addWidget(signer, 1);
    layout->addLayout(signRow);
    const auto publicKey = haveKey ? ce::sign::publicKeyOf(secret) : std::nullopt;
    auto* keyNote = new QLabel(!ce::sign::available() ? tr("This Wolf CE was built without OpenSSL, so it cannot sign.")
                               : publicKey ? tr("Your key: %1").arg(QString::fromStdString(ce::sign::fingerprint(*publicKey)))
                                           : tr("A signing key is made the first time you sign; it is kept in your keyring."));
    keyNote->setProperty("secondary", true);
    keyNote->setWordWrap(true);
    layout->addWidget(keyNote);
    sign->setEnabled(ce::sign::available());
    sign->setChecked(ce::sign::available());
    auto* rule = new QLabel(tr("Others can check a trainer before using it: a .wce shows its signer when it opens, and "
                               "File > Check a Trainer... checks a program."));
    rule->setWordWrap(true);
    rule->setProperty("secondary", true);
    layout->addWidget(rule);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
    auto* make = buttons->addButton(tr("Export..."), QDialogButtonBox::AcceptRole);
    make->setProperty("primary", true);
    make->setDefault(true);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    dialog.resize(QFontMetrics(font()).averageCharWidth() * 80, QFontMetrics(font()).height() * 32);
    if (dialog.exec() != QDialog::Accepted) return;

    std::vector<int> picked;
    for (int i = 0; i < list->count(); ++i)
        if ((list->item(i)->flags() & Qt::ItemIsEnabled) && list->item(i)->checkState() == Qt::Checked)
            picked.push_back(list->item(i)->data(Qt::UserRole).toInt());
    if (picked.empty()) {
        QMessageBox::information(this, tr("Export Trainer"), tr("Pick at least one cheat."));
        return;
    }
    QString error;
    const bool signIt = sign->isChecked();
    author = signer->text().trimmed();
    if (signIt) {
        QString storedAuthor;
        if (!signingKey(secret, storedAuthor, true, &error)) {
            QMessageBox::critical(this, tr("Export Trainer"), tr("Could not get a signing key: %1").arg(error));
            return;
        }
        if (storedAuthor != author)   // the name goes with the key from now on
            ce::gui::SecretStore(kKeyAccount).store(QString::fromStdString(ce::sign::keyText(secret, author.toStdString())), &error);
    }
    std::vector<std::string> programs;
    if (process_)
        if (auto program = ce::gameProgram(process_->modules())) programs = {program->name};
    const QString name = QString::fromStdString(ce::safeFileName(title->text().trimmed().toStdString()));
    std::string why;
    if (asWce->isChecked()) {
        ce::TrainerOptions options;
        options.title = title->text().trimmed().toStdString();
        options.cheats = picked;
        options.programs = programs;
        if (signIt) options.author = author.toStdString();
        const auto package = ce::makeTrainer(table, wceExtrasFor(currentTablePath_), options);
        const QString path = QFileDialog::getSaveFileName(this, tr("Export Trainer"), QDir::home().filePath(name + tr(" Trainer") + ".wce"),
                                                          tr("Wolf CE trainer (*.wce)"));
        if (path.isEmpty()) return;
        if (!ce::saveTrainer(path.toStdString(), package, signIt ? &secret : nullptr, &why)) {
            QMessageBox::critical(this, tr("Export Trainer"), tr("Could not write the trainer:\n%1").arg(QString::fromStdString(why)));
            return;
        }
        QMessageBox::information(this, tr("Export Trainer"),
                                 tr("Saved %1. It opens in Wolf CE as a trainer (a double-click on the file, or wolfce --trainer).%2")
                                     .arg(QFileInfo(path).fileName(), signIt ? QString() : tr(" It is not signed.")));
        return;
    }
    ce::TrainerPackOptions options;
    options.title = title->text().trimmed().toStdString();
    options.cheats = picked;
    options.programs = programs;
    options.made = QDate::currentDate().toString(Qt::ISODate).toStdString();
#ifdef CECORE_VERSION
    options.wolfce = CECORE_VERSION;
#endif
    if (signIt) options.author = author.toStdString();
    std::vector<ce::TrainerCheatSupport> leftOut;
    const auto data = ce::makeTrainerData(table, options, &leftOut);
    const QString path = QFileDialog::getSaveFileName(this, tr("Export Trainer"), QDir::home().filePath(name + tr(" Trainer")));
    if (path.isEmpty()) return;
    if (!ce::packTrainerProgram(runner.toStdString(), data, signIt ? &secret : nullptr, path.toStdString(), &why)) {
        QMessageBox::critical(this, tr("Export Trainer"), tr("Could not write the trainer:\n%1").arg(QString::fromStdString(why)));
        return;
    }
    QMessageBox::information(this, tr("Export Trainer"),
                             tr("Saved the program %1 with %n cheat(s). It runs in a terminal and asks before it changes the game; "
                                "anyone can check it first with File > Check a Trainer....", nullptr, static_cast<int>(data.cheats.size()))
                                 .arg(QFileInfo(path).fileName()));
}

// ── Check a trainer ──
QString MainWindow::checkTrainerReport(const QString& path) {
    if (path.endsWith(".wce", Qt::CaseInsensitive)) {
        CheatTable table;
        ce::WceExtras extras;
        std::string error;
        if (!ce::loadWce(path.toStdString(), table, extras, &error))
            return tr("This is not a valid Wolf CE table: %1").arg(QString::fromStdString(error));
        const auto sig = ce::checkWceSignature(table, extras);
        QString out;
        if (sig.isSigned && !sig.valid) out = tr("CHANGED AFTER SIGNING: its cheats are not what was signed. Do not open it as a trainer.");
        else if (!sig.isSigned) out = tr("Not signed: anyone could have made or changed it. Its scripts ask before they run.");
        else out = tr("Signed and unchanged. Open it if you trust the signer; its scripts still ask before they run.");
        out += "\n\n" + tr("Title: %1").arg(extras.trainer.title.empty() ? tr("(a table, not a trainer)") : QString::fromStdString(extras.trainer.title));
        if (sig.isSigned) {
            out += "\n" + tr("Signed by key %1").arg(QString::fromStdString(sig.fingerprint));
            if (!sig.author.empty()) out += ", " + tr("which calls itself %1").arg(QString::fromStdString(sig.author));
            if (sig.valid) out += "\n" + signerNote(QString::fromStdString(sig.author), QString::fromStdString(sig.fingerprint), true, nullptr);
        }
        QStringList programs;
        for (const auto& p : extras.trainer.programs) programs << QString::fromStdString(p);
        out += "\n" + tr("For: %1").arg(programs.isEmpty() ? tr("(no program named)") : programs.join(", "));
        out += "\n" + tr("%n record(s); it is a Wolf CE table, which runs inside Wolf CE.", nullptr, static_cast<int>(table.entries.size()));
        return out;
    }
    const auto check = ce::checkTrainerProgram(path.toStdString(), runnerPath().toStdString());
    QString out = QString::fromStdString(ce::trainerCheckReport(check));
    if (check.isTrainer && check.isSigned && check.signatureValid)
        out += "\n" + signerNote(QString::fromStdString(check.data.author), QString::fromStdString(check.fingerprint), true, nullptr);
    return out;
}

void MainWindow::onCheckTrainer() {
    const QString path = QFileDialog::getOpenFileName(this, tr("Check a Trainer"), QDir::homePath(),
                                                      tr("Trainers (*.wce *);;All files (*)"));
    if (path.isEmpty()) return;
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Check a Trainer"));
    auto* layout = new QVBoxLayout(&dialog);
    auto* name = new QLabel(QFileInfo(path).fileName());
    layout->addWidget(name);
    auto* text = new QPlainTextEdit(checkTrainerReport(path));
    text->setObjectName("trainerReport");
    text->setReadOnly(true);
    layout->addWidget(text, 1);
    auto* note = new QLabel(tr("Checking reads the file; nothing in it runs."));
    note->setProperty("secondary", true);
    layout->addWidget(note);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    dialog.resize(QFontMetrics(font()).averageCharWidth() * 90, QFontMetrics(font()).height() * 26);
    dialog.exec();
}

// ── Trainer mode ──
void MainWindow::startTrainer(const QString& path) {
    CheatTable table;
    ce::WceExtras extras;
    std::string error;
    if (!ce::loadWce(path.toStdString(), table, extras, &error)) {
        QMessageBox::warning(this, tr("Trainer"), tr("Could not open the trainer %1:\n%2").arg(path, QString::fromStdString(error)));
        return;
    }
    const auto sig = ce::checkWceSignature(table, extras);
    if (sig.isSigned && !sig.valid) {
        QMessageBox::critical(this, tr("Trainer"),
                              tr("%1 was changed after it was signed, so it is not what its author made. It is not opened.")
                                  .arg(QFileInfo(path).fileName()));
        return;
    }
    bool warn = !sig.isSigned;
    QString signer = sig.isSigned ? tr("Signed by key %1%2.").arg(QString::fromStdString(sig.fingerprint),
                                                                 sig.author.empty() ? QString() : tr(" (%1)").arg(QString::fromStdString(sig.author)))
                                  : tr("Not signed: anyone could have made or changed it.");
    if (sig.isSigned) signer += " " + signerNote(QString::fromStdString(sig.author), QString::fromStdString(sig.fingerprint), true, &warn);
    // Its scripts read only files in its own folder, from the moment it loads.
    luaEngine_.setFileReadRoot(QFileInfo(path).absolutePath().toStdString());
    loadTableFromPath(path);
    if (QFileInfo(currentTablePath_) != QFileInfo(path)) {   // not loaded
        luaEngine_.setFileReadRoot({});
        return;
    }
    trainer_.active = true;
    trainer_.path = path;
    trainer_.signer = signer;
    trainer_.warn = warn;
    trainer_.title = QString::fromStdString(extras.trainer.title.empty() ? QFileInfo(path).completeBaseName().toStdString()
                                                                       : extras.trainer.title);
    trainer_.programs.clear();
    for (const auto& p : extras.trainer.programs) trainer_.programs << QString::fromStdString(p);
    if (auto* nav = findChild<QFrame*>("wolfNav")) nav->hide();
    menuBar()->hide();
    showPage("game");
    resize(std::max(480, fontMetrics().averageCharWidth() * 64), std::max(560, fontMetrics().height() * 34));
    updateWindowTitle();
    if (!process_) watchForTrainerGame();
}

void MainWindow::leaveTrainerMode() {
    if (!trainer_.active) return;
    trainer_.active = false;
    luaEngine_.setFileReadRoot({});
    if (processWatcher_) stopProcessWatch();
    if (auto* nav = findChild<QFrame*>("wolfNav")) nav->show();
    menuBar()->show();
    updateWindowTitle();
    if (currentPageId() == "game") rebuildGamePage();
}

void MainWindow::watchForTrainerGame() {
    if (!trainer_.active || process_ || trainer_.programs.isEmpty()) return;
    stopProcessWatch();
    processWatcher_ = std::make_unique<os::ProcessWatcher>();
    const quint64 watch = processWatch_;
    // The first program the trainer names (a table for two games names both; the
    // watcher takes one name, and the first is the one the cheats were made with).
    processWatcher_->start(trainer_.programs.first().toStdString(),
        [this, watch](pid_t pid, const std::string& name) {
            if (pid == ::getpid()) return;
            QMetaObject::invokeMethod(this, [this, pid, name, watch]() {
                autoAttach(pid, QString::fromStdString(name), watch);
            }, Qt::QueuedConnection);
        }, 1000, /*alsoRunning=*/true);
    statusBar()->showMessage(tr("Waiting for %1...").arg(trainer_.programs.first()));
    if (currentPageId() == "game") rebuildGamePage();
}

} // namespace ce::gui

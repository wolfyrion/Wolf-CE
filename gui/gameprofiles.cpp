#include "gui/gameprofiles.hpp"
#include "gui/theme.hpp"

#include "core/modding_guide.hpp"
#include "platform/process_api.hpp"

#include <QFile>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QClipboard>
#include <QGuiApplication>
#include <QPushButton>
#include <QSplitter>
#include <QTextBrowser>
#include <QVBoxLayout>

namespace ce::gui {

namespace {
QString esc(const std::string& text) { return QString::fromStdString(text).toHtmlEscaped(); }
}

GameProfilesWindow::GameProfilesWindow(ce::ProcessHandle* proc, const QString& folder, QWidget* parent)
    : QMainWindow(parent), proc_(proc), folder_(folder) {
    setWindowTitle(tr("Game Profiles"));
    resize(860, 560);
    auto* central = new QWidget;
    auto* v = new QVBoxLayout(central);
    auto* intro = new QLabel(tr("What Wolf CE knows about changing a game's look: where to change it in the game, "
                                "whether online play has anti-cheat, the mod tools people use, and the look fields found "
                                "so far. Profiles marked untested were not checked on the game yet. Only use Wolf CE "
                                "in single-player and offline play."));
    intro->setWordWrap(true);
    v->addWidget(intro);
    auto* split = new QSplitter;
    list_ = new QListWidget;
    list_->setAccessibleName(tr("Game profiles"));
    setEmptyHint(list_, tr("No profiles."));
    details_ = new QTextBrowser;
    details_->setAccessibleName(tr("Profile details"));
    details_->setOpenLinks(false);
    split->addWidget(list_);
    split->addWidget(details_);
    split->setStretchFactor(1, 2);
    split->setSizes({320, 540});   // the longest names fit without a scroll bar
    v->addWidget(split, 1);
    auto* row = new QHBoxLayout;
    auto* open = new QPushButton(tr("Open Appearance Finder"));
    open->setProperty("primary", true);
    open->setToolTip(tr("Search the open game for this profile's look fields first"));
    connect(open, &QPushButton::clicked, this, [this] { if (const auto* p = current()) emit openFinderRequested(*p); });
    row->addWidget(open);
    row->addStretch();
    auto* importButton = new QPushButton(tr("Import..."));
    importButton->setToolTip(tr("Check and add a profile file someone shared"));
    connect(importButton, &QPushButton::clicked, this, [this] {
        const QString path = QFileDialog::getOpenFileName(this, tr("Import a game profile"), QString(), tr("Game profiles (*.json)"));
        if (!path.isEmpty()) importFile(path);
    });
    row->addWidget(importButton);
    auto* exportButton = new QPushButton(tr("Export..."));
    exportButton->setToolTip(tr("Write the selected profile to a file to share"));
    connect(exportButton, &QPushButton::clicked, this, [this] {
        const auto* p = current();
        if (!p) return;
        const QString path = QFileDialog::getSaveFileName(this, tr("Export the game profile"),
                                                          QString::fromStdString(p->id) + ".json", tr("Game profiles (*.json)"));
        if (!path.isEmpty()) exportTo(path);
    });
    row->addWidget(exportButton);
    auto* copyButton = new QPushButton(tr("Copy as Text"));
    copyButton->setToolTip(tr("Copy the selected profile, to paste into a message or a forum post"));
    connect(copyButton, &QPushButton::clicked, this, [this] {
        const QString text = currentAsText();
        if (text.isEmpty()) return;
        QGuiApplication::clipboard()->setText(text);
        status_->setText(tr("Copied %1. Paste it anywhere; Paste Profile here adds it on another PC.")
                             .arg(QString::fromStdString(current()->name)));
    });
    row->addWidget(copyButton);
    auto* pasteButton = new QPushButton(tr("Paste Profile"));
    pasteButton->setToolTip(tr("Add a profile someone sent as text (it is checked first)"));
    connect(pasteButton, &QPushButton::clicked, this, [this] { importText(QGuiApplication::clipboard()->text()); });
    row->addWidget(pasteButton);
    v->addLayout(row);
    auto* second = new QHBoxLayout;
    auto* newButton = new QPushButton(tr("New from This Game"));
    newButton->setToolTip(tr("Make a profile for the open game from the names of its files: engine, programs, anti-cheat"));
    newButton->setEnabled(proc_ != nullptr);
    connect(newButton, &QPushButton::clicked, this, [this] { newFromGame(); });
    second->addWidget(newButton);
    second->addStretch(1);
    v->addLayout(second);
    status_ = new QLabel;
    status_->setWordWrap(true);
    v->addWidget(status_);
    setCentralWidget(central);
    connect(list_, &QListWidget::currentRowChanged, this, &GameProfilesWindow::showCurrent);
    reload();
    if (proc_)
        if (const auto* match = ce::matchGameProfile(profiles_, *proc_)) {
            select(QString::fromStdString(match->id));
            status_->setText(tr("The open game's profile is chosen."));
        }
}

void GameProfilesWindow::reload() {
    std::vector<std::string> problems;
    profiles_ = ce::allGameProfiles(folder_.toStdString(), &problems);
    const QString keep = current() ? QString::fromStdString(current()->id) : QString();
    list_->clear();
    for (const auto& p : profiles_)
        list_->addItem(QString::fromStdString(p.name) + (p.tested() ? QString() : tr("  (untested)")));
    if (!keep.isEmpty()) select(keep);
    else if (!profiles_.empty()) list_->setCurrentRow(0);
    QStringList lines;
    for (const auto& problem : problems) lines << QString::fromStdString(problem);
    status_->setText(lines.isEmpty() ? tr("%n profile(s). Your own and imported ones are in %1.", nullptr,
                                          static_cast<int>(profiles_.size())).arg(folder_)
                                     : tr("Not loaded: %1").arg(lines.join(QStringLiteral("; "))));
}

const ce::GameProfile* GameProfilesWindow::current() const {
    const int row = list_ ? list_->currentRow() : -1;
    return row >= 0 && row < static_cast<int>(profiles_.size()) ? &profiles_[static_cast<size_t>(row)] : nullptr;
}

bool GameProfilesWindow::select(const QString& id) {
    for (size_t i = 0; i < profiles_.size(); ++i)
        if (QString::fromStdString(profiles_[i].id) == id) { list_->setCurrentRow(static_cast<int>(i)); return true; }
    return false;
}

void GameProfilesWindow::showCurrent() {
    const auto* p = current();
    if (!p) { details_->clear(); return; }
    QString html = QStringLiteral("<h2>%1</h2>").arg(esc(p->name));
    html += QStringLiteral("<p>%1 · %2</p>").arg(esc(p->engine.empty() ? std::string("engine unknown") : p->engine),
                                                p->tested() ? tr("tested") : tr("untested: not checked on the game yet"));
    if (const std::string warning = ce::antiCheatWarning(*p); !warning.empty())
        html += QStringLiteral("<p><b>%1</b></p>").arg(tr("Warning: %1").arg(esc(warning)));
    else if (!p->offline.empty())
        html += QStringLiteral("<p>%1</p>").arg(esc(p->offline));
    if (!p->whereToChange.empty()) html += QStringLiteral("<p><b>%1</b> %2</p>").arg(tr("Change the look:"), esc(p->whereToChange));
    html += QStringLiteral("<p><b>%1</b> %2</p>").arg(tr("How to find it:"),
        p->finder == "names" ? tr("Appearance Finder, By Name.")
        : p->finder == "both" ? tr("Appearance Finder, By Name (where Wolf CE reads the engine) or Spot What Changed.")
                              : tr("Appearance Finder, Spot What Changed."));
    if (!p->looks.empty()) {
        html += QStringLiteral("<p><b>%1</b></p><ul>").arg(tr("Look fields found so far:"));
        for (const auto& look : p->looks)
            html += QStringLiteral("<li>%1: %2.%3</li>").arg(esc(look.part), esc(look.className), esc(look.field));
        html += QStringLiteral("</ul>");
    }
    if (!p->tools.empty()) {
        html += QStringLiteral("<p><b>%1</b></p><ul>").arg(tr("Mod tools for this game:"));
        for (const auto& tool : p->tools)
            html += QStringLiteral("<li>%1 (%2)%3</li>").arg(esc(tool.name), esc(tool.kind),
                                                              tool.note.empty() ? QString() : QStringLiteral(": ") + esc(tool.note));
        html += QStringLiteral("</ul>");
    }
    for (const auto& note : p->notes) html += QStringLiteral("<p>%1</p>").arg(esc(note));
    if (const auto* section = ce::guideSectionForEngine(p->engine))
        html += QStringLiteral("<p>%1</p>").arg(tr("More in Game Engines > Modding Guide..., \"%1\".").arg(esc(section->title)));
    details_->setHtml(html);
}

bool GameProfilesWindow::importFile(const QString& path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > static_cast<qint64>(ce::kMaxProfileBytes)) {
        status_->setText(tr("Cannot read %1 (or it is larger than 256 KiB).").arg(path));
        return false;
    }
    auto profile = ce::parseGameProfile(file.readAll().toStdString());
    if (!profile) { status_->setText(tr("Not a game profile: %1").arg(QString::fromStdString(profile.error()))); return false; }
    auto saved = ce::saveGameProfile(folder_.toStdString(), *profile);
    if (!saved) { status_->setText(QString::fromStdString(saved.error())); return false; }
    reload();
    select(QString::fromStdString(profile->id));
    status_->setText(tr("Imported %1.").arg(QString::fromStdString(profile->name)));
    return true;
}

bool GameProfilesWindow::newFromGame() {
    if (!proc_) { status_->setText(tr("Open a game first: the profile is made from its files.")); return false; }
    if (const auto* have = ce::matchGameProfile(profiles_, *proc_)) {
        select(QString::fromStdString(have->id));
        status_->setText(tr("This game has a profile already: %1.").arg(QString::fromStdString(have->name)));
        return false;
    }
    auto made = ce::profileFromProcess(*proc_);
    if (!made) { status_->setText(tr("Could not tell which of the open program's files is the game.")); return false; }
    auto saved = ce::saveGameProfile(folder_.toStdString(), *made);
    if (!saved) { status_->setText(QString::fromStdString(saved.error())); return false; }
    reload();
    select(QString::fromStdString(made->id));
    status_->setText(tr("Made a profile for %1 from the names of its files (engine: %2). It is untested: check it in the game, "
                        "then add where the look is changed.")
                         .arg(QString::fromStdString(made->name),
                              made->engine.empty() ? tr("not one Wolf CE knows by its files") : QString::fromStdString(made->engine)));
    return true;
}

QString GameProfilesWindow::currentAsText() const {
    const auto* p = current();
    return p ? QString::fromStdString(ce::writeGameProfile(*p)) : QString();
}

bool GameProfilesWindow::importText(const QString& text) {
    const QByteArray bytes = text.trimmed().toUtf8();
    if (bytes.isEmpty() || bytes.size() > static_cast<qsizetype>(ce::kMaxProfileBytes)) {
        status_->setText(tr("The clipboard holds no game profile (or more than 256 KiB)."));
        return false;
    }
    auto profile = ce::parseGameProfile(bytes.toStdString());
    if (!profile) { status_->setText(tr("Not a game profile: %1").arg(QString::fromStdString(profile.error()))); return false; }
    auto saved = ce::saveGameProfile(folder_.toStdString(), *profile);
    if (!saved) { status_->setText(QString::fromStdString(saved.error())); return false; }
    reload();
    select(QString::fromStdString(profile->id));
    status_->setText(tr("Added %1 from the clipboard.").arg(QString::fromStdString(profile->name)));
    return true;
}

bool GameProfilesWindow::exportTo(const QString& path) {
    const auto* p = current();
    if (!p) return false;
    QFile file(path);
    const std::string text = ce::writeGameProfile(*p);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate) ||
        file.write(text.data(), static_cast<qint64>(text.size())) != static_cast<qint64>(text.size())) {
        status_->setText(tr("Cannot write %1.").arg(path));
        return false;
    }
    status_->setText(tr("Exported to %1.").arg(path));
    return true;
}

QString GameProfilesWindow::detailsText() const { return details_->toPlainText(); }
QString GameProfilesWindow::statusText() const { return status_->text(); }

} // namespace ce::gui

#include "gui/whats_new_dialog.hpp"

#include <QCheckBox>
#include <QDialogButtonBox>
#include <QLabel>
#include <QPushButton>
#include <QSettings>
#include <QTextBrowser>
#include <QVBoxLayout>

namespace ce::gui {

WhatsNewDialog::WhatsNewDialog(const std::vector<ce::ReleaseNotes>& releases, bool afterUpdate, QWidget* parent) : QDialog(parent) {
    setWindowTitle(tr("What's New in Wolf CE"));
    auto* layout = new QVBoxLayout(this);
    const QString newest = releases.empty() ? QStringLiteral(CECORE_VERSION) : QString::fromStdString(releases.front().version);
    auto* intro = new QLabel(afterUpdate ? tr("Wolf CE was updated to %1. What changed:").arg(newest)
                                         : tr("What changed in Wolf CE %1:").arg(newest));
    intro->setTextFormat(Qt::PlainText);
    intro->setWordWrap(true);
    layout->addWidget(intro);

    for (const auto& notes : releases) {
        QString heading = QStringLiteral("## %1").arg(QString::fromStdString(notes.version));
        if (!notes.title.empty()) heading += QStringLiteral(": ") + QString::fromStdString(notes.title);
        if (!notes.date.empty()) heading += QStringLiteral(" (%1)").arg(QString::fromStdString(notes.date));
        markdown_ += heading + QStringLiteral("\n\n") + QString::fromStdString(notes.text) + QStringLiteral("\n\n");
    }
    if (releases.empty()) markdown_ = tr("This copy of Wolf CE was built without its changelog.");
    text_ = new QTextBrowser(this);
    text_->setOpenExternalLinks(true);
    text_->setMarkdown(markdown_);   // the changelog built into the program: nothing in it is run or loaded
    text_->setAccessibleName(tr("What changed"));
    layout->addWidget(text_, 1);

    if (afterUpdate) {
        hide_ = new QCheckBox(tr("Do not show this after updates (Help > What's New... still shows it)"), this);
        hide_->setChecked(QSettings().value(kHiddenKey, false).toBool());
        layout->addWidget(hide_);
        connect(hide_, &QCheckBox::toggled, this, [](bool hidden) { QSettings().setValue(kHiddenKey, hidden); });
    }
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    if (auto* close = buttons->button(QDialogButtonBox::Close)) close->setProperty("primary", true);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);
    const int line = fontMetrics().height();
    resize(line * 40, line * 30);
}

std::vector<ce::ReleaseNotes> WhatsNewDialog::notesForStart(const QString& current, bool existingUser) {
    QSettings s;
    const QString lastSeen = s.value(kLastSeenKey).toString();
    s.setValue(kLastSeenKey, current);
    if (lastSeen == current || s.value(kHiddenKey, false).toBool()) return {};
    // A first start ever gets nothing; a user of a version before this window
    // existed gets this version's notes.
    if (lastSeen.isEmpty() && !existingUser) return {};
    return ce::releaseNotesSince(ce::builtInChangelog(), lastSeen.toStdString(), current.toStdString());
}

} // namespace ce::gui

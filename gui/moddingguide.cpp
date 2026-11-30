#include "gui/moddingguide.hpp"
#include "gui/theme.hpp"

#include "core/modding_guide.hpp"
#include "core/rom_patch.hpp"

#include <algorithm>

#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QSplitter>
#include <QTextBrowser>
#include <QVBoxLayout>

namespace ce::gui {

ModdingGuideWindow::ModdingGuideWindow(QWidget* parent) : QMainWindow(parent) {
    setWindowTitle(tr("Modding Guide"));
    resize(900, 620);
    auto* central = new QWidget;
    auto* v = new QVBoxLayout(central);
    auto* split = new QSplitter;
    sections_ = new QListWidget;
    sections_->setAccessibleName(tr("Guide sections"));
    for (const auto& section : ce::moddingGuide()) {
        auto* item = new QListWidgetItem(QString::fromStdString(section.title));
        item->setData(Qt::UserRole, QString::fromStdString(section.id));
        sections_->addItem(item);
    }
    page_ = new QTextBrowser;
    page_->setAccessibleName(tr("Guide text"));
    page_->setOpenExternalLinks(false);
    split->addWidget(sections_);
    split->addWidget(page_);
    split->setStretchFactor(1, 3);
    // The longest section title fits without being cut, at large text too.
    int titles = 0;
    for (int row = 0; row < sections_->count(); ++row)
        titles = std::max(titles, sections_->fontMetrics().horizontalAdvance(sections_->item(row)->text()));
    split->setSizes({titles + sections_->fontMetrics().averageCharWidth() * 4, 600});
    v->addWidget(split, 1);
    auto* row = new QHBoxLayout;
    auto* patch = new QPushButton(tr("Apply a ROM Patch..."));
    patch->setToolTip(tr("Make a patched copy of a ROM with an IPS or BPS patch; the ROM itself is not changed"));
    connect(patch, &QPushButton::clicked, this, &ModdingGuideWindow::applyPatchDialog);
    row->addWidget(patch);
    row->addStretch();
    v->addLayout(row);
    status_ = new QLabel(tr("Only mod games you play offline and single-player."));
    status_->setWordWrap(true);
    v->addWidget(status_);
    setCentralWidget(central);
    connect(sections_, &QListWidget::currentRowChanged, this, [this](int row) {
        const auto& all = ce::moddingGuide();
        if (row < 0 || row >= static_cast<int>(all.size())) return;
        const auto& section = all[static_cast<size_t>(row)];
        page_->setMarkdown(QString::fromStdString("# " + section.title + "\n\n" + section.markdown));
    });
    sections_->setCurrentRow(0);
}

bool ModdingGuideWindow::showSection(const QString& id) {
    for (int row = 0; row < sections_->count(); ++row)
        if (sections_->item(row)->data(Qt::UserRole).toString() == id) { sections_->setCurrentRow(row); return true; }
    return false;
}

QString ModdingGuideWindow::text() const { return page_->toPlainText(); }
QString ModdingGuideWindow::statusText() const { return status_->text(); }

bool ModdingGuideWindow::applyPatch(const QString& rom, const QString& patch, const QString& output, bool ignoreSourceChecksum) {
    auto done = ce::applyRomPatchFiles(rom.toStdString(), patch.toStdString(), output.toStdString(), ignoreSourceChecksum);
    if (!done) {
        status_->setText(tr("Not patched: %1").arg(QString::fromStdString(done.error())));
        return false;
    }
    status_->setText(tr("Patched copy written to %1 (%2).").arg(output, QString::fromStdString(*done)));
    return true;
}

void ModdingGuideWindow::applyPatchDialog() {
    const QString rom = QFileDialog::getOpenFileName(this, tr("The ROM to patch (it is not changed)"));
    if (rom.isEmpty()) return;
    const QString patch = QFileDialog::getOpenFileName(this, tr("The patch"), QFileInfo(rom).absolutePath(),
                                                       tr("ROM patches (*.ips *.bps);;All files (*)"));
    if (patch.isEmpty()) return;
    const QFileInfo info(rom);
    const QString suggested = info.absolutePath() + "/" + info.completeBaseName() + "-patched" +
                              (info.suffix().isEmpty() ? QString() : "." + info.suffix());
    const QString output = QFileDialog::getSaveFileName(this, tr("Save the patched copy as"), suggested);
    if (output.isEmpty()) return;
    if (applyPatch(rom, patch, output)) return;
    if (statusText().contains(QStringLiteral("for another file")) &&
        QMessageBox::question(this, tr("Apply a ROM Patch"),
                              tr("This BPS patch was made for another ROM (another dump, region or revision). The result "
                                 "will most likely not work. Apply it anyway?")) == QMessageBox::Yes)
        applyPatch(rom, patch, output, true);
}

} // namespace ce::gui

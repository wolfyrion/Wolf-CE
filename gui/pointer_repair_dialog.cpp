#include "gui/pointer_repair_dialog.hpp"
#include "gui/theme.hpp"
#include "core/value_io.hpp"
#include "platform/linux/linux_process.hpp"

#include <QApplication>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QPointer>
#include <QVBoxLayout>

#include <memory>
#include <thread>

namespace ce::gui {

PointerRepairDialog::PointerRepairDialog(pid_t pid, const ce::PointerPath& broken, ce::ValueType type, QWidget* parent)
    : QDialog(parent), pid_(pid), broken_(broken), type_(type), alive_(std::make_shared<bool>(true)) {
    setWindowTitle(tr("Repair Pointer Path"));
    auto* layout = new QVBoxLayout(this);
    auto* intro = new QLabel(tr("<b>%1</b> no longer leads to the value. After a game update the static base "
                                "usually moves while the offsets stay: Wolf CE tries the same offsets from the "
                                "static pointers near the old base.").arg(QString::fromStdString(broken.toString()).toHtmlEscaped()));
    intro->setWordWrap(true);
    layout->addWidget(intro);

    auto* form = new QFormLayout;
    value_ = new QLineEdit;
    value_->setPlaceholderText(tr("optional: the value you see in the game"));
    form->addRow(tr("Value in the game:"), value_);
    layout->addLayout(form);

    find_ = new QPushButton(tr("Find Paths"));
    find_->setProperty("primary", true);
    connect(find_, &QPushButton::clicked, this, &PointerRepairDialog::search);
    layout->addWidget(find_, 0, Qt::AlignLeft);

    results_ = new QTableWidget(0, 4);
    results_->setHorizontalHeaderLabels({tr("Path"), tr("Leads to"), tr("Value now"), tr("Base moved by")});
    results_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    for (int column = 1; column < 4; ++column) results_->horizontalHeader()->setSectionResizeMode(column, QHeaderView::ResizeToContents);
    styleDataTable(results_);
    results_->setProperty("monospace", true);
    setEmptyHint(results_, tr("Find Paths reads the game's pointers (this takes a moment), then lists the candidates."));
    layout->addWidget(results_, 1);

    status_ = new QLabel;
    status_->setWordWrap(true);
    layout->addWidget(status_);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
    use_ = buttons->addButton(tr("Use Selected Path"), QDialogButtonBox::AcceptRole);
    use_->setEnabled(false);
    connect(results_, &QTableWidget::itemSelectionChanged, this, [this] {
        use_->setEnabled(!searching_ && results_->currentRow() >= 0);
    });
    connect(buttons, &QDialogButtonBox::accepted, this, [this] {
        const int row = results_->currentRow();
        if (row < 0) return;
        chosen_ = results_->item(row, 0)->text();
        accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(results_, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        if (searching_ || row < 0) return;
        chosen_ = results_->item(row, 0)->text();
        accept();
    });
    layout->addWidget(buttons);
    resize(QFontMetrics(font()).averageCharWidth() * 110, QFontMetrics(font()).height() * 28);
}

PointerRepairDialog::~PointerRepairDialog() { *alive_ = false; }

void PointerRepairDialog::search() {
    if (searching_) return;
    searching_ = true;
    find_->setEnabled(false);
    use_->setEnabled(false);
    results_->setRowCount(0);
    status_->setText(tr("Reading the game's pointers…"));
    const QString wanted = value_->text().trimmed();
    std::weak_ptr<bool> alive = alive_;
    QPointer<PointerRepairDialog> self(this);
    const pid_t pid = pid_;
    const ce::PointerPath broken = broken_;
    const ce::ValueType type = type_;
    // Its own process handle, so the read never shares one with the GUI.
    std::thread([self, alive, pid, broken, type, wanted]() {
        std::vector<ce::PointerRepairCandidate> found;
        std::vector<QString> values;
        try {
            ce::os::LinuxProcessHandle proc(pid);
            ce::PointerRepairOptions options;
            if (!wanted.isEmpty()) {
                const std::string text = wanted.toStdString();
                options.plausible = [&proc, type, text](uintptr_t address) {
                    auto compared = ce::compareTypedValue(proc, address, type, text);
                    return compared && *compared == 0;
                };
            }
            ce::PointerScanConfig config;
            const ce::PointerMap map = ce::buildPointerMap(proc, config);
            found = ce::findShiftedPointerPaths(map, broken, {}, options);
            for (const auto& candidate : found) {
                auto value = ce::readTypedValue(proc, candidate.address, type);
                values.push_back(value ? QString::fromStdString(*value) : QStringLiteral("??"));
            }
        } catch (...) {}   // the game ended: an empty list, reported below
        QMetaObject::invokeMethod(qApp, [self, alive, found, values, withValue = !wanted.isEmpty()]() {
            if (alive.expired() || !self) return;
            self->showCandidates(found, values, withValue);
        }, Qt::QueuedConnection);
    }).detach();
}

void PointerRepairDialog::showCandidates(const std::vector<ce::PointerRepairCandidate>& found,
                                         const std::vector<QString>& values, bool withValue) {
    searching_ = false;
    find_->setEnabled(true);
    results_->setRowCount(static_cast<int>(found.size()));
    for (size_t i = 0; i < found.size(); ++i) {
        const auto& candidate = found[i];
        const int row = static_cast<int>(i);
        auto* path = new QTableWidgetItem(QString::fromStdString(candidate.path.toString()));
        if (withValue && candidate.plausible) {
            QFont bold = path->font();
            bold.setBold(true);
            path->setFont(bold);
            path->setToolTip(tr("Leads to the value you see in the game"));
        }
        results_->setItem(row, 0, path);
        results_->setItem(row, 1, new QTableWidgetItem(QStringLiteral("0x%1").arg(candidate.address, 0, 16)));
        results_->setItem(row, 2, new QTableWidgetItem(values[i]));
        const qlonglong shift = candidate.baseShift;
        results_->setItem(row, 3, new QTableWidgetItem((shift < 0 ? "-0x" : "+0x") + QString::number(qAbs(shift), 16)));
    }
    if (!found.empty()) results_->selectRow(0);
    int holding = 0;
    for (const auto& candidate : found) holding += candidate.plausible ? 1 : 0;
    if (found.empty())
        status_->setText(tr("No path with these offsets near the old base. The game's structure may have changed: "
                            "scan for the value again and run a pointer scan."));
    else if (withValue)
        status_->setText(tr("%n path(s) found; %1 lead to the value you gave (in bold, first). Check a path in the game "
                            "before you rely on it.", nullptr, static_cast<int>(found.size())).arg(holding));
    else
        status_->setText(tr("%n path(s) found, nearest to the old base first. Give the value you see in the game to "
                            "rank them by it. Check a path in the game before you rely on it.", nullptr,
                            static_cast<int>(found.size())));
    emit searchFinished(static_cast<int>(found.size()));
}

} // namespace ce::gui

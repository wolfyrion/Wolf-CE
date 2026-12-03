// Wolf CE's window shell around the scanner: a header with the attached game,
// a sidebar of tools, a command bar (Ctrl+K), a badge with the table check,
// docked Lua console, and status bar counters. The scanner, table and tools
// inside are the same widgets; this only arranges and reaches them.
#include <QMouseEvent>
#include <functional>
#include "gui/mainwindow.hpp"
#include "gui/luaconsole.hpp"
#include "gui/memorybrowser.hpp"
#include "gui/theme.hpp"
#include "gui/valuegraph.hpp"
#include "platform/linux/game_detect.hpp"

#include <QApplication>
#include <QDialog>
#include <QDockWidget>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenuBar>
#include <QPainter>
#include <QPainterPath>
#include <QProgressBar>
#include <QPushButton>
#include <QShortcut>
#include <QStatusBar>
#include <QTableView>
#include <QTimer>
#include <QToolBar>
#include <QVBoxLayout>

#include <cmath>
#include <functional>

namespace ce::gui {

namespace {

QPixmap dot(const QColor& color) {
    QPixmap pm(20, 20);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(Qt::NoPen);
    p.setBrush(color);
    p.drawEllipse(QRectF(4, 4, 12, 12));
    pm.setDevicePixelRatio(2.0);
    return pm;
}

// Ctrl+K: every menu action by name, filtered as you type.
class CommandPalette : public QDialog {
public:
    CommandPalette(QWidget* parent, const QList<QPair<QString, QAction*>>& actions) : QDialog(parent), actions_(actions) {
        setWindowTitle(tr("Run a Command"));
        auto* layout = new QVBoxLayout(this);
        edit_ = new QLineEdit(this);
        edit_->setPlaceholderText(tr("Pointer scan, Save table, Memory view..."));
        edit_->setClearButtonEnabled(true);
        list_ = new QListWidget(this);
        layout->addWidget(edit_);
        layout->addWidget(list_);
        connect(edit_, &QLineEdit::textChanged, this, &CommandPalette::refill);
        connect(list_, &QListWidget::itemActivated, this, [this](QListWidgetItem*) { run(); });
        edit_->installEventFilter(this);
        refill(QString());
        const QFontMetrics fm(font());
        resize(fm.averageCharWidth() * 72, fm.height() * 22);
    }
    QAction* chosen() const { return chosen_; }
    int shown() const { return list_->count(); }

protected:
    bool eventFilter(QObject* object, QEvent* event) override {
        if (object == edit_ && event->type() == QEvent::KeyPress) {
            const int key = static_cast<QKeyEvent*>(event)->key();
            if (key == Qt::Key_Down || key == Qt::Key_Up) {
                const int row = std::clamp(list_->currentRow() + (key == Qt::Key_Down ? 1 : -1), 0, list_->count() - 1);
                list_->setCurrentRow(row);
                return true;
            }
            if (key == Qt::Key_Return || key == Qt::Key_Enter) { run(); return true; }
        }
        return QDialog::eventFilter(object, event);
    }

private:
    void refill(const QString& text) {
        list_->clear();
        const QStringList words = text.split(' ', Qt::SkipEmptyParts);
        for (int i = 0; i < actions_.size(); ++i) {
            const auto& [label, action] = actions_[i];
            if (!action || !action->isEnabled()) continue;
            bool match = true;
            for (const QString& w : words) match = match && label.contains(w, Qt::CaseInsensitive);
            if (!match) continue;
            auto* item = new QListWidgetItem(label, list_);
            if (!action->shortcut().isEmpty()) item->setText(label + "    " + action->shortcut().toString(QKeySequence::NativeText));
            item->setData(Qt::UserRole, i);
        }
        list_->setCurrentRow(0);
    }
    void run() {
        if (auto* item = list_->currentItem()) chosen_ = actions_[item->data(Qt::UserRole).toInt()].second;
        accept();
    }
    QList<QPair<QString, QAction*>> actions_;
    QLineEdit* edit_;
    QListWidget* list_;
    QAction* chosen_ = nullptr;
};

} // namespace

QList<QPair<QString, QAction*>> MainWindow::commandList() const {
    QList<QPair<QString, QAction*>> out;
    std::function<void(QMenu*, const QString&)> walk = [&](QMenu* menu, const QString& path) {
        for (QAction* action : menu->actions()) {
            if (action->isSeparator()) continue;
            QString text = action->text();
            text.remove('&');
            if (action->menu()) { walk(action->menu(), path + text + " > "); continue; }
            if (text.isEmpty()) continue;
            out.append({path + text, action});
        }
    };
    for (QAction* top : menuBar()->actions())
        if (top->menu()) { QString t = top->text(); t.remove('&'); walk(top->menu(), t + " > "); }
    return out;
}

void MainWindow::showCommandPalette() {
    CommandPalette palette(this, commandList());
    if (palette.exec() == QDialog::Accepted && palette.chosen()) {
        QAction* action = palette.chosen();
        QTimer::singleShot(0, action, [action]() { action->trigger(); });
    }
}

namespace {
// A frame that acts as one button: it sizes from its contents (a push button
// does not) and calls back on a click.
class ClickFrame : public QFrame {
public:
    std::function<void()> onClick;
protected:
    void mouseReleaseEvent(QMouseEvent* e) override {
        if (e->button() == Qt::LeftButton && rect().contains(e->pos()) && onClick) onClick();
        QFrame::mouseReleaseEvent(e);
    }
};
} // namespace

QWidget* MainWindow::buildWolfHeader(QPushButton* openBtn) {
    auto* header = new QWidget;
    header->setObjectName("wolfHeader");
    auto* row = new QHBoxLayout(header);
    row->setContentsMargins(6, 4, 6, 4);
    row->setSpacing(8);
    auto* logo = new QLabel;
    logo->setObjectName("wolfLogo");
    logo->setFixedSize(24, 24);
    QPixmap mark(QStringLiteral(":/icon.png"));
    if (mark.isNull()) mark = QApplication::windowIcon().pixmap(QSize(48, 48));
    if (mark.isNull()) {   // no icon at all: a crimson "W" badge
        mark = QPixmap(48, 48);
        mark.fill(Qt::transparent);
        QPainter p(&mark);
        p.setRenderHint(QPainter::Antialiasing);
        p.setPen(Qt::NoPen);
        p.setBrush(QColor("#e0324e"));
        p.drawRoundedRect(QRectF(0, 0, 48, 48), 10, 10);
        QFont f = p.font();
        f.setBold(true);
        f.setPixelSize(30);
        p.setFont(f);
        p.setPen(QColor("#fcebeb"));
        p.drawText(QRectF(0, 0, 48, 48), Qt::AlignCenter, QStringLiteral("W"));
    }
    logo->setPixmap(mark.scaled(24, 24, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    // The logo and name sit at the top of the sidebar (buildPagedShell).
    brand_ = new QWidget;
    brand_->setObjectName("wolfBrand");
    auto* brandRow = new QHBoxLayout(brand_);
    brandRow->setContentsMargins(6, 2, 6, 8);
    brandRow->setSpacing(8);
    brandRow->addWidget(logo);
    auto* name = new QLabel(QStringLiteral("Wolf CE"));
    name->setStyleSheet("font-weight: 600;");
    brandRow->addWidget(name);
    brandRow->addStretch(1);

    // One game selector: status dot, the game and its details; clicking it
    // anywhere opens the process picker (search, games only). The old open
    // button stays for the classic toolbar but is not shown here.
    auto* chip = new ClickFrame;
    chip->setObjectName("processChip");
    chip->setCursor(Qt::PointingHandCursor);
    chip->setToolTip(tr("Pick a game (Ctrl+O)"));
    chip->setStyleSheet("QFrame#processChip { border: 1px solid palette(mid); border-radius: 6px; }"
                        "QFrame#processChip:hover { border-color: palette(highlight); }");
    chip->onClick = [openBtn]() { openBtn->click(); };
    auto* chipRow = new QHBoxLayout(chip);
    chipRow->setContentsMargins(8, 3, 8, 3);
    chipRow->setSpacing(6);
    statusDot_ = new QLabel;
    statusDot_->setObjectName("statusDot");
    chipRow->addWidget(statusDot_);
    // The chip clicks the open button, so the header keeps it (hidden): it
    // was left in the interim widget tree, which the window deletes after
    // building the header, and a click on the chip then used freed memory.
    openBtn->setParent(chip);
    openBtn->setVisible(false);
    chipRow->addWidget(processLabel_);
    chipRow->addWidget(processDetail_);
    gameChip_ = new QLabel;
    gameChip_->setObjectName("gameChip");
    gameChip_->setStyleSheet("QLabel#gameChip { border-radius: 4px; padding: 1px 6px; background: palette(alternate-base); }");
    gameChip_->hide();
    chipRow->addWidget(gameChip_);
    auto* arrow = new QLabel(QStringLiteral("\u25be"));
    chipRow->addWidget(arrow);
    for (auto* w : {static_cast<QWidget*>(statusDot_), static_cast<QWidget*>(processLabel_), static_cast<QWidget*>(processDetail_),
                    static_cast<QWidget*>(gameChip_), static_cast<QWidget*>(arrow)})
        w->setAttribute(Qt::WA_TransparentForMouseEvents);
    row->addWidget(chip, 0);
    progressBar_->setFixedWidth(200);
    row->addWidget(progressBar_);

    // Search sits beside the game selector, not at the far edge of a 2K or 4K
    // window (the pages start on the left too).
    auto* command = new QPushButton(tr("Search") + "  \u00b7  Ctrl+K");
    command->setObjectName("commandBar");
    command->setFlat(true);
    command->setToolTip(tr("Find any menu command by name"));
    connect(command, &QPushButton::clicked, this, &MainWindow::showCommandPalette);
    row->addWidget(command);
    row->addStretch(1);
    auto* shortcut = new QShortcut(QKeySequence(QStringLiteral("Ctrl+K")), this);
    connect(shortcut, &QShortcut::activated, this, &MainWindow::showCommandPalette);
    updateWolfHeader();
    return header;
}

QWidget* MainWindow::wrapAddressList() {
    auto* host = new QWidget;
    auto* v = new QVBoxLayout(host);
    v->setContentsMargins(0, 0, 0, 0);
    v->setSpacing(2);
    auto* row = new QHBoxLayout;
    row->setContentsMargins(4, 2, 4, 0);
    tableNameLabel_ = new QLabel(tr("Cheat table"));
    tableNameLabel_->setProperty("secondary", true);
    tableBadge_ = new QLabel;
    tableBadge_->setObjectName("tableBadge");
    tableBadge_->hide();
    row->addWidget(tableNameLabel_, 1);
    row->addWidget(tableBadge_);
    v->addLayout(row);
    v->addWidget(addressListView_, 1);
    return host;
}

void MainWindow::buildSidebar() {
    // The labeled sidebar is part of the page stack (buildPagedShell); here the
    // status bar counters.
    activeCountLabel_ = new QLabel;
    workspaceLabel_ = new QLabel(tr("Workspace: %1").arg(currentWorkspace_.isEmpty() ? tr("Default") : currentWorkspace_));
    // On the left like the pages, not at the far right of a wide window. A
    // status message takes their place for its few seconds, then they come
    // back (also for a message shown before the window was).
    auto* counters = new QWidget;
    auto* ch = new QHBoxLayout(counters);
    ch->setContentsMargins(4, 0, 0, 0);
    ch->setSpacing(6);
    ch->addWidget(activeCountLabel_);
    ch->addWidget(new QLabel(QStringLiteral("\u00b7")));
    ch->addWidget(workspaceLabel_);
    statusBar()->addWidget(counters);
    connect(statusBar(), &QStatusBar::messageChanged, counters, [counters](const QString& message) {
        counters->setVisible(message.isEmpty());
    });
    counters->setVisible(statusBar()->currentMessage().isEmpty());
    updateActiveCount();
}

void MainWindow::showLuaDock() {
    // Tools > Lua Engine: the Lua studio page hosts the console.
    showPage("lua");
}

void MainWindow::updateWolfHeader() {
    if (!statusDot_) return;
    const bool attached = process_ != nullptr;
    // A newly attached game opens its Game page; the page follows the target.
    const pid_t pid = attached ? (pid_t)currentPid_ : 0;
    if (pages_ && pid != headerPid_) {
        headerPid_ = pid;
        if (attached) QTimer::singleShot(300, this, [this]() { onGameAttached(); });
        if (attached && currentPageId() == "start") QTimer::singleShot(0, this, [this]() { showPage("game"); });
        else if (currentPageId() == "game") QTimer::singleShot(0, this, [this]() { rebuildGamePage(); });
    }
    statusDot_->setPixmap(dot(attached ? QColor("#639922") : palette().color(QPalette::Mid)));
    statusDot_->setToolTip(attached ? tr("Attached") : tr("No process"));
    std::optional<ce::os::GameInfo> game;
    if (attached && currentPid_ > 0) game = ce::os::detectGame((pid_t)currentPid_);
    const QString label = game ? QString::fromStdString(game->label()) : QString();
    gameChip_->setText(label);
    gameChip_->setVisible(!label.isEmpty());
    if (game && !game->prefix.empty()) gameChip_->setToolTip(QString::fromStdString(game->prefix));

    if (tableNameLabel_) {
        tableNameLabel_->setText(currentTablePath_.isEmpty() ? tr("Cheat table")
                                                             : QFileInfo(currentTablePath_).completeBaseName());
        if (currentTablePath_.isEmpty()) tableBadge_->hide();
        else {
            const bool clean = lastTableCheckProblems_ == 0;
            tableBadge_->setText(clean ? tr("Checked: no problems")
                                       : tr("%n problem(s): Table > Check Table Compatibility", nullptr, lastTableCheckProblems_));
            tableBadge_->setStyleSheet(QString("QLabel#tableBadge { border-radius: 4px; padding: 1px 6px; color: %1; }")
                                           .arg(clean ? "#639922" : "#E24B4A"));
            tableBadge_->show();
        }
    }
}

void MainWindow::updateActiveCount() {
    if (!activeCountLabel_) return;
    int active = 0;
    for (const auto& e : addressListModel_->entries())
        if (e.active && !e.isGroup) ++active;
    activeCountLabel_->setText(tr("%n cheat(s) active", nullptr, active));
}

} // namespace ce::gui

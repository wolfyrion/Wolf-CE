// MainWindow: gamepad control (Settings > Gamepad). Cheat toggles work while
// the game has the focus; moving around Wolf CE only while its window is in
// front. The combinations themselves are core/gamepad.hpp's.
#include "gui/mainwindow.hpp"

#include "gui/gamepad_control.hpp"
#include "gui/overlay.hpp"

#include <QAbstractButton>
#include <QApplication>
#include <QKeyEvent>
#include <QStackedWidget>
#include <QStatusBar>
#include <QToolButton>

namespace ce::gui {

void MainWindow::applyGamepadSettings() {
    const bool wanted = GamepadControl::cheatsEnabled() || GamepadControl::navigationEnabled();
    if (wanted && !gamepad_) {
        gamepad_ = new GamepadControl(this);
        connect(gamepad_, &GamepadControl::pressed, this, &MainWindow::handleGamepadCombo);
        connect(gamepad_, &GamepadControl::controllersChanged, this, [this](const QStringList& names) {
            if (!names.isEmpty()) statusBar()->showMessage(tr("Gamepad: %1").arg(names.join(", ")), 5000);
        });
    }
    if (gamepad_) gamepad_->setEnabled(wanted);
}

std::vector<int> MainWindow::gamepadCheatIds() const {
    std::vector<int> ids;
    const auto& entries = addressListModel_->entries();
    for (const QString& id : favoriteCheats(currentTablePath_)) {
        bool ok = false;
        const int v = id.toInt(&ok);
        if (ok && addressListModel_->rowOfId(v) >= 0) ids.push_back(v);
        if (ids.size() == 10) return ids;
    }
    if (!ids.empty()) return ids;
    // No favorites: the table's first cheats (records that are not group headers).
    for (const auto& e : entries) {
        if (e.isGroup) continue;
        ids.push_back(e.id);
        if (ids.size() == 10) break;
    }
    return ids;
}

void MainWindow::handleGamepadCombo(const QString& combo) {
    const std::string c = combo.toStdString();
    if (GamepadControl::cheatsEnabled() && gamepadOverlayCombo(c) && inGameOverlayEnabled()) {
        toggleOverlayHidden();
        return;
    }
    if (GamepadControl::cheatsEnabled() && (combo == "Back+RT" || combo == "Back+LT")) {
        // The table's presets, one forward or back.
        if (!applyNextPreset(combo == "Back+RT" ? 1 : -1)) statusBar()->showMessage(tr("This table has no presets"), 3000);
        return;
    }
    if (GamepadControl::cheatsEnabled()) {
        const int slot = gamepadCheatSlot(c);
        if (slot >= 0 || gamepadAllOffCombo(c)) {
            const auto ids = gamepadCheatIds();
            QString message;
            if (gamepadAllOffCombo(c)) {
                int off = 0;
                for (const auto& e : addressListModel_->entries())
                    if (e.active) { addressListModel_->setActive(e.id, false); ++off; }
                message = tr("%n cheat(s) turned off", nullptr, off);
            } else if (slot < static_cast<int>(ids.size())) {
                const int row = addressListModel_->rowOfId(ids[slot]);
                if (row >= 0) {
                    addressListModel_->toggleActive(row);
                    const auto& e = addressListModel_->entries()[row];
                    message = (e.active ? tr("On: %1") : tr("Off: %1")).arg(e.description);
                }
            } else {
                message = tr("No cheat on %1").arg(combo);
            }
            if (!message.isEmpty()) {
                statusBar()->showMessage(message, 4000);
                showOverlayMessage(message);
            }
            return;
        }
    }
    if (!GamepadControl::navigationEnabled() || combo.contains('+')) return;
    // Only while one of Wolf CE's windows is in front: the game keeps its buttons.
    QWidget* active = QApplication::activeWindow();
    if (!active) return;
    QWidget* target = QApplication::focusWidget() ? QApplication::focusWidget() : active;
    auto key = [&](int k, Qt::KeyboardModifiers mods = Qt::NoModifier) {
        QKeyEvent press(QEvent::KeyPress, k, mods), release(QEvent::KeyRelease, k, mods);
        QApplication::sendEvent(target, &press);
        QApplication::sendEvent(target, &release);
    };
    if (combo == "Up") key(Qt::Key_Up);
    else if (combo == "Down") key(Qt::Key_Down);
    else if (combo == "Left") key(Qt::Key_Backtab, Qt::ShiftModifier);
    else if (combo == "Right") key(Qt::Key_Tab);
    else if (combo == "A") {
        if (auto* button = qobject_cast<QAbstractButton*>(target)) button->click();
        else key(Qt::Key_Return);
    } else if (combo == "B") key(Qt::Key_Escape);
    else if (combo == "Start") showCommandPalette();
    else if ((combo == "LB" || combo == "RB") && active == this && pages_) {
        // The sidebar's pages, one back or forward.
        const int count = pages_->count();
        if (count < 2) return;
        const int next = (pages_->currentIndex() + (combo == "RB" ? 1 : count - 1)) % count;
        const QString id = pages_->widget(next)->objectName().mid(5);   // "page-<id>"
        if (auto it = navButtons_.find(id); it != navButtons_.end() && it->second) it->second->click();
    }
}

} // namespace ce::gui

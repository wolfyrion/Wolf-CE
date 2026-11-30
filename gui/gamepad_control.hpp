#pragma once
// Gamepad control (Settings > Gamepad, off by default): controllers are read
// with core/gamepad.hpp and each button press is handed on as a combination
// ("Back+A"). MainWindow turns them into cheat toggles, and into moving
// around its own window while it has the focus.

#include "core/gamepad.hpp"

#include <QObject>
#include <QStringList>

#include <memory>
#include <vector>

class QSocketNotifier;
class QTimer;

namespace ce::gui {

class GamepadControl : public QObject {
    Q_OBJECT
public:
    explicit GamepadControl(QObject* parent = nullptr);
    ~GamepadControl() override;
    /// Start or stop reading controllers.
    void setEnabled(bool on);
    bool enabled() const { return enabled_; }
    /// The controllers being read, by name.
    QStringList controllers() const { return controllers_; }

    static bool cheatsEnabled();      // Back + button toggles cheats
    static bool navigationEnabled();  // the D-pad and buttons move around Wolf CE
    static void setCheatsEnabled(bool on);
    static void setNavigationEnabled(bool on);
signals:
    void pressed(const QString& combo);
    void controllersChanged(const QStringList& names);
private:
    void rescan();
    void readFrom(int fd);
    std::unique_ptr<GamepadReader> reader_;
    std::vector<QSocketNotifier*> notifiers_;
    QTimer* rescanTimer_ = nullptr;
    QStringList controllers_;
    bool enabled_ = false;
};

} // namespace ce::gui

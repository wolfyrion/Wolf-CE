#include "gui/gamepad_control.hpp"

#include <QSettings>
#include <QSocketNotifier>
#include <QTimer>

#include <algorithm>

namespace ce::gui {

namespace {
const char* const kCheatsKey = "gamepad/cheats";
const char* const kNavigateKey = "gamepad/navigate";
}

GamepadControl::GamepadControl(QObject* parent) : QObject(parent) {}
GamepadControl::~GamepadControl() { setEnabled(false); }

bool GamepadControl::cheatsEnabled() { return QSettings().value(kCheatsKey, false).toBool(); }
bool GamepadControl::navigationEnabled() { return QSettings().value(kNavigateKey, false).toBool(); }
void GamepadControl::setCheatsEnabled(bool on) { QSettings().setValue(kCheatsKey, on); }
void GamepadControl::setNavigationEnabled(bool on) { QSettings().setValue(kNavigateKey, on); }

void GamepadControl::setEnabled(bool on) {
    if (on == enabled_) return;
    enabled_ = on;
    if (on) {
        reader_ = std::make_unique<GamepadReader>();
        rescanTimer_ = new QTimer(this);
        rescanTimer_->setInterval(3000);   // controllers plugged in or switched on later
        connect(rescanTimer_, &QTimer::timeout, this, &GamepadControl::rescan);
        rescanTimer_->start();
        rescan();
        return;
    }
    for (auto* n : notifiers_) { n->setEnabled(false); n->deleteLater(); }
    notifiers_.clear();
    delete rescanTimer_;
    rescanTimer_ = nullptr;
    reader_.reset();
    if (!controllers_.isEmpty()) {
        controllers_.clear();
        emit controllersChanged(controllers_);
    }
}

void GamepadControl::rescan() {
    if (!reader_) return;
    const auto devices = reader_->rescan();
    QStringList names;
    for (const auto& d : devices) names << QString::fromStdString(d.name);
    // One notifier per open descriptor: new ones for new controllers, and the
    // ones of controllers that went away removed later (this can run from one
    // of their own signals).
    const auto fds = reader_->fds();
    std::erase_if(notifiers_, [&](QSocketNotifier* n) {
        if (std::find(fds.begin(), fds.end(), static_cast<int>(n->socket())) != fds.end()) return false;
        n->setEnabled(false);
        n->deleteLater();
        return true;
    });
    for (int fd : fds) {
        if (std::any_of(notifiers_.begin(), notifiers_.end(), [fd](QSocketNotifier* n) { return n->socket() == fd; })) continue;
        auto* n = new QSocketNotifier(fd, QSocketNotifier::Read, this);
        connect(n, &QSocketNotifier::activated, this, [this, fd]() { readFrom(fd); });
        notifiers_.push_back(n);
    }
    if (names != controllers_) {
        controllers_ = names;
        emit controllersChanged(controllers_);
    }
}

void GamepadControl::readFrom(int fd) {
    if (!reader_) return;
    const size_t before = reader_->fds().size();
    for (const auto& ev : reader_->read(fd))
        if (ev.pressed) emit pressed(QString::fromStdString(ev.combo));
    if (reader_ && reader_->fds().size() != before) rescan();   // a controller went away
}

} // namespace ce::gui

#pragma once
// Wolf CE runs once per user and settings folder. A second start connects to
// the running one over a local socket, hands over its arguments (a table to
// open, --pid, --launch with a game) and closes; the running one comes to the
// front. For --launch the second start waits until the game ends, because
// Steam waits for its launch command, and the running Wolf CE starts the game
// as its own child so it can read it.

#include <QObject>
#include <QStringList>

#include <functional>

class QLocalServer;

namespace ce::gui {

/// The socket name: per user and per settings file, so a test run with its
/// own config folder is a separate Wolf CE.
QString singleInstanceName();

/// Hand the arguments to a running Wolf CE. True when one took them (this
/// process should then exit); for --launch it returns once that game ended.
bool handOverToRunningInstance(const QStringList& args);

/// Listens for later starts and passes their arguments on.
class SingleInstanceServer : public QObject {
    Q_OBJECT
public:
    explicit SingleInstanceServer(QObject* parent = nullptr);
    /// False when another Wolf CE took the name first (then hand over instead).
    bool listen();
    /// Called with a later start's arguments; call `done` when its request is
    /// finished (for --launch: when the game ended).
    std::function<void(const QStringList& args, std::function<void()> done)> onSecondStart;
private:
    QLocalServer* server_ = nullptr;
};

} // namespace ce::gui

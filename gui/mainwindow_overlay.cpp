// MainWindow: the in-game overlay (Settings > Display, off by default). While
// it is on, Wolf CE keeps the overlay text file current (core/overlay_text.hpp)
// for the Vulkan layer to draw, and adds the layer to the games it starts.
#include "gui/mainwindow.hpp"
#include "gui/cheat_keys.hpp"

#include "core/overlay_text.hpp"
#include "platform/vulkan_overlay_injector.hpp"

#include "gui/globalhotkeys.hpp"
#include "platform/linux/game_detect.hpp"
#include "gui/overlay.hpp"
#include "gui/gamepad_control.hpp"
#include "core/gamepad.hpp"
#include <QFile>
#include <QGuiApplication>
#include <QRegularExpression>
#include <algorithm>
#include <set>
#include <QStandardPaths>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QProcessEnvironment>
#include <QSettings>
#include <QTimer>

namespace ce::gui {

bool MainWindow::inGameOverlayEnabled() { return QSettings().value("overlay/inGame", false).toBool(); }
void MainWindow::setInGameOverlayEnabled(bool on) { QSettings().setValue("overlay/inGame", on); }

// The overlay's key, and Back+R3 on a controller: hidden completely and back.
void MainWindow::toggleOverlayHidden() {
    QSettings().setValue("overlay/collapsed", !QSettings().value("overlay/collapsed", false).toBool());
    overlayTextWritten_.clear();
    updateGameOverlay();
    updateOverlayStatus();
    if (currentPageId() == "game") rebuildGamePage();
}

// The layer library beside the program, or in ../lib or ../lib64.
static QString findLayerLibrary(const QString& file) {
    const QString dir = QCoreApplication::applicationDirPath();
    for (const QString& candidate : {dir + "/" + file, dir + "/../lib/" + file, dir + "/../lib64/" + file, dir + "/../lib32/" + file})
        if (QFileInfo::exists(candidate)) return QFileInfo(candidate).canonicalFilePath();
    return {};
}

QString MainWindow::overlayLayerLibrary() { return findLayerLibrary("libce_vulkan_overlay_layer.so"); }
QString MainWindow::overlayLayerLibrary32() { return findLayerLibrary("libce_vulkan_overlay_layer32.so"); }

void MainWindow::showOverlayMessage(const QString& message) {
    overlayMessage_ = message;
    overlayMessageAt_ = QDateTime::currentMSecsSinceEpoch();
    updateGameOverlay();
}

void MainWindow::applyOverlaySettings() {
    if (!inGameOverlayEnabled()) {
        showWindowOverlay(false);
        if (gameOverlayTimer_) gameOverlayTimer_->stop();
        if (!overlayTextWritten_.isEmpty()) writeOverlayText(overlayTextPath(), "");
        overlayTextWritten_.clear();
        return;
    }
    if (!gameOverlayTimer_) {
        gameOverlayTimer_ = new QTimer(this);
        gameOverlayTimer_->setInterval(300);   // the box follows a game window that is moved or loses focus
        connect(gameOverlayTimer_, &QTimer::timeout, this, &MainWindow::updateGameOverlay);
    }
    gameOverlayTimer_->start();
    updateGameOverlay();
}

QString MainWindow::overlayTextNow() const {
    // Hidden with its key: nothing at all on the game. (Until 2.1.6 a small
    // "Wolf CE [key]" tag stayed; it was in the way, 29 Nov 2026.)
    // The same key brings it back; the Game page shows the key.
    if (QSettings().value("overlay/collapsed", false).toBool()) return QString();
    // How many cheats the box lists (the Game page picks 3, 5, 8 or 12).
    const size_t limit = static_cast<size_t>(std::clamp(QSettings().value("overlay/maxCheats", 8).toInt(), 1, 12));
    // The cheats that are on: not groups, not a script that heads others
    // ("Open [ACTIVATE FIRST]": set-up, not a cheat), without list arrows.
    std::vector<std::string> active;
    {
        const auto& ents = addressListModel_->entries();
        static const QRegularExpression arrows(QStringLiteral("^[\u25BA\u25B6\u25B8\u2192>]+\\s*"));
        for (size_t i = 0; i < ents.size(); ++i) {
            const auto& e = ents[i];
            if (!e.active || e.description.isEmpty() || e.isGroup) continue;
            if (i + 1 < ents.size() && ents[i + 1].indent > e.indent) continue;
            if (!e.autoAsmScript.isEmpty()) continue;   // a script has its own line below, on or off
            active.push_back(QString(e.description).remove(arrows).toStdString());
        }
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const QString message = now - overlayMessageAt_ < 6000 ? overlayMessage_ : QString();
    // Values pinned on the Game page, as they are now.
    std::vector<std::pair<std::string, std::string>> values;
    for (int id : pinned_) {
        const int row = addressListModel_->rowOfId(id);
        if (row < 0) continue;
        const auto& e = addressListModel_->entries()[row];
        values.emplace_back(e.description.toStdString(), e.currentValue.toStdString());
    }
    // The cheats with a hotkey, favourites first, each with its state.
    std::vector<OverlayHotkey> hotkeys;
    {
        static const QRegularExpression arrows(QStringLiteral("^[\u25BA\u25B6\u25B8\u2192>]+\\s*"));
        const QStringList favorites = favoriteCheats(currentTablePath_);
        // Up to the chosen number of them. Groups, scripts that head others
        // and scripts that run once are not cheats to show.
        const auto& ents = addressListModel_->entries();
        std::set<int> listed;
        // Only the favourites are listed; a table without any shows the
        // cheats that are on instead (pass 2).
        const int passes[2] = {0, favorites.isEmpty() ? 2 : -1};
        for (int pass : passes)
            if (pass >= 0)
            for (size_t i = 0; i < ents.size() && hotkeys.size() < limit; ++i) {
                const auto& e = ents[i];
                if (e.description.isEmpty() || e.isGroup || e.autoAsmScript.isEmpty() || listed.count(e.id)) continue;
                if (i + 1 < ents.size() && ents[i + 1].indent > e.indent) continue;
                if (cheatRunsOnce(e.autoAsmScript, e.id)) continue;
                const bool favorite = favorites.contains(QString::number(e.id));
                const bool wanted = pass == 0 ? favorite : pass == 1 ? !e.hotkeyKeys.isEmpty() : pass == 2 ? e.active : true;
                if (!wanted) continue;
                listed.insert(e.id);
                hotkeys.push_back({e.hotkeyKeys.toStdString(), QString(e.description).remove(arrows).toStdString(), e.active});
            }
    }
    // With favourites, they are the whole list.
    if (!favoriteCheats(currentTablePath_).isEmpty()) active.clear();
    // How to hide the box, as its last line (the message line when one shows).
    QString last = message;
    // With the controller's cheats on (a Steam Deck in Game Mode has no
    // keyboard at hand) the controller's combination is named.
    if (last.isEmpty() && inGameOverlayEnabled())
        last = QStringLiteral("[%1] hide").arg(GamepadControl::cheatsEnabled() ? QString::fromLatin1(ce::kGamepadOverlayLabel)
                                                                            : QSettings().value("overlay/toggleKey", cheatKey(0)).toString());
    return QString::fromStdString(
        composeOverlayText(currentProcessName_.toStdString(), active, last.toStdString(),
                           limit > hotkeys.size() ? limit - hotkeys.size() : 0, values, hotkeys));
}

bool MainWindow::overlayLayerInGame() const {
    if (!process_ || currentPid_ <= 0) return false;
    QFile maps(QString("/proc/%1/maps").arg(currentPid_));
    return maps.open(QIODevice::ReadOnly) && maps.readAll().contains("ce_vulkan_overlay_layer");
}

void MainWindow::showWindowOverlay(bool on) {
    if (!on) {
        if (overlayWindow_) overlayWindow_->close();
        return;
    }
    if (!overlayWindow_) {
        overlayWindow_ = new OverlayWindow;
        overlayWindow_->setAttribute(Qt::WA_DeleteOnClose);
        connect(overlayWindow_, &QObject::destroyed, this, [this]() { overlayWindow_ = nullptr; });
        auto* statusTimer = new QTimer(overlayWindow_);
        connect(statusTimer, &QTimer::timeout, this, &MainWindow::updateOverlayStatus);
        statusTimer->start(500);
        overlayWindow_->setCrosshairEnabled(false);
    }
    updateOverlayStatus();
    if (!overlayWindow_->isVisible()) overlayWindow_->show();
}

void MainWindow::updateGameOverlay() {
    if (!inGameOverlayEnabled()) return;
    // The window over the game while a game is attached and the layer is not in it.
    {
        static qint64 checkedPid = -1;
        static bool layerThere = false;
        if (checkedPid != currentPid_) { checkedPid = currentPid_; layerThere = overlayLayerInGame(); }
        // Only while the game is there and, where the desktop tells, in
        // front: the box stayed on the desktop over other programs when the
        // game was minimised, and after it had closed.
        bool gameShown = process_ && currentPid_ > 0 && QFileInfo::exists(QString("/proc/%1").arg(currentPid_));
        QRect gameRect;
        unsigned long gameWindow = 0;
        if (gameShown) {
            // Asked once per game: this runs several times a second.
            static qint64 appIdPid = -1;
            static QString appId;
            if (appIdPid != currentPid_) {
                appIdPid = currentPid_;
                appId.clear();
                if (auto game = ce::os::detectGame(static_cast<pid_t>(currentPid_)); game) appId = QString::fromStdString(game->appId);
            }
            // With an X11 window the box becomes a window of the game's and
            // the window manager shows and covers it with the game; only a
            // minimised game needs it taken away here.
            bool minimised = false;
            const int state = x11GameWindowState(appId, currentPid_, &gameRect, &gameWindow, &minimised);
            if (gameWindow ? minimised : state == 0) gameShown = false;
        }
        // Hidden with its key: no window at all, not an empty box.
        const bool hidden = QSettings().value("overlay/collapsed", false).toBool();
        const bool wanted = gameShown && !layerThere && !hidden && QGuiApplication::platformName() != QLatin1String("offscreen");
        if (wanted != (overlayWindow_ && overlayWindow_->isVisible())) showWindowOverlay(wanted);
        // In the game's window, not in the corner of the screen: a windowed
        // game had its box out on the desktop.
        if (wanted && overlayWindow_) {
            overlayWindow_->attachTo(gameWindow);
            overlayWindow_->followNativeRect(gameRect);
            if (!overlayWindow_->isVisible()) overlayWindow_->show();
        }
    }
    const std::string path = overlayTextPath();
    if (path.empty()) return;
    // Nothing to show without a game: no file, so the layer draws nothing.
    if (currentProcessName_.isEmpty()) {
        if (!overlayTextWritten_.isEmpty()) writeOverlayText(path, "");
        overlayTextWritten_.clear();
        return;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    // The layer reads where the box goes from a first line "@top-center".
    const QString size = QSettings().value("overlay/size", "medium").toString();
    const QString text = "@" + QSettings().value("overlay/position", "top-center").toString() +
                         (size == "small" ? " -1" : size == "large" ? " +1" : "") + "\n" + overlayTextNow();
    // Written when it changes, and every 10 seconds so the layer knows Wolf CE still runs.
    if (text == overlayTextWritten_ && now - overlayTextWrittenAt_ < 10000) return;
    if (writeOverlayText(path, text.toStdString())) {
        overlayTextWritten_ = text;
        overlayTextWrittenAt_ = now;
    }
}

void MainWindow::addOverlayEnvironment(QProcessEnvironment& env) const {
    if (!inGameOverlayEnabled()) return;
    const QString library = overlayLayerLibrary();
    // XDG_RUNTIME_DIR, or Qt's private fallback (/tmp/runtime-<user>, mode
    // 0700) when it is not set: the overlay was skipped without a word then.
    const QString runtime = QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation);
    if (library.isEmpty() || runtime.isEmpty()) return;
    // Without XDG_RUNTIME_DIR the layer in the game and Wolf CE would not
    // agree on the overlay text file: name it for both.
    if (qEnvironmentVariableIsEmpty("XDG_RUNTIME_DIR") && qEnvironmentVariableIsEmpty("WOLFCE_OVERLAY_FILE"))
        qputenv("WOLFCE_OVERLAY_FILE", (runtime + "/wolfce-overlay.txt").toLocal8Bit());
    if (!qEnvironmentVariableIsEmpty("WOLFCE_OVERLAY_FILE") && !env.contains("WOLFCE_OVERLAY_FILE"))
        env.insert("WOLFCE_OVERLAY_FILE", qEnvironmentVariable("WOLFCE_OVERLAY_FILE"));
    const QString dir = runtime + "/wolfce/vulkan";
    QDir().mkpath(dir);
    auto overlay = buildVulkanOverlayEnvironment(dir.toStdString(), library.toStdString(),
                                                 env.value("VK_INSTANCE_LAYERS").toStdString());
    std::string error;
    // One manifest per bitness, both naming the same layer: each loader takes
    // the library it can load (a 32-bit game the 32-bit one).
    if (!writeVulkanOverlayManifest(overlay.manifestPath, library.toStdString(), error, overlay.layerName, "64")) return;
    if (const QString library32 = overlayLayerLibrary32(); !library32.isEmpty())
        writeVulkanOverlayManifest((dir + "/" + QString::fromStdString(overlay.layerName) + "_32.json").toStdString(),
                                   library32.toStdString(), error, overlay.layerName, "32");
    for (const auto& [name, value] : overlay.variables) {
        if (name == "VK_LAYER_PATH" && env.contains("VK_LAYER_PATH"))
            env.insert("VK_LAYER_PATH", QString::fromStdString(value) + ":" + env.value("VK_LAYER_PATH"));
        else
            env.insert(QString::fromStdString(name), QString::fromStdString(value));
    }
}

} // namespace ce::gui

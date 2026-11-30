#pragma once
/// System-wide (global) hotkeys via X11 XGrabKey. Unlike Qt::ApplicationShortcut,
/// these fire even while the *game* window is focused — which is how Cheat Engine
/// hotkeys are meant to work (toggle a cheat mid-play). Falls back gracefully
/// (registerHotkey returns false) when the platform isn't X11.

#include <QRect>
#include <QObject>
#include <QAbstractNativeEventFilter>
#include <QKeySequence>
#include <QHash>
#include <QSet>

#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
namespace ce::gui { class WaylandGlobalShortcuts; class PortalKeyBinder; }
#endif

/// Whether the game's X11 window is in sight: 1 when it is the active one, or
/// when another X11 window is active and nothing above the game covers it; 0
/// when it is minimised, covered, on another workspace, or the focus is in a
/// Wayland program (whose place cannot be asked); -1 not
/// known (no X11 display, or the game has no X11 window: a native Wayland
/// program, whose focus a desktop tells nobody). A Steam game is found by its
/// window class "steam_app_<id>", any other by the window's process id.
/// With `nativeRect`, also where the game's window is, in X11 root pixels
/// (an empty rectangle when it is not known).
/// `window` receives the game's X11 window (0 when there is none) and
/// `minimised` whether it is minimised or on another workspace.
int x11GameWindowState(const QString& steamAppId, qint64 pid, QRect* nativeRect = nullptr,
                       unsigned long* window = nullptr, bool* minimised = nullptr);

class GlobalHotkeyManager : public QObject, public QAbstractNativeEventFilter {
    Q_OBJECT
public:
    explicit GlobalHotkeyManager(QObject* parent = nullptr);
    ~GlobalHotkeyManager() override;

    /// Grab `seq` system-wide and associate it with `id` (replacing any prior
    /// grab for `id`). Returns false if not on X11 or the key can't be mapped.
    /// `name` is the stable portal shortcut id on Wayland (letters, digits and
    /// '_'; "ce_hotkey_<id>" when empty), `description` what the desktop shows.
    bool registerHotkey(int id, const QKeySequence& seq, const QString& name = {},
                        const QString& description = {});
    void unregisterHotkey(int id);
    void clear();

    /// Whether the registered keys are really taken from the desktop. While
    /// off (no game is open) every registration is kept but no key is held,
    /// so Ctrl+Shift+1 and the like stay with the user's other programs.
    /// Turning it on again costs no new question on a Wayland desktop: the
    /// list asked for is the one already allowed. On by default.
    void setKeysHeld(bool held);
    bool keysHeld() const { return keysHeld_; }

    bool nativeEventFilter(const QByteArray& eventType, void* message,
                           qintptr* result) override;

signals:
    /// `autoRepeat`: the key is held and this is a repeat of the press.
    void activated(int id, bool autoRepeat);

private:
    // On a Wayland session with Qt on XWayland both paths are armed: the X11
    // grab sees keys while an X11 window (a Proton game) has the keyboard,
    // the portal sees them everywhere (a native Wayland game). One press that
    // reaches both must switch a cheat once.
    bool keysHeld_ = true;
    QHash<int, qint64> lastFiredMs_;
    bool firstOfPress(int id);
    struct Grab { quint32 keycode = 0; quint32 modmask = 0; };
    QHash<int, Grab> grabs_;   // id -> grab
    void ungrabOne(const Grab& g);
    bool grabOne(const Grab& g);
    // X11 autorepeat: keys pressed and not yet released, and the last release.
    // Without detectable autorepeat, X sends a release and a press with the
    // same timestamp for each repeat.
    QSet<quint32> held_;
    QHash<quint32, quint32> lastRelease_;   // keycode -> time

#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    // Wayland path: under a Wayland session there is no XGrabKey, so hotkeys go
    // through the xdg-desktop-portal GlobalShortcuts client. Both register and
    // clear feed this, and the portal's activated(name) is funnelled back into
    // the same activated(int) signal so callers are unaffected by the platform.
    ce::gui::WaylandGlobalShortcuts* wayland_ = nullptr;   // null unless on Wayland
    bool rebindQueued_ = false;      // a coalesced rebind is already scheduled
    ce::gui::PortalKeyBinder* waylandBinder_ = nullptr;   // asks for the keys in one never-shrinking list
    QHash<int, QString> waylandTriggers_;   // id -> "CTRL+SHIFT+G"
    struct WaylandName { QString name, description; };
    QHash<int, WaylandName> waylandNames_;   // id -> portal shortcut id and text
    void initWayland();
    bool tryRegisterWayland(int id, const QKeySequence& seq, const QString& name, const QString& description);
    void scheduleWaylandRebind();
    void rebindWayland();
#endif
};

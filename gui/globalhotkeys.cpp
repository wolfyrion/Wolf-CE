#include "gui/globalhotkeys.hpp"

#include <QSettings>
#include <vector>
#include <QDateTime>
#include <QCoreApplication>

// Wayland portal client + the Qt bits the Wayland helpers need. Included up here
// (before any X11 headers below) so they parse free of Xlib's macro pollution.
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
#include "gui/wayland_global_shortcuts.hpp"
#include "gui/cheat_keys.hpp"
#include <QGuiApplication>
#include <QDBusConnection>
#include <QMetaObject>
#include <QList>
#include <algorithm>
#endif

#ifndef CECORE_HAVE_X11_HOTKEYS

// Non-X11 build: no XGrabKey. The Wayland portal path (if compiled in and we are
// on a Wayland session) handles global hotkeys; otherwise registerHotkey reports
// failure so callers fall back to Qt::ApplicationShortcut.
GlobalHotkeyManager::GlobalHotkeyManager(QObject* parent) : QObject(parent) {
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    initWayland();
#endif
}
GlobalHotkeyManager::~GlobalHotkeyManager() {}
bool GlobalHotkeyManager::registerHotkey(int id, const QKeySequence& seq, const QString& name,
                                         const QString& description) {
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    if (tryRegisterWayland(id, seq, name, description)) return true;
#else
    (void)id; (void)seq; (void)name; (void)description;
#endif
    return false;
}
void GlobalHotkeyManager::unregisterHotkey(int id) {
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    waylandNames_.remove(id);
    if (waylandTriggers_.remove(id)) scheduleWaylandRebind();
#else
    (void)id;
#endif
}
void GlobalHotkeyManager::clear() {
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    waylandNames_.clear();
    if (!waylandTriggers_.isEmpty()) { waylandTriggers_.clear(); scheduleWaylandRebind(); }
#endif
}
void GlobalHotkeyManager::ungrabOne(const Grab&) {}
bool GlobalHotkeyManager::grabOne(const Grab&) { return false; }
void GlobalHotkeyManager::setKeysHeld(bool held) {
    if (held == keysHeld_) return;
    keysHeld_ = held;
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    scheduleWaylandRebind();
#endif
}
bool GlobalHotkeyManager::nativeEventFilter(const QByteArray&, void*, qintptr*) { return false; }

#else

// Also included above when Wayland hotkeys are built; needed here without them.
#include <QGuiApplication>  // NOLINT(readability-duplicate-include)
#include <QList>            // NOLINT(readability-duplicate-include)

// Qt's X11 native interface (display() = Xlib Display*, connection() = xcb).
#include <QtGui/qguiapplication_platform.h>

// xcb, for decoding the KeyPress events Qt hands us via nativeEventFilter.
#include <xcb/xcb.h>

// Xlib, for XGrabKey / XKeysymToKeycode — simpler than the xcb equivalents and it
// shares Qt's connection. Include LAST and immediately scrub the macros it defines
// (KeyPress, None, Bool, …) that collide with Qt identifiers used elsewhere.
#include <X11/Xlib.h>
#include <X11/Xatom.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>
#undef KeyPress
#undef KeyRelease
#undef FocusIn
#undef FocusOut
#undef None
#undef Bool
#undef Status
#undef Unsorted
#undef CursorShape

namespace {

// The X11 lock modifiers (CapsLock, NumLock and their combination) are part of the
// key state, so a grab must be registered for every combination or the hotkey
// silently fails whenever CapsLock/NumLock happens to be on.
constexpr unsigned kLockMasks[] = {
    0,
    LockMask,             // CapsLock
    Mod2Mask,             // NumLock
    LockMask | Mod2Mask,
};

Display* x11Display() {
    if (auto* x11 = qGuiApp->nativeInterface<QNativeInterface::QX11Application>())
        return x11->display();
    return nullptr;
}

unsigned long qtKeyToKeysym(int key, bool keypad = false) {
    // Keypad keys are their own keysyms: grabbing the top-row digit instead
    // would take that key from every application.
    if (keypad) {
        if (key >= Qt::Key_0 && key <= Qt::Key_9) return XK_KP_0 + (key - Qt::Key_0);
        switch (key) {
            case Qt::Key_Asterisk: return XK_KP_Multiply;
            case Qt::Key_Plus:     return XK_KP_Add;
            case Qt::Key_Minus:    return XK_KP_Subtract;
            case Qt::Key_Period:   return XK_KP_Decimal;
            case Qt::Key_Slash:    return XK_KP_Divide;
            case Qt::Key_Enter:    return XK_KP_Enter;
            default:               return NoSymbol;
        }
    }
    if (key >= Qt::Key_A && key <= Qt::Key_Z) return XK_a + (key - Qt::Key_A);
    if (key >= Qt::Key_0 && key <= Qt::Key_9) return XK_0 + (key - Qt::Key_0);
    if (key >= Qt::Key_F1 && key <= Qt::Key_F35) return XK_F1 + (key - Qt::Key_F1);
    switch (key) {
        case Qt::Key_Space:     return XK_space;
        case Qt::Key_Insert:    return XK_Insert;
        case Qt::Key_Delete:    return XK_Delete;
        case Qt::Key_Home:      return XK_Home;
        case Qt::Key_End:       return XK_End;
        case Qt::Key_PageUp:    return XK_Prior;
        case Qt::Key_PageDown:  return XK_Next;
        case Qt::Key_Left:      return XK_Left;
        case Qt::Key_Right:     return XK_Right;
        case Qt::Key_Up:        return XK_Up;
        case Qt::Key_Down:      return XK_Down;
        case Qt::Key_Return:    return XK_Return;
        case Qt::Key_Enter:     return XK_KP_Enter;
        case Qt::Key_Tab:       return XK_Tab;
        case Qt::Key_Escape:    return XK_Escape;
        case Qt::Key_Backspace: return XK_BackSpace;
        case Qt::Key_Minus:     return XK_minus;
        case Qt::Key_Equal:     return XK_equal;
        case Qt::Key_Plus:      return XK_plus;
        case Qt::Key_Comma:     return XK_comma;
        case Qt::Key_Period:    return XK_period;
        case Qt::Key_Slash:     return XK_slash;
        case Qt::Key_Semicolon: return XK_semicolon;
        default:                return NoSymbol;
    }
}

unsigned qtModsToX11(Qt::KeyboardModifiers mods) {
    unsigned m = 0;
    if (mods & Qt::ShiftModifier)   m |= ShiftMask;
    if (mods & Qt::ControlModifier) m |= ControlMask;
    if (mods & Qt::AltModifier)     m |= Mod1Mask;
    if (mods & Qt::MetaModifier)    m |= Mod4Mask;   // Super/Windows
    return m;
}

} // namespace

GlobalHotkeyManager::GlobalHotkeyManager(QObject* parent) : QObject(parent) {
    if (x11Display())
        qGuiApp->installNativeEventFilter(this);
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    // Under a Wayland session x11Display() is null (no XGrabKey); route through
    // the portal instead. On real X11 this is a no-op (platform isn't wayland).
    initWayland();
#endif
}

GlobalHotkeyManager::~GlobalHotkeyManager() {
    clear();
    if (x11Display())
        qGuiApp->removeNativeEventFilter(this);
}

bool GlobalHotkeyManager::registerHotkey(int id, const QKeySequence& seq, const QString& name,
                                         const QString& description) {
    unregisterHotkey(id);
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    // The portal on a Wayland session. With Qt on XWayland the X11 grab below
    // is armed as well (firstOfPress keeps one press to one activation); with
    // Qt on Wayland there is no X11 display and the portal is the only path.
    const bool viaPortal = tryRegisterWayland(id, seq, name, description);
    if (viaPortal && !x11Display()) return true;
#else
    (void)name; (void)description;
#endif
    Display* dpy = x11Display();
    if (!dpy || seq.isEmpty()) return false;

    // Use the first chord of the sequence (CE hotkeys are single chords).
    const QKeyCombination combo = seq[0];
    unsigned long keysym = qtKeyToKeysym(combo.key(), combo.keyboardModifiers() & Qt::KeypadModifier);
    if (keysym == NoSymbol) return false;
    KeyCode keycode = XKeysymToKeycode(dpy, keysym);
    if (keycode == 0) return false;

    unsigned mod = qtModsToX11(combo.keyboardModifiers());
    const Grab grab{(quint32)keycode, (quint32)mod};
    // Another record already holds this combination: share the grab.
    for (const auto& g : grabs_)
        if (g.keycode == grab.keycode && g.modmask == grab.modmask) { grabs_.insert(id, grab); return true; }

    // No game is open: the registration is kept, the key is taken when one is (setKeysHeld).
    if (keysHeld_ && !grabOne(grab)) return false;
    grabs_.insert(id, grab);
    return true;
}

bool GlobalHotkeyManager::grabOne(const Grab& grab) {
    Display* dpy = x11Display();
    if (!dpy) return false;
    // XGrabKey reports BadAccess (another client owns the combination)
    // asynchronously; catch it during the XSync, so the caller can fall back
    // instead of keeping a hotkey that never fires.
    static bool grabRefused = false;
    grabRefused = false;
    auto previous = XSetErrorHandler([](Display*, XErrorEvent* error) -> int {
        if (error->error_code == BadAccess) grabRefused = true;
        return 0;
    });
    Window root = DefaultRootWindow(dpy);
    for (unsigned lock : kLockMasks)
        XGrabKey(dpy, (KeyCode)grab.keycode, grab.modmask | lock, root, /*owner_events*/ True,
                 GrabModeAsync, GrabModeAsync);
    XSync(dpy, False);
    XSetErrorHandler(previous);
    if (grabRefused) {
        ungrabOne(grab);   // release the lock-mask variants that did succeed
        return false;
    }
    return true;
}

void GlobalHotkeyManager::setKeysHeld(bool held) {
    if (held == keysHeld_) return;
    keysHeld_ = held;
    // Each combination once, however many hotkeys share it.
    QList<Grab> distinct;
    for (const auto& g : grabs_) {
        bool seen = false;
        for (const auto& d : distinct) seen = seen || (d.keycode == g.keycode && d.modmask == g.modmask);
        if (!seen) distinct.push_back(g);
    }
    for (const auto& g : distinct) {
        if (held) (void)grabOne(g);
        else ungrabOne(g);
    }
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    scheduleWaylandRebind();
#endif
}

void GlobalHotkeyManager::ungrabOne(const Grab& g) {
    Display* dpy = x11Display();
    if (!dpy) return;
    Window root = DefaultRootWindow(dpy);
    for (unsigned lock : kLockMasks)
        XUngrabKey(dpy, (KeyCode)g.keycode, g.modmask | lock, root);
    XSync(dpy, False);
}

void GlobalHotkeyManager::unregisterHotkey(int id) {
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    waylandNames_.remove(id);
    if (waylandTriggers_.remove(id)) scheduleWaylandRebind();
#endif
    auto it = grabs_.find(id);
    if (it == grabs_.end()) return;
    const Grab grab = it.value();
    grabs_.erase(it);
    // XUngrabKey releases the combination for every record sharing it.
    for (const auto& g : grabs_)
        if (g.keycode == grab.keycode && g.modmask == grab.modmask) return;
    ungrabOne(grab);
}

void GlobalHotkeyManager::clear() {
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    waylandNames_.clear();
    if (!waylandTriggers_.isEmpty()) { waylandTriggers_.clear(); scheduleWaylandRebind(); }
#endif
    for (const auto& g : grabs_) ungrabOne(g);
    grabs_.clear();
}

bool GlobalHotkeyManager::nativeEventFilter(const QByteArray& eventType,
                                            void* message, qintptr*) {
    if (eventType != "xcb_generic_event_t") return false;
    auto* ev = static_cast<xcb_generic_event_t*>(message);
    const auto type = ev->response_type & ~0x80;
    if (type == XCB_KEY_RELEASE) {
        // Left for Qt; only noted, to tell a repeat from a new press.
        auto* release = reinterpret_cast<xcb_key_release_event_t*>(ev);
        if (held_.remove(release->detail)) lastRelease_.insert(release->detail, release->time);
        return false;
    }
    if (type != XCB_KEY_PRESS) return false;

    auto* ke = reinterpret_cast<xcb_key_press_event_t*>(ev);
    // Strip the lock bits from the reported state before comparing.
    quint32 state = ke->state & (ShiftMask | ControlMask | Mod1Mask | Mod4Mask);
    // Every record bound to this combination fires, not just the first one
    // the hash happens to yield.
    QList<int> ids;
    for (auto it = grabs_.constBegin(); it != grabs_.constEnd(); ++it)
        if (ke->detail == it.value().keycode && state == it.value().modmask) ids.push_back(it.key());
    if (ids.isEmpty()) return false;
    // A held key repeats: as presses alone (detectable autorepeat), or as a
    // release and a press with the same timestamp.
    const auto released = lastRelease_.constFind(ke->detail);
    const bool repeat = held_.contains(ke->detail) ||
        (released != lastRelease_.constEnd() && released.value() == ke->time);
    held_.insert(ke->detail);
    for (int id : ids) if (repeat || firstOfPress(id)) emit activated(id, repeat);
    return true;   // consume
}

#endif // CECORE_HAVE_X11_HOTKEYS

#ifdef CECORE_HAVE_X11_HOTKEYS
int x11GameWindowState(const QString& steamAppId, qint64 pid, QRect* nativeRect, unsigned long* window, bool* minimised) {
    if (nativeRect) *nativeRect = QRect();
    if (window) *window = 0;
    if (minimised) *minimised = false;
    auto* x11 = qGuiApp ? qGuiApp->nativeInterface<QNativeInterface::QX11Application>() : nullptr;
    Display* dpy = x11 ? x11->display() : nullptr;
    if (!dpy) return -1;
    // Windows come and go while they are asked about: a BadWindow is no error here.
    auto previous = XSetErrorHandler([](Display*, XErrorEvent*) -> int { return 0; });
    const Window root = DefaultRootWindow(dpy);
    auto windowsOf = [&](const char* property) {
        std::vector<Window> out;
        Atom type = 0; int format = 0; unsigned long count = 0, after = 0; unsigned char* data = nullptr;
        if (XGetWindowProperty(dpy, root, XInternAtom(dpy, property, 0), 0, 4096, 0, XA_WINDOW, &type, &format,
                               &count, &after, &data) == Success && data) {
            if (format == 32) for (unsigned long i = 0; i < count; ++i) out.push_back(static_cast<Window>(reinterpret_cast<unsigned long*>(data)[i]));
            XFree(data);
        }
        return out;
    };
    const QByteArray wantedClass = steamAppId.isEmpty() ? QByteArray() : "steam_app_" + steamAppId.toLatin1();
    auto isGame = [&](Window w) {
        if (!w) return false;
        if (!wantedClass.isEmpty()) {
            XClassHint hint{};
            bool match = false;
            if (XGetClassHint(dpy, w, &hint)) {
                match = (hint.res_name && wantedClass == hint.res_name) || (hint.res_class && wantedClass == hint.res_class);
                if (hint.res_name) XFree(hint.res_name);
                if (hint.res_class) XFree(hint.res_class);
            }
            return match;
        }
        Atom type = 0; int format = 0; unsigned long count = 0, after = 0; unsigned char* data = nullptr;
        bool match = false;
        if (XGetWindowProperty(dpy, w, XInternAtom(dpy, "_NET_WM_PID", 0), 0, 1, 0, XA_CARDINAL, &type, &format,
                               &count, &after, &data) == Success && data) {
            if (format == 32 && count == 1) match = static_cast<qint64>(reinterpret_cast<unsigned long*>(data)[0]) == pid;
            XFree(data);
        }
        return match;
    };
    Window gameWindow = 0;
    for (Window w : windowsOf("_NET_CLIENT_LIST")) if (isGame(w)) { gameWindow = w; break; }
    int state = -1;
    if (gameWindow) {
        auto rectOf = [&](Window win) {
            Window rootReturn = 0, child = 0;
            int x = 0, y = 0, rx = 0, ry = 0;
            unsigned int w = 0, h = 0, border = 0, depth = 0;
            if (XGetGeometry(dpy, win, &rootReturn, &x, &y, &w, &h, &border, &depth) &&
                XTranslateCoordinates(dpy, win, root, 0, 0, &rx, &ry, &child) && w > 0 && h > 0)
                return QRect(rx, ry, static_cast<int>(w), static_cast<int>(h));
            return QRect();
        };
        auto cardinalOf = [&](Window win, const char* property) -> long {
            Atom type = 0; int format = 0; unsigned long count = 0, after = 0; unsigned char* data = nullptr;
            long value = -2;
            if (XGetWindowProperty(dpy, win, XInternAtom(dpy, property, 0), 0, 1, 0, XA_CARDINAL, &type, &format,
                                   &count, &after, &data) == Success && data) {
                if (format == 32 && count == 1) value = static_cast<long>(reinterpret_cast<unsigned long*>(data)[0] & 0xFFFFFFFFul);
                XFree(data);
            }
            return value;
        };
        // Minimised, or on another workspace.
        auto hidden = [&](Window win) {
            Atom type = 0; int format = 0; unsigned long count = 0, after = 0; unsigned char* data = nullptr;
            bool is = false;
            const Atom hiddenAtom = XInternAtom(dpy, "_NET_WM_STATE_HIDDEN", 0);
            if (XGetWindowProperty(dpy, win, XInternAtom(dpy, "_NET_WM_STATE", 0), 0, 64, 0, XA_ATOM, &type, &format,
                                   &count, &after, &data) == Success && data) {
                if (format == 32) for (unsigned long i = 0; i < count; ++i) if (reinterpret_cast<unsigned long*>(data)[i] == hiddenAtom) is = true;
                XFree(data);
            }
            if (is) return true;
            const long desktop = cardinalOf(win, "_NET_WM_DESKTOP"), current = cardinalOf(root, "_NET_CURRENT_DESKTOP");
            return desktop >= 0 && current >= 0 && desktop != 0xFFFFFFFFl && desktop != current;
        };
        const auto active = windowsOf("_NET_ACTIVE_WINDOW");
        const Window activeWindow = active.empty() ? 0 : active.front();
        state = activeWindow && isGame(activeWindow) ? 1 : 0;
        // A game with several windows (a launcher, a console): the active one is the one to follow.
        if (state == 1) gameWindow = activeWindow;
        const QRect gameRect = rectOf(gameWindow);
        if (nativeRect) *nativeRect = gameRect;
        if (window) *window = gameWindow;
        if (minimised) *minimised = hidden(gameWindow);
        // Not in front, but in sight: the focus is in another X11 window (Wolf
        // CE on a second screen) and no window above the game covers it. With
        // no active X11 window the focus is in a Wayland program, whose place
        // cannot be asked here: the box stays away then.
        if (state == 0 && activeWindow && gameRect.isValid() && !hidden(gameWindow)) {
            const auto stack = windowsOf("_NET_CLIENT_LIST_STACKING");   // bottom to top
            const auto at = std::find(stack.begin(), stack.end(), gameWindow);
            // GNOME names a placeholder of its own as the active window while
            // the focus is in a Wayland program: only a window of the list counts.
            bool covered = at == stack.end() || std::find(stack.begin(), stack.end(), activeWindow) == stack.end();
            for (auto above = at == stack.end() ? at : at + 1; above != stack.end() && !covered; ++above)
                if (!hidden(*above) && rectOf(*above).intersects(gameRect)) covered = true;
            if (!covered) state = 1;
        }
    }
    XSync(dpy, False);
    XSetErrorHandler(previous);
    return state;
}
#else
int x11GameWindowState(const QString&, qint64, QRect* nativeRect, unsigned long* window, bool* minimised) {
    if (nativeRect) *nativeRect = QRect();
    if (window) *window = 0;
    if (minimised) *minimised = false;
    return -1;
}
#endif

// One activation per press: a second report of the same id within 150 ms
// (the other path seeing the same key) is dropped.
bool GlobalHotkeyManager::firstOfPress(int id) {
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const qint64 last = lastFiredMs_.value(id, 0);
    lastFiredMs_[id] = now;
    return now - last > 150;
}

#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
// ── Wayland portal path (shared by both the X11 and non-X11 builds above) ──
// Defined once here; the constructors call initWayland(), registerHotkey() calls
// tryRegisterWayland(), and clear()/unregisterHotkey() feed the trigger set.

void GlobalHotkeyManager::initWayland() {
    if (!qGuiApp) return;
    // The portal path on any Wayland session, also when Qt itself runs on
    // XWayland (Wolf CE's choice on GNOME, for the title bar): an X11 grab
    // never sees a key pressed in a native Wayland window, so a cheat's key
    // did nothing in such a game. On a real X11 session there is no portal
    // need: XGrabKey sees everything.
    const bool waylandSession = !qEnvironmentVariableIsEmpty("WAYLAND_DISPLAY") ||
                                qEnvironmentVariable("XDG_SESSION_TYPE") == QLatin1String("wayland");
    if (!waylandSession) return;
    // With a capability on this process the portal cannot identify it and
    // refuses: a helper without capabilities asks in its place.
    ce::gui::WaylandGlobalShortcuts* w = nullptr;
    // WOLFCE_HOTKEY_HELPER=1 takes the helper without a capability too (to check it).
    if (ce::gui::processHoldsCapabilities() || qEnvironmentVariableIntValue("WOLFCE_HOTKEY_HELPER") == 1)
        w = new ce::gui::HelperGlobalShortcuts(QCoreApplication::applicationFilePath(), this);
    else
        w = new ce::gui::WaylandGlobalShortcuts(
            QDBusConnection::sessionBus(),
            QStringLiteral("org.freedesktop.portal.Desktop"), this);
    if (!w->portalAvailable()) { delete w; return; }   // no portal: stay on fallback
    wayland_ = w;

    // The portal reports fires by shortcut *name* (the registered name, or
    // "ce_hotkey_<id>"); translate back to the integer id and re-emit our
    // platform-neutral activated() so callers (MainWindow) need no
    // Wayland-specific wiring. The portal fires once per press.
    connect(wayland_, &ce::gui::WaylandGlobalShortcuts::activated, this,
            [this](const QString& name) {
                QList<int> ids;   // an action may re-register every hotkey
                // A shortcut is a key: every hotkey on that key fires. A key that is
                // held for the list's sake and has no hotkey now does nothing.
                for (auto it = waylandTriggers_.constBegin(); it != waylandTriggers_.constEnd(); ++it)
                    if (ce::gui::portalKeyId(it.value()) == name) ids.push_back(it.key());
                for (int id : ids) if (firstOfPress(id)) emit activated(id, false);
            });
    // The keys allowed so far live in the settings, so the list is the same after a restart.
    waylandBinder_ = new ce::gui::PortalKeyBinder(
        wayland_,
        // Without any scheme's cheat keys: the current scheme's come from `fixed`, and
        // another scheme's are given back to the desktop when the scheme changes.
        [] { return ce::gui::portalWithoutCheatKeys(QSettings().value(QStringLiteral("hotkeys/portalKeys")).toStringList()); },
        [](const QStringList& keys) { QSettings().setValue(QStringLiteral("hotkeys/portalKeys"), keys); },
        [] { return ce::gui::portalCheatKeyTriggers(ce::gui::cheatKeyScheme()); }, this);
    waylandBinder_->start();
}

bool GlobalHotkeyManager::tryRegisterWayland(int id, const QKeySequence& seq, const QString& name,
                                             const QString& description) {
    if (!wayland_) return false;
    const QString trigger = ce::gui::keySequenceToPortalTrigger(seq);
    if (trigger.isEmpty()) return false;   // unmappable: let the caller fall back
    waylandTriggers_.insert(id, trigger);
    waylandNames_.insert(id, {name, description});
    scheduleWaylandRebind();
    return true;
}

// Coalesce the burst of register/clear calls that rebuildValueHotkeys makes into
// a single BindShortcuts once the current event-loop turn settles.
void GlobalHotkeyManager::scheduleWaylandRebind() {
    if (!wayland_ || rebindQueued_) return;
    rebindQueued_ = true;
    QMetaObject::invokeMethod(this, [this] {
        rebindQueued_ = false;
        rebindWayland();
    }, Qt::QueuedConnection);
}

void GlobalHotkeyManager::rebindWayland() {
    if (!waylandBinder_) return;
    // Each key in use with what it does, when exactly one hotkey has it. The
    // binder asks the desktop for these, the ten cheat keys and every key
    // allowed before, in one request, named by key (ce::gui::PortalKeyBinder).
    QMap<QString, QString> uses;
    QHash<QString, int> count;
    // With no game open no key is in use: the binder then lets go of all of them.
    for (auto it = waylandTriggers_.constBegin(); keysHeld_ && it != waylandTriggers_.constEnd(); ++it) {
        const QString description = waylandNames_.value(it.key()).description;
        uses[it.value()] = ++count[it.value()] == 1 ? description : QString();
    }
    waylandBinder_->setKeysInUse(uses);
}
#endif // CECORE_HAVE_WAYLAND_HOTKEYS

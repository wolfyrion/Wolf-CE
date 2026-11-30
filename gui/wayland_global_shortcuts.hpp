#pragma once
/// Wayland global hotkeys via the XDG Desktop Portal GlobalShortcuts interface
/// (org.freedesktop.portal.GlobalShortcuts). Under Wayland a client cannot grab
/// keys directly (no XGrabKey), so the compositor-mediated portal is the only
/// way to get shortcuts that fire while the *game* is focused. This mirrors the
/// X11 `GlobalHotkeyManager` role for the Wayland path.
///
/// The portal uses the async Request pattern: each method returns a Request
/// object path and the real result arrives on that object's Response signal.
/// This class drives that pattern with QtDBus and emits activated() when the
/// portal reports a bound shortcut fired.
///
/// The method/signal signatures here are matched to the authoritative
/// org.freedesktop.portal.GlobalShortcuts XML. Behaviour against a real portal
/// still needs a live Wayland session to validate end to end; the accompanying
/// test exercises the call format + signal decode against a mock portal.

#include <QObject>
#include <QMap>

#include <functional>
#include <QProcess>
#include <QDBusConnection>
#include <QDBusArgument>
#include <QDBusMessage>
#include <QString>
#include <QVariantMap>
#include <QList>
#include <QKeySequence>

// Portal shortcut entry: the (s a{sv}) struct inside BindShortcuts' `a(sa{sv})`
// array — a shortcut id plus a metadata dict (description, preferred_trigger).
// Shared with the mock-portal test so both marshal the exact same wire type.
struct CePortalShortcut {
    QString id;
    QVariantMap meta;
};
Q_DECLARE_METATYPE(CePortalShortcut)
Q_DECLARE_METATYPE(QList<CePortalShortcut>)

QDBusArgument& operator<<(QDBusArgument& arg, const CePortalShortcut& s);
const QDBusArgument& operator>>(const QDBusArgument& arg, CePortalShortcut& s);

namespace ce::gui {

class WaylandGlobalShortcuts : public QObject {
    Q_OBJECT
public:
    /// `connection` is the bus to talk on (defaults to the session bus) and
    /// `service` the portal service name; both are injectable so a test can point
    /// the client at a mock portal on a private bus.
    explicit WaylandGlobalShortcuts(
        QDBusConnection connection = QDBusConnection::sessionBus(),
        QString service = QStringLiteral("org.freedesktop.portal.Desktop"),
        QObject* parent = nullptr);

    /// True when the portal service owns a name on the bus (i.e. a portal is
    /// reachable). On X11-only systems this is false and the caller should keep
    /// using the X11 path.
    virtual bool portalAvailable() const;

    /// Begin a GlobalShortcuts session. Emits sessionReady() (or sessionFailed())
    /// when the portal answers the CreateSession Request.
    virtual void createSession();

    /// Bind one shortcut id with a human description and a preferred trigger
    /// (e.g. "CTRL+SHIFT+F1"). Valid after sessionReady(). Emits shortcutsBound()
    /// when the BindShortcuts Request answers.
    void bindShortcut(const QString& id, const QString& description,
                      const QString& preferredTrigger);

    /// Bind a whole set of shortcuts in one BindShortcuts call. The portal binds
    /// the session's shortcuts as a set, so callers with several hotkeys should
    /// prefer this over repeated bindShortcut() calls. Emits shortcutsBound().
    virtual void bindShortcuts(const QList<CePortalShortcut>& shortcuts);

    QString sessionHandle() const { return sessionHandle_; }

    /// Close the session (org.freedesktop.portal.Session.Close), which releases
    /// every shortcut bound in it. createSession() starts a new one.
    virtual void closeSession();

signals:
    void sessionReady();
    void sessionFailed(const QString& reason);
    void shortcutsBound();
    void activated(const QString& shortcutId);

private slots:
    void onCreateSessionResponse(uint response, const QVariantMap& results);
    void onBindResponse(uint response, const QVariantMap& results);
    // Connected with a raw-message slot: QtDBus rejects a typed multi-arg slot for
    // this signal's (osta{sv}) signature, and the raw form is robust.
    void onActivated(const QDBusMessage& message);

private:
    QString newToken(const QString& prefix);
    QString requestPathFor(const QString& token) const;

    QDBusConnection bus_;
    QString service_;
    QString sessionHandle_;
    int tokenCounter_ = 0;
    bool registered_ = false;   // this connection told the portal its application id
};

/// The same shortcuts through a helper process, for a Wolf CE that holds a
/// capability (setcap cap_sys_ptrace). The kernel lets no process without
/// that capability look at one that has it, so xdg-desktop-portal cannot
/// identify Wolf CE ("Unable to open /proc/<pid>/root") and refuses it. The
/// helper is this program started with --hotkey-helper: it gives up every
/// capability first, talks to the portal, and reports each activation on its
/// standard output. It never opens a game.
///
/// Lines, tab separated. To the helper: SESSION, BIND <id> <description>
/// <trigger>, COMMIT, CLOSE. From it: READY, FAILED <reason>, BOUND, ACT <id>.
class HelperGlobalShortcuts : public WaylandGlobalShortcuts {
    Q_OBJECT
public:
    explicit HelperGlobalShortcuts(const QString& program, QObject* parent = nullptr);
    ~HelperGlobalShortcuts() override;
    bool portalAvailable() const override;
    void createSession() override;
    void bindShortcuts(const QList<CePortalShortcut>& shortcuts) override;
    void closeSession() override;

private:
    void send(const QString& line);
    void readLines();
    QProcess* helper_ = nullptr;
    QString program_;
    QByteArray pending_;
    QByteArray queued_;   // lines for the helper, written once it runs
};

/// Whether this process holds any capability (the case that needs the helper).
bool processHoldsCapabilities();

/// The helper's main(): drops the capabilities, then serves the lines above
/// until its standard input closes.
int runShortcutHelper(int argc, char** argv);

/// Convert a Qt key sequence to an XDG portal "preferred_trigger" string, e.g.
/// QKeySequence("Ctrl+Shift+G") -> "CTRL+SHIFT+G". Modifiers are emitted in the
/// fixed order CTRL, ALT, SHIFT, LOGO (super) followed by the key name, matching
/// the trigger syntax the GlobalShortcuts portal expects. Returns an empty string
/// if the sequence carries no key. Only the first chord is used (CE hotkeys are
/// single chords). This is a best-effort *preferred* trigger; the compositor may
/// present its own rebinding UI and choose a different one.
QString keySequenceToPortalTrigger(const QKeySequence& seq);

/// The portal shortcut id of a key combination: "key_ctrl_shift_1" for
/// "CTRL+SHIFT+1". A shortcut is named after its key, not after the cheat it
/// switches: GNOME asks the user again for every id it has not seen, so ids
/// that came from a table's records asked again with every other table.
QString portalKeyId(const QString& trigger);

/// The triggers of the ten cheat keys of a scheme (gui/cheat_keys.hpp):
/// "CTRL+ALT+SHIFT+0" to "...+9", "CTRL+SHIFT+0" to "...+9", or "CTRL+F10"
/// and "CTRL+F1" to "CTRL+F9".
QStringList portalCheatKeyTriggers(const QString& scheme);

/// `remembered` without the cheat keys of any scheme: the current scheme's
/// are asked for anyway, and another scheme's are given back when the user
/// changes the scheme.
QStringList portalWithoutCheatKeys(const QStringList& remembered);

/// The triggers to ask the portal for in one request: `needed` now, the ten
/// cheat keys (`fixed`) and every key the user allowed before (`remembered`), sorted,
/// each once. GNOME keeps only the last list it was asked for and asks about
/// anything not on it, so the list must not shrink between requests. Empty
/// when nothing is needed: then no key is held at all.
QStringList portalBindSet(const QStringList& needed, const QStringList& remembered, const QStringList& fixed);

/// Keeps one portal session holding portalBindSet() of the keys in use: it
/// asks for the whole list in one request, asks again (in a new session,
/// which is the only way to change a session's shortcuts) only when the list
/// really changes, and lets go of every key when none is in use. The keys
/// allowed so far are kept through `load` and `save` (the settings).
class PortalKeyBinder : public QObject {
    Q_OBJECT
public:
    /// `fixed` gives the ten cheat keys of the scheme in use now.
    PortalKeyBinder(WaylandGlobalShortcuts* portal, std::function<QStringList()> load,
                    std::function<void(const QStringList&)> save, std::function<QStringList()> fixed,
                    QObject* parent = nullptr);
    /// Open the first session. The keys set before it is ready are bound then.
    void start();
    /// The keys in use now: trigger -> what the key does ("" when several
    /// hotkeys share it or it has no text). Call whenever they change.
    void setKeysInUse(const QMap<QString, QString>& uses);
    /// The triggers the session holds (empty: no request is standing).
    QStringList boundKeys() const { return bound_ ? boundKeys_ : QStringList(); }

private:
    void apply();
    WaylandGlobalShortcuts* portal_;
    std::function<QStringList()> load_;
    std::function<void(const QStringList&)> save_;
    std::function<QStringList()> fixed_;
    QMap<QString, QString> uses_;
    QStringList boundKeys_;
    bool ready_ = false, bound_ = false;
};

} // namespace ce::gui

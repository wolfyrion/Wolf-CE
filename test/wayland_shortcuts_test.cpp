/// Validates WaylandGlobalShortcuts against a mock XDG GlobalShortcuts portal.
///
/// The mock implements the authoritative org.freedesktop.portal.GlobalShortcuts
/// interface (CreateSession / BindShortcuts + the async Request/Response pattern
/// + the Activated signal). Because the client and mock share one bus connection,
/// the mock derives the Request object path the same way the client predicts it.
///
/// This exercises the message FORMAT (a{sv} options, the a(sa{sv}) shortcuts
/// marshalling, the Activated signal signature) against the real interface shape,
/// and the request round-trip + signal decode against the mock's behaviour.
/// End-to-end behaviour against a real compositor's portal still needs a live
/// Wayland session; this is the most that is verifiable headlessly. Skips when no
/// session bus is available (e.g. plain CI without dbus-run-session).

#include "gui/wayland_global_shortcuts.hpp"

#include <QCoreApplication>
#include <QDBusAbstractAdaptor>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusMetaType>
#include <QEventLoop>
#include <QTimer>
#include <QVariantMap>

#include <cstdio>
#include <functional>

using ce::gui::WaylandGlobalShortcuts;

namespace {
constexpr const char* kMockService = "org.cheatengine.MockPortal";
constexpr const char* kPortalPath = "/org/freedesktop/portal/desktop";
constexpr const char* kRequestIface = "org.freedesktop.portal.Request";
constexpr const char* kShortcutsIface = "org.freedesktop.portal.GlobalShortcuts";

QString requestPath(QDBusConnection& bus, const QString& token) {
    QString unique = bus.baseService();
    if (unique.startsWith(':')) unique.remove(0, 1);
    unique.replace('.', '_');
    return QStringLiteral("/org/freedesktop/portal/desktop/request/") + unique +
           QStringLiteral("/") + token;
}

// Spin the event loop until `done` is true or `ms` elapses.
bool waitFor(const std::function<bool()>& done, int ms) {
    QEventLoop loop;
    QTimer timer;
    timer.setInterval(10);
    QObject::connect(&timer, &QTimer::timeout, &loop, [&] {
        if (done()) loop.quit();
    });
    QTimer::singleShot(ms, &loop, [&] { loop.quit(); });
    timer.start();
    if (!done()) loop.exec();
    return done();
}
} // namespace

// Mock portal state + async response driver.
class MockPortal : public QObject {
    Q_OBJECT
public:
    MockPortal(QDBusConnection conn, QObject* parent = nullptr)
        : QObject(parent), conn_(conn) {}

    void onRegister(const QString& appId) {
        registeredAs << appId;
        registeredBeforeSession = registeredBeforeSession || !createSessionSeen;
    }

    QDBusObjectPath onCreateSession(const QVariantMap& options) {
        createSessionSeen = true;
        ++sessions;
        const QString token = options.value(QStringLiteral("handle_token")).toString();
        const QString sessTok = options.value(QStringLiteral("session_handle_token")).toString();
        QString base = conn_.baseService();
        if (base.startsWith(':')) base.remove(0, 1);
        base.replace('.', '_');
        const QString sessionPath =
            QStringLiteral("/org/freedesktop/portal/desktop/session/") + base +
            QStringLiteral("/") + sessTok;
        const QString reqPath = requestPath(conn_, token);
        // Answer asynchronously, like the real portal.
        QTimer::singleShot(0, this, [this, reqPath, sessionPath] {
            QVariantMap results;
            results[QStringLiteral("session_handle")] = sessionPath;
            QDBusMessage sig = QDBusMessage::createSignal(reqPath, kRequestIface,
                                                          QStringLiteral("Response"));
            sig << uint(0) << results;
            conn_.send(sig);
        });
        return QDBusObjectPath(reqPath);
    }

    QDBusObjectPath onBindShortcuts(const QDBusObjectPath&,
                                    const QList<CePortalShortcut>& shortcuts,
                                    const QString&, const QVariantMap& options) {
        bindSeen = true;
        // GNOME's rule (its global shortcuts provider): the user is asked about every
        // id that was not in the list this program asked for the last time, and the
        // list kept is then this one.
        QStringList ids;
        QStringList descriptions;
        for (const auto& shortcut : shortcuts) {
            ids << shortcut.id;
            descriptions << shortcut.meta.value(QStringLiteral("description")).toString();
        }
        QStringList fresh;
        for (const QString& id : ids) if (!savedIds.contains(id)) fresh << id;
        savedIds = ids;
        binds << ids;
        bindDescriptions << descriptions;
        asked << fresh;
        if (!shortcuts.isEmpty()) {
            boundId = shortcuts.first().id;
            boundDescription = shortcuts.first().meta.value(QStringLiteral("description")).toString();
            boundTrigger = shortcuts.first().meta.value(QStringLiteral("preferred_trigger")).toString();
        }
        const QString token = options.value(QStringLiteral("handle_token")).toString();
        const QString reqPath = requestPath(conn_, token);
        QTimer::singleShot(0, this, [this, reqPath] {
            QDBusMessage sig = QDBusMessage::createSignal(reqPath, kRequestIface,
                                                          QStringLiteral("Response"));
            sig << uint(0) << QVariantMap();
            conn_.send(sig);
        });
        return QDBusObjectPath(reqPath);
    }

    void emitActivated(const QString& sessionHandle, const QString& id) {
        QDBusMessage sig = QDBusMessage::createSignal(kPortalPath, kShortcutsIface,
                                                      QStringLiteral("Activated"));
        sig << QDBusObjectPath(sessionHandle) << id << qulonglong(0) << QVariantMap();
        conn_.send(sig);
    }

    QStringList registeredAs;               // host registry: the application ids given
    bool registeredBeforeSession = false;   // and whether the first came before any portal call
    int sessions = 0;
    QList<QStringList> binds, bindDescriptions, asked;   // per BindShortcuts: its ids, texts, and the ids GNOME would ask about
    QStringList savedIds;                                  // what GNOME keeps: the last list
    bool createSessionSeen = false;
    bool bindSeen = false;
    QString boundId, boundDescription, boundTrigger;

private:
    QDBusConnection conn_;
};

// The host registry (xdg-desktop-portal 1.20): an application names itself.
class RegistryAdaptor : public QDBusAbstractAdaptor {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.freedesktop.host.portal.Registry")
public:
    explicit RegistryAdaptor(MockPortal* portal) : QDBusAbstractAdaptor(portal), portal_(portal) {}

public slots:
    void Register(const QString& appId, const QVariantMap&) { portal_->onRegister(appId); }

private:
    MockPortal* portal_;
};

// D-Bus adaptor exposing the GlobalShortcuts interface, forwarding to MockPortal.
class GlobalShortcutsAdaptor : public QDBusAbstractAdaptor {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.freedesktop.portal.GlobalShortcuts")
public:
    explicit GlobalShortcutsAdaptor(MockPortal* portal)
        : QDBusAbstractAdaptor(portal), portal_(portal) {}

public slots:
    QDBusObjectPath CreateSession(const QVariantMap& options) {
        return portal_->onCreateSession(options);
    }
    QDBusObjectPath BindShortcuts(const QDBusObjectPath& session,
                                  const QList<CePortalShortcut>& shortcuts,
                                  const QString& parentWindow, const QVariantMap& options) {
        return portal_->onBindShortcuts(session, shortcuts, parentWindow, options);
    }

private:
    MockPortal* portal_;
};

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    printf("\n── Test: Wayland GlobalShortcuts portal client ──\n");

    qDBusRegisterMetaType<CePortalShortcut>();
    qDBusRegisterMetaType<QList<CePortalShortcut>>();

    // Pure-function check of the QKeySequence -> portal trigger mapping. Needs no
    // bus, so it gates the exit code even where the session bus is unavailable.
    using ce::gui::keySequenceToPortalTrigger;
    const bool triggerOk =
        keySequenceToPortalTrigger(QKeySequence(QStringLiteral("Ctrl+Shift+G")))
            == QLatin1String("CTRL+SHIFT+G") &&
        keySequenceToPortalTrigger(QKeySequence(QStringLiteral("F1")))
            == QLatin1String("F1") &&
        keySequenceToPortalTrigger(QKeySequence(QStringLiteral("Alt+Meta+Space")))
            == QLatin1String("ALT+LOGO+SPACE") &&
        keySequenceToPortalTrigger(QKeySequence(QStringLiteral("Ctrl+Num+1")))
            == QLatin1String("CTRL+KP_1") &&
        keySequenceToPortalTrigger(QKeySequence()).isEmpty();
    printf("  keySequenceToPortalTrigger mapping: %s\n", triggerOk ? "OK" : "FAILED");

    // Shortcuts named by key, in one list that does not change between the
    // overlay key alone and the overlay key with a table's cheat keys (GNOME
    // asks again for every id that was not in the last list).
    using ce::gui::portalBindSet;
    using ce::gui::portalKeyId;
    const QStringList old10 = ce::gui::portalCheatKeyTriggers(QStringLiteral("ctrl+shift"));
    const QStringList new10 = ce::gui::portalCheatKeyTriggers(QStringLiteral("ctrl+alt+shift"));
    const QStringList f10 = ce::gui::portalCheatKeyTriggers(QStringLiteral("ctrl+f"));
    const QStringList overlayOnly = portalBindSet({QStringLiteral("CTRL+SHIFT+0")}, {}, old10);
    const QStringList withCheats = portalBindSet({QStringLiteral("CTRL+SHIFT+2"), QStringLiteral("CTRL+SHIFT+0"),
                                                  QStringLiteral("CTRL+SHIFT+1")}, {}, old10);
    const QStringList withOthers = portalBindSet({QStringLiteral("F1"), QStringLiteral("CTRL+SHIFT+1")},
                                                 {QStringLiteral("F5"), QStringLiteral("F1"), QString()}, old10);
    const bool listOk =
        portalKeyId(QStringLiteral("CTRL+SHIFT+1")) == QLatin1String("key_ctrl_shift_1") &&
        portalKeyId(QStringLiteral("F1")) == QLatin1String("key_f1") &&
        portalKeyId(QStringLiteral("CTRL+KP_1")) == QLatin1String("key_ctrl_kp_1") &&
        portalKeyId(QStringLiteral("ALT+LOGO+SPACE")) == QLatin1String("key_alt_logo_space") &&
        overlayOnly.size() == 10 && overlayOnly == withCheats && overlayOnly == old10 &&
        withOthers.size() == 12 && withOthers.contains(QStringLiteral("F1")) && withOthers.contains(QStringLiteral("F5")) &&
        withOthers.count(QStringLiteral("F1")) == 1 &&
        portalBindSet({}, {QStringLiteral("F5")}, old10).isEmpty() &&                       // nothing in use: no key is held
        portalBindSet(withOthers, withOthers, old10) == withOthers &&
        // The three schemes, and a change of scheme: the old scheme's ten are given back, other keys stay.
        new10.size() == 10 && new10.first() == QLatin1String("CTRL+ALT+SHIFT+0") && new10.last() == QLatin1String("CTRL+ALT+SHIFT+9") &&
        f10.first() == QLatin1String("CTRL+F10") && f10[1] == QLatin1String("CTRL+F1") && f10.last() == QLatin1String("CTRL+F9") &&
        portalKeyId(new10[3]) == QLatin1String("key_ctrl_alt_shift_3") &&
        ce::gui::portalWithoutCheatKeys(withOthers) == QStringList({QStringLiteral("F1"), QStringLiteral("F5")}) &&
        portalBindSet({new10[1]}, ce::gui::portalWithoutCheatKeys(withOthers), new10).size() == 12 &&
        !portalBindSet({new10[1]}, ce::gui::portalWithoutCheatKeys(withOthers), new10).contains(QStringLiteral("CTRL+SHIFT+1"));                         // asking again changes nothing
    printf("  shortcuts named by key, in one list that does not shrink: %s\n", listOk ? "OK" : "FAILED");

    QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        printf("  portal client round-trip: SKIPPED (no session bus)\n");
        return triggerOk && listOk ? 0 : 1;
    }
    if (!bus.registerService(QString::fromLatin1(kMockService))) {
        printf("  portal client round-trip: SKIPPED (cannot own mock service)\n");
        return triggerOk && listOk ? 0 : 1;
    }

    MockPortal mock(bus);
    new GlobalShortcutsAdaptor(&mock);
    new RegistryAdaptor(&mock);
    bus.registerObject(QString::fromLatin1(kPortalPath), &mock);

    WaylandGlobalShortcuts client(bus, QString::fromLatin1(kMockService));

    const bool availOk = client.portalAvailable();

    bool ready = false;
    QString handle;
    QObject::connect(&client, &WaylandGlobalShortcuts::sessionReady, &app, [&] {
        ready = true;
        handle = client.sessionHandle();
    });
    client.createSession();
    waitFor([&] { return ready; }, 3000);
    const bool sessionOk = ready && mock.createSessionSeen && !handle.isEmpty();

    bool bound = false;
    QObject::connect(&client, &WaylandGlobalShortcuts::shortcutsBound, &app, [&] { bound = true; });
    client.bindShortcut(QStringLiteral("toggle_god"), QStringLiteral("Toggle god mode"),
                        QStringLiteral("CTRL+SHIFT+G"));
    waitFor([&] { return bound; }, 3000);
    const bool bindOk = bound && mock.bindSeen &&
        mock.boundId == QLatin1String("toggle_god") &&
        mock.boundDescription == QLatin1String("Toggle god mode") &&
        mock.boundTrigger == QLatin1String("CTRL+SHIFT+G");

    QString fired;
    QObject::connect(&client, &WaylandGlobalShortcuts::activated, &app,
                     [&](const QString& id) { fired = id; });
    mock.emitActivated(handle, QStringLiteral("toggle_god"));
    waitFor([&] { return !fired.isEmpty(); }, 3000);
    const bool activatedOk = fired == QLatin1String("toggle_god");

    // The whole course of an evening, with the mock answering as GNOME does: a start
    // with the overlay key, a table's cheat keys, a key never used before, no hotkeys,
    // hotkeys again, and a restart. The user is asked twice in all: once for the ten
    // cheat keys and once for the new key.
    bool courseOk = false;
    {
        mock.binds.clear(); mock.bindDescriptions.clear(); mock.asked.clear(); mock.savedIds.clear();
        mock.sessions = 0;
        QStringList remembered;   // stands for the settings file
        auto load = [&] { return remembered; };
        auto save = [&](const QStringList& keys) { remembered = keys; };
        auto settle = [&](int binds) { waitFor([&] { return mock.binds.size() >= binds; }, 3000); waitFor([] { return false; }, 150); };
        const QString k0 = QStringLiteral("CTRL+SHIFT+0"), k1 = QStringLiteral("CTRL+SHIFT+1"), k2 = QStringLiteral("CTRL+SHIFT+2"),
                      f1 = QStringLiteral("F1");
        QStringList tenIds;
        const QStringList ten = ce::gui::portalCheatKeyTriggers(QStringLiteral("ctrl+shift"));
        auto fixed = [&] { return ten; };
        for (const QString& key : ten) tenIds << portalKeyId(key);

        auto* portal = new WaylandGlobalShortcuts(bus, QString::fromLatin1(kMockService), &app);
        auto* binder = new ce::gui::PortalKeyBinder(portal, load, save, fixed, &app);
        binder->setKeysInUse({{k0, QStringLiteral("Show or hide the overlay")}});   // before the session is ready
        binder->start();
        settle(1);
        const bool first = mock.binds.size() == 1 && mock.binds[0] == tenIds && mock.asked[0] == tenIds &&
                           mock.bindDescriptions[0][0] == QLatin1String("Wolf CE: Show or hide the overlay") &&
                           mock.bindDescriptions[0][1] == QLatin1String("Wolf CE hotkey CTRL + SHIFT + 1") &&
                           remembered.size() == 10;
        binder->setKeysInUse({{k0, QString()}, {k1, QStringLiteral("God mode")}, {k2, QStringLiteral("One hit kills")}});
        settle(1);
        const bool tableKeys = mock.binds.size() == 1 && mock.sessions == 1;         // the table's keys: nothing is asked
        binder->setKeysInUse({{k0, QString()}, {k1, QString()}, {f1, QStringLiteral("Table script")}});
        settle(2);
        const bool newKey = mock.binds.size() == 2 && mock.sessions == 2 && mock.binds[1].size() == 11 &&
                            mock.asked[1] == QStringList{QStringLiteral("key_f1")} && remembered.contains(f1);
        binder->setKeysInUse({});                                                     // no hotkey: the keys are let go
        settle(2);
        const bool letGo = mock.binds.size() == 2 && binder->boundKeys().isEmpty() && mock.sessions == 3;
        binder->setKeysInUse({{k2, QString()}});
        settle(3);
        const bool again = mock.binds.size() == 3 && mock.binds[2] == mock.binds[1] && mock.asked[2].isEmpty();
        // A restart: a new client, the same settings.
        delete binder;
        delete portal;
        auto* portal2 = new WaylandGlobalShortcuts(bus, QString::fromLatin1(kMockService), &app);
        auto* binder2 = new ce::gui::PortalKeyBinder(portal2, load, save, fixed, &app);
        binder2->start();
        binder2->setKeysInUse({{k0, QString()}});
        settle(4);
        binder2->setKeysInUse({{k0, QString()}, {k1, QString()}, {k2, QString()}, {f1, QString()}});
        settle(4);
        const bool restart = mock.binds.size() == 4 && mock.binds[3] == mock.binds[1] && mock.asked[3].isEmpty();
        int questions = 0;
        for (const auto& list : mock.asked) questions += list.isEmpty() ? 0 : 1;
        courseOk = first && tableKeys && newKey && letGo && again && restart && questions == 2;
        if (!courseOk) printf("    first=%d tableKeys=%d newKey=%d letGo=%d again=%d restart=%d questions=%d binds=%d sessions=%d\n",
                              first, tableKeys, newKey, letGo, again, restart, questions, int(mock.binds.size()), mock.sessions);
        delete binder2;
        delete portal2;
    }
    printf("  a start, a table, a new key and a restart ask the user twice in all: %s\n", courseOk ? "OK" : "FAILED");

    // Each client names itself once, before its first portal call, also across new sessions.
    const bool namedOk = mock.registeredBeforeSession && !mock.registeredAs.isEmpty() &&
                         mock.registeredAs.count(QStringLiteral("wolfce")) == mock.registeredAs.size() &&
                         mock.registeredAs.size() == 3;   // this client and the two of the course above
    if (!namedOk) printf("    registered %d time(s), before the session: %d\n", int(mock.registeredAs.size()), mock.registeredBeforeSession);
    printf("  the application names itself to the portal before its first call: %s\n", namedOk ? "OK" : "FAILED");
    printf("  portal available: %s\n", availOk ? "OK" : "FAILED");
    printf("  CreateSession round-trip: %s\n", sessionOk ? "OK" : "FAILED");
    printf("  BindShortcuts a(sa{sv}) marshalling: %s\n", bindOk ? "OK" : "FAILED");
    printf("  Activated signal decode: %s\n", activatedOk ? "OK" : "FAILED");

    const int failures = int(!triggerOk) + int(!listOk) + int(!availOk) + int(!sessionOk) +
                         int(!bindOk) + int(!activatedOk) + int(!courseOk) + int(!namedOk);
    return failures ? 1 : 0;
}

#include "wayland_shortcuts_test.moc"

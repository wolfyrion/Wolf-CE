#include "gui/wayland_global_shortcuts.hpp"
#include "gui/cheat_keys.hpp"

#include <QSet>

#include <QDBusArgument>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusMetaType>
#include <QVariant>
#include <QStringList>

// CePortalShortcut and its metatype declarations live in the header (shared with
// the mock-portal test); the marshalling operators are defined here.
QDBusArgument& operator<<(QDBusArgument& arg, const CePortalShortcut& s) {
    arg.beginStructure();
    arg << s.id << s.meta;
    arg.endStructure();
    return arg;
}
const QDBusArgument& operator>>(const QDBusArgument& arg, CePortalShortcut& s) {
    arg.beginStructure();
    arg >> s.id >> s.meta;
    arg.endStructure();
    return arg;
}

namespace ce::gui {

namespace {
constexpr const char* kPortalPath = "/org/freedesktop/portal/desktop";
constexpr const char* kShortcutsIface = "org.freedesktop.portal.GlobalShortcuts";
constexpr const char* kRequestIface = "org.freedesktop.portal.Request";
} // namespace

WaylandGlobalShortcuts::WaylandGlobalShortcuts(QDBusConnection connection,
                                               QString service, QObject* parent)
    : QObject(parent), bus_(std::move(connection)), service_(std::move(service)) {
    qDBusRegisterMetaType<CePortalShortcut>();
    qDBusRegisterMetaType<QList<CePortalShortcut>>();

    // Subscribe to the Activated signal up front so a shortcut firing after a
    // bind always reaches us, regardless of when the session was created.
    bus_.connect(service_, kPortalPath, kShortcutsIface, QStringLiteral("Activated"),
                 this, SLOT(onActivated(QDBusMessage)));
}

bool WaylandGlobalShortcuts::portalAvailable() const {
    auto* iface = bus_.interface();
    return iface && iface->isServiceRegistered(service_).value();
}

QString WaylandGlobalShortcuts::newToken(const QString& prefix) {
    return prefix + QString::number(++tokenCounter_);
}

QString WaylandGlobalShortcuts::requestPathFor(const QString& token) const {
    // The portal derives the Request object path from the caller's unique bus
    // name (":1.42" -> "1_42") and the handle_token. Predicting it lets us
    // subscribe to Response before issuing the call, avoiding a race.
    QString unique = bus_.baseService();
    if (unique.startsWith(':')) unique.remove(0, 1);
    unique.replace('.', '_');
    return QStringLiteral("/org/freedesktop/portal/desktop/request/") + unique +
           QStringLiteral("/") + token;
}

void WaylandGlobalShortcuts::createSession() {
    if (!registered_) {
        // Tell the portal which application this is, before the first portal
        // call on this connection (org.freedesktop.host.portal.Registry, in
        // xdg-desktop-portal 1.20 and later). Without it the portal takes the
        // name from the systemd scope the process runs in: Wolf CE's own when
        // it was started from its icon, but Steam's when started as a game's
        // launch command and a terminal's from a shell, and the desktop keeps
        // one list of allowed shortcuts per name, so it asked again. The call
        // is answered with an error where the registry does not exist, where
        // the name has no .desktop file, or where Qt registered it already;
        // then things are as before. Calls on one connection arrive in order,
        // so no reply is waited for.
        registered_ = true;
        QDBusMessage hello = QDBusMessage::createMethodCall(
            service_, kPortalPath, QStringLiteral("org.freedesktop.host.portal.Registry"), QStringLiteral("Register"));
        hello << QStringLiteral("wolfce") << QVariantMap();
        bus_.asyncCall(hello);
    }
    const QString token = newToken(QStringLiteral("ce_session"));
    const QString reqPath = requestPathFor(token);
    bus_.connect(service_, reqPath, kRequestIface, QStringLiteral("Response"),
                 this, SLOT(onCreateSessionResponse(uint, QVariantMap)));

    QDBusMessage msg = QDBusMessage::createMethodCall(
        service_, kPortalPath, kShortcutsIface, QStringLiteral("CreateSession"));
    QVariantMap options;
    options[QStringLiteral("handle_token")] = token;
    options[QStringLiteral("session_handle_token")] = token;
    msg << options;   // a{sv}
    bus_.asyncCall(msg);
}

void WaylandGlobalShortcuts::onCreateSessionResponse(uint response,
                                                     const QVariantMap& results) {
    if (response != 0) {
        emit sessionFailed(QStringLiteral("CreateSession response %1").arg(response));
        return;
    }
    sessionHandle_ = results.value(QStringLiteral("session_handle")).toString();
    if (sessionHandle_.isEmpty()) {
        emit sessionFailed(QStringLiteral("no session_handle in response"));
        return;
    }
    emit sessionReady();
}

void WaylandGlobalShortcuts::bindShortcut(const QString& id, const QString& description,
                                          const QString& preferredTrigger) {
    CePortalShortcut shortcut;
    shortcut.id = id;
    shortcut.meta[QStringLiteral("description")] = description;
    shortcut.meta[QStringLiteral("preferred_trigger")] = preferredTrigger;
    bindShortcuts(QList<CePortalShortcut>{shortcut});
}

void WaylandGlobalShortcuts::bindShortcuts(const QList<CePortalShortcut>& shortcuts) {
    const QString token = newToken(QStringLiteral("ce_bind"));
    const QString reqPath = requestPathFor(token);
    bus_.connect(service_, reqPath, kRequestIface, QStringLiteral("Response"),
                 this, SLOT(onBindResponse(uint, QVariantMap)));

    QDBusMessage msg = QDBusMessage::createMethodCall(
        service_, kPortalPath, kShortcutsIface, QStringLiteral("BindShortcuts"));
    QVariantMap options;
    options[QStringLiteral("handle_token")] = token;
    msg << QVariant::fromValue(QDBusObjectPath(sessionHandle_))          // o
        << QVariant::fromValue(shortcuts)                               // a(sa{sv})
        << QString()                                                     // s parent_window
        << options;                                                      // a{sv}
    bus_.asyncCall(msg);
}

QString portalKeyId(const QString& trigger) {
    QString id = QStringLiteral("key");
    bool gap = true;
    for (const QChar c : trigger.toLower()) {
        const char16_t u = c.unicode();
        if ((u >= 'a' && u <= 'z') || (u >= '0' && u <= '9')) {
            if (gap) id += QLatin1Char('_');
            id += c;
            gap = false;
        } else {
            gap = true;
        }
    }
    return id.left(64);
}

QStringList portalCheatKeyTriggers(const QString& scheme) {
    QStringList keys;
    for (int slot = 0; slot <= 9; ++slot) keys << keySequenceToPortalTrigger(QKeySequence(cheatKey(slot, scheme)));
    return keys;
}

QStringList portalWithoutCheatKeys(const QStringList& remembered) {
    QSet<QString> cheatKeys;
    for (const QString& scheme : cheatKeySchemes())
        for (const QString& key : portalCheatKeyTriggers(scheme)) cheatKeys.insert(key);
    QStringList out;
    for (const QString& key : remembered)
        if (!cheatKeys.contains(key)) out << key;
    return out;
}

QStringList portalBindSet(const QStringList& needed, const QStringList& remembered, const QStringList& fixed) {
    if (needed.isEmpty()) return {};
    QStringList all = needed + fixed + remembered;
    all.removeAll(QString());
    all.sort();
    all.removeDuplicates();
    // Two spellings of one key would be one id twice: the first stays.
    QStringList out;
    QSet<QString> ids;
    for (const QString& trigger : all) {
        const QString id = portalKeyId(trigger);
        if (ids.contains(id) || out.size() >= 64) continue;
        ids.insert(id);
        out << trigger;
    }
    return out;
}

PortalKeyBinder::PortalKeyBinder(WaylandGlobalShortcuts* portal, std::function<QStringList()> load,
                                 std::function<void(const QStringList&)> save, std::function<QStringList()> fixed,
                                 QObject* parent)
    : QObject(parent), portal_(portal), load_(std::move(load)), save_(std::move(save)), fixed_(std::move(fixed)) {
    connect(portal_, &WaylandGlobalShortcuts::sessionReady, this, [this] { ready_ = true; apply(); });
}

void PortalKeyBinder::start() { portal_->createSession(); }

void PortalKeyBinder::setKeysInUse(const QMap<QString, QString>& uses) {
    uses_ = uses;
    apply();
}

void PortalKeyBinder::apply() {
    if (!ready_) return;   // a session is on its way: sessionReady comes back here
    const QStringList keys = portalBindSet(uses_.keys(), load_ ? load_() : QStringList(), fixed_ ? fixed_() : QStringList());
    if (bound_ && keys == boundKeys_) return;   // the session holds exactly these already
    if (bound_) {
        // A session takes one bind, and an empty bind is never sent: a changed
        // list, or no key in use any more, needs a new session. Closing the
        // old one releases its keys. With a new key this is the one time the
        // desktop may ask the user again, about that key.
        bound_ = false;
        boundKeys_.clear();
        ready_ = false;
        portal_->closeSession();
        portal_->createSession();
        return;
    }
    if (keys.isEmpty()) return;
    QList<CePortalShortcut> shortcuts;
    shortcuts.reserve(keys.size());
    for (const QString& trigger : keys) {
        CePortalShortcut s;
        s.id = portalKeyId(trigger);
        QString shown = trigger;
        shown.replace(QLatin1Char('+'), QStringLiteral(" + "));
        const QString use = uses_.value(trigger);
        s.meta[QStringLiteral("description")] = use.isEmpty() ? tr("Wolf CE hotkey %1").arg(shown) : tr("Wolf CE: %1").arg(use);
        s.meta[QStringLiteral("preferred_trigger")] = trigger;
        shortcuts.push_back(s);
    }
    portal_->bindShortcuts(shortcuts);
    bound_ = true;
    boundKeys_ = keys;
    if (save_) save_(keys);
}

QString keySequenceToPortalTrigger(const QKeySequence& seq) {
    if (seq.isEmpty()) return QString();
    const QKeyCombination combo = seq[0];
    const Qt::KeyboardModifiers mods = combo.keyboardModifiers();
    const int key = combo.key();
    if (key == 0) return QString();

    QStringList parts;
    if (mods & Qt::ControlModifier) parts << QStringLiteral("CTRL");
    if (mods & Qt::AltModifier)     parts << QStringLiteral("ALT");
    if (mods & Qt::ShiftModifier)   parts << QStringLiteral("SHIFT");
    if (mods & Qt::MetaModifier)    parts << QStringLiteral("LOGO");   // Super/Windows

    // Keypad keys by their XKB names ("KP_1"), not the top-row key.
    if (mods & Qt::KeypadModifier) {
        QString keypadName;
        if (key >= Qt::Key_0 && key <= Qt::Key_9) keypadName = QStringLiteral("KP_%1").arg(key - Qt::Key_0);
        else if (key == Qt::Key_Asterisk) keypadName = QStringLiteral("KP_Multiply");
        else if (key == Qt::Key_Plus) keypadName = QStringLiteral("KP_Add");
        else if (key == Qt::Key_Minus) keypadName = QStringLiteral("KP_Subtract");
        else if (key == Qt::Key_Period) keypadName = QStringLiteral("KP_Decimal");
        else if (key == Qt::Key_Slash) keypadName = QStringLiteral("KP_Divide");
        else if (key == Qt::Key_Enter) keypadName = QStringLiteral("KP_Enter");
        if (keypadName.isEmpty()) return QString();
        parts << keypadName;
        return parts.join(QLatin1Char('+'));
    }
    // The bare key name, upper-cased ("G", "F1", "SPACE"). Building a sequence
    // from just the key strips the modifiers QKeySequence would otherwise print.
    const QString keyName =
        QKeySequence(QKeyCombination(Qt::NoModifier, static_cast<Qt::Key>(key)))
            .toString(QKeySequence::PortableText)
            .toUpper();
    if (keyName.isEmpty()) return QString();
    parts << keyName;
    return parts.join(QLatin1Char('+'));
}

void WaylandGlobalShortcuts::onBindResponse(uint response, const QVariantMap&) {
    if (response == 0)
        emit shortcutsBound();
    else
        emit sessionFailed(QStringLiteral("BindShortcuts response %1").arg(response));
}

void WaylandGlobalShortcuts::closeSession() {
    if (sessionHandle_.isEmpty()) return;
    bus_.asyncCall(QDBusMessage::createMethodCall(service_, sessionHandle_,
        QStringLiteral("org.freedesktop.portal.Session"), QStringLiteral("Close")));
    sessionHandle_.clear();
}

void WaylandGlobalShortcuts::onActivated(const QDBusMessage& message) {
    // Activated(o session_handle, s shortcut_id, t timestamp, a{sv} options).
    // Only this session's shortcuts: a closed or another client's session is not ours.
    const QList<QVariant> args = message.arguments();
    if (args.size() < 2 || sessionHandle_.isEmpty()) return;
    const QString handle = args.at(0).value<QDBusObjectPath>().path();
    if (!handle.isEmpty() && handle != sessionHandle_) return;
    emit activated(args.at(1).toString());
}

} // namespace ce::gui

// ── The helper: the portal client in a process without capabilities ──
#include <QCoreApplication>
#include <QFile>
#include <QProcess>
#include <QSocketNotifier>
#include <QTextStream>
#include <cstdio>
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace ce::gui {

bool processHoldsCapabilities() {
    QFile status(QStringLiteral("/proc/self/status"));
    if (!status.open(QIODevice::ReadOnly)) return false;
    for (const QByteArray& line : status.readAll().split('\n'))
        if (line.startsWith("CapPrm:")) return line.mid(7).trimmed().toULongLong(nullptr, 16) != 0;
    return false;
}

HelperGlobalShortcuts::HelperGlobalShortcuts(const QString& program, QObject* parent)
    : WaylandGlobalShortcuts(QDBusConnection::sessionBus(), QStringLiteral("org.freedesktop.portal.Desktop"), parent),
      program_(program) {}

HelperGlobalShortcuts::~HelperGlobalShortcuts() {
    if (!helper_) return;
    helper_->closeWriteChannel();   // the helper ends when its input closes
    if (!helper_->waitForFinished(1500)) helper_->kill();
}

// The portal is asked by name on the bus only: that needs no identity.
bool HelperGlobalShortcuts::portalAvailable() const { return WaylandGlobalShortcuts::portalAvailable(); }

// Lines wait until the helper runs: the first one (SESSION) is sent right
// after start(), before the process is up, and was lost.
void HelperGlobalShortcuts::send(const QString& line) {
    if (!helper_) return;
    if (qEnvironmentVariableIsSet("WOLFCE_HOTKEY_LOG")) std::fprintf(stderr, "hotkey helper < %s\n", qPrintable(line));
    queued_ += line.toUtf8() + '\n';
    if (helper_->state() != QProcess::Running) return;
    helper_->write(queued_);
    queued_.clear();
}

void HelperGlobalShortcuts::readLines() {
    pending_ += helper_->readAllStandardOutput();
    for (qsizetype end; (end = pending_.indexOf('\n')) >= 0;) {
        const QString line = QString::fromUtf8(pending_.left(end));
        pending_.remove(0, end + 1);
        if (qEnvironmentVariableIsSet("WOLFCE_HOTKEY_LOG")) std::fprintf(stderr, "hotkey helper > %s\n", qPrintable(line));
        const QString verb = line.section('\t', 0, 0), rest = line.section('\t', 1);
        if (verb == QLatin1String("READY")) emit sessionReady();
        else if (verb == QLatin1String("FAILED")) emit sessionFailed(rest);
        else if (verb == QLatin1String("BOUND")) emit shortcutsBound();
        else if (verb == QLatin1String("ACT") && !rest.isEmpty()) emit activated(rest);
    }
}

void HelperGlobalShortcuts::createSession() {
    if (!helper_) {
        helper_ = new QProcess(this);
        helper_->setProgram(program_);
        helper_->setArguments({QStringLiteral("--hotkey-helper")});
        helper_->setProcessChannelMode(QProcess::ForwardedErrorChannel);
        connect(helper_, &QProcess::readyReadStandardOutput, this, [this] { readLines(); });
        connect(helper_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError) {
            emit sessionFailed(QStringLiteral("the hotkey helper could not run"));
        });
        connect(helper_, &QProcess::started, this, [this] {
            if (queued_.isEmpty()) return;
            helper_->write(queued_);
            queued_.clear();
        });
        helper_->start();
    }
    send(QStringLiteral("SESSION"));
}

void HelperGlobalShortcuts::bindShortcuts(const QList<CePortalShortcut>& shortcuts) {
    auto clean = [](QString text) { return text.replace('\t', ' ').replace('\n', ' '); };
    for (const auto& s : shortcuts)
        send(QStringLiteral("BIND\t%1\t%2\t%3").arg(clean(s.id), clean(s.meta.value(QStringLiteral("description")).toString()),
                                                  clean(s.meta.value(QStringLiteral("preferred_trigger")).toString())));
    send(QStringLiteral("COMMIT"));
}

void HelperGlobalShortcuts::closeSession() { send(QStringLiteral("CLOSE")); }

int runShortcutHelper(int argc, char** argv) {
    // Every capability goes, from every set, before anything else happens:
    // this process is then one the portal may look at.
    __user_cap_header_struct header{};
    header.version = _LINUX_CAPABILITY_VERSION_3;
    __user_cap_data_struct none[_LINUX_CAPABILITY_U32S_3]{};
    if (::syscall(SYS_capset, &header, none) != 0) { std::printf("FAILED\tcapabilities could not be dropped\n"); return 1; }
    ::prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);

    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("WolfCE"));
    QTextStream out(stdout);
    auto say = [&out](const QString& line) { out << line << '\n'; out.flush(); };
    WaylandGlobalShortcuts portal;
    if (!portal.portalAvailable()) { say(QStringLiteral("FAILED\tno desktop portal")); return 1; }
    QObject::connect(&portal, &WaylandGlobalShortcuts::sessionReady, &app, [&] { say(QStringLiteral("READY")); });
    QObject::connect(&portal, &WaylandGlobalShortcuts::sessionFailed, &app, [&](const QString& why) { say(QStringLiteral("FAILED\t") + why); });
    QObject::connect(&portal, &WaylandGlobalShortcuts::shortcutsBound, &app, [&] { say(QStringLiteral("BOUND")); });
    QObject::connect(&portal, &WaylandGlobalShortcuts::activated, &app, [&](const QString& id) { say(QStringLiteral("ACT\t") + id); });

    QList<CePortalShortcut> pending;
    QByteArray buffer;
    QSocketNotifier input(STDIN_FILENO, QSocketNotifier::Read);
    QObject::connect(&input, &QSocketNotifier::activated, &app, [&] {
        char chunk[4096];
        const ssize_t n = ::read(STDIN_FILENO, chunk, sizeof chunk);
        if (n <= 0) { input.setEnabled(false); portal.closeSession(); QCoreApplication::quit(); return; }   // Wolf CE is gone
        buffer.append(chunk, n);
        for (qsizetype end; (end = buffer.indexOf('\n')) >= 0;) {
            const QStringList parts = QString::fromUtf8(buffer.left(end)).split('\t');
            buffer.remove(0, end + 1);
            if (parts[0] == QLatin1String("SESSION")) portal.createSession();
            else if (parts[0] == QLatin1String("CLOSE")) portal.closeSession();
            else if (parts[0] == QLatin1String("BIND") && parts.size() >= 4 && pending.size() < 256) {
                CePortalShortcut s;
                s.id = parts[1];
                s.meta[QStringLiteral("description")] = parts[2];
                s.meta[QStringLiteral("preferred_trigger")] = parts[3];
                pending.push_back(s);
            } else if (parts[0] == QLatin1String("COMMIT")) {
                if (!pending.isEmpty()) portal.bindShortcuts(pending);
                pending.clear();
            }
        }
    });
    return app.exec();
}

} // namespace ce::gui

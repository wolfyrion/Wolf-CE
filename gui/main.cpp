#include "gui/app_paths.hpp"
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
#include "gui/wayland_global_shortcuts.hpp"
#endif
#include "scripting/lua_long_call.hpp"
#include "core/secure_exec.hpp"
#include "gui/mainwindow.hpp"
#include "gui/single_instance.hpp"
#include "gui/memorybrowser.hpp"
#include "core/log.hpp"
#include "core/crash_report.hpp"
#include "gui/theme.hpp"
#include "gui/i18n.hpp"
#include <QSystemTrayIcon>
#include <QDesktopServices>
#include <QMessageBox>
#include <QPushButton>
#include <QTimer>
#include <QUrl>
#include <QFile>
#include <QApplication>
#include <memory>
#include <QSplashScreen>
#include <QDialog>
#include <QIcon>
#include <cmath>
#include <string>
#include <QPalette>
#include <QStyleHints>
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusVariant>
#endif
#include <QPixmap>
#include <QDir>
#include <QFileInfo>
#include <unistd.h>
#include <csignal>
#include <sys/socket.h>
#include <QSocketNotifier>
#include <QSettings>
#include <QTimer>
#include <QElapsedTimer>
#include <cstring>
#include <sys/prctl.h>
#include <cstdio>
#include <cstdlib>

// Sets QT_FONT_DPI from GNOME's text-scaling-factor on a Wayland session, unless
// the user already chose a font DPI. Fixed command, no user input in it.
static void applyGnomeTextScaling() {
    const char* dpi = std::getenv("QT_FONT_DPI");
    const char* wayland = std::getenv("WAYLAND_DISPLAY");
    if ((dpi && *dpi) || !wayland || !*wayland) return;
    const char* desktop = std::getenv("XDG_CURRENT_DESKTOP");
    if (!desktop || !std::strstr(desktop, "GNOME")) return;
    FILE* pipe = popen("gsettings get org.gnome.desktop.interface text-scaling-factor 2>/dev/null", "r");
    if (!pipe) return;
    char buffer[64] = {};
    const bool read = std::fgets(buffer, sizeof buffer, pipe) != nullptr;
    pclose(pipe);
    if (!read) return;
    const double factor = std::strtod(buffer, nullptr);
    if (factor > 0.5 && factor < 3.0 && std::abs(factor - 1.0) > 0.01)
        setenv("QT_FONT_DPI", std::to_string(static_cast<int>(std::lround(96.0 * factor))).c_str(), 1);
}

int main(int argc, char* argv[]) {
    // Before Qt reads its plugin paths (see core/secure_exec.hpp).
    ce::scrubSecureEnvironment();
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS
    // The hotkey helper (gui/wayland_global_shortcuts.hpp): no window, no game.
    if (argc >= 2 && std::strcmp(argv[1], "--hotkey-helper") == 0) return ce::gui::runShortcutHelper(argc, argv);
#endif
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--launch") == 0) break;   // the rest is the game's own command line
        if (std::strcmp(argv[i], "--version") == 0 || std::strcmp(argv[i], "-v") == 0) {
            std::printf("wolfce (Wolf CE) %s\n", CECORE_VERSION);
            return 0;
        }
        if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            std::printf(
                "Usage: wolfce [options] [table.CT | table.wce | trainer.wce]\n"
                "Wolf CE: a memory scanner, debugger and trainer for Linux games.\n\n"
                "  --launch <game> [args...]  start a game as Wolf CE's child, so it can be read\n"
                "                             without any ptrace permission (Steam launch options:\n"
                "                             \"wolfce --launch %%command%%\")\n"
                "  --pid <N>                  open process N at start\n"
                "  --memview <address>        then open the Memory Viewer there\n"
                "  --find-writes <address>    then find what writes to that address\n"
                "  --trainer <trainer.wce>    open a trainer made with Wolf CE\n"
                "  --tray                     start hidden in the system tray\n"
                "  --press <keys>             run a hotkey of the running Wolf CE by its keys\n"
                "                             (\"Ctrl+Alt+Shift+1\"): for a desktop's own key\n"
                "                             bindings where Wolf CE cannot take keys itself\n"
                "  --settings-page <name>     open Settings on that page\n"
                "  --version, -v              print the version\n"
                "  --help, -h                 print this help\n\n"
                "The command line tool is wolfce-cli (wolfce-cli --help).\n");
            return 0;
        }
    }

    // Diagnostics: CE_LOG / CE_LOG_FILE turn on cecore logging with no rebuild
    // (e.g. `CE_LOG=ptrace:debug ./wolfce` to see why a memory pane is blank).
    ce::log::initFromEnv();

    // GNOME's "Large text" / text-scaling-factor. GTK applies it everywhere and Qt
    // on X11 receives it through Xft.dpi, but Qt on Wayland ignores it, so the
    // window came out about a quarter smaller than the rest of a scaled desktop.
    // Qt reads its font DPI before the application exists, so look it up first.
    applyGnomeTextScaling();
    // GNOME draws no title bar for native Wayland Qt windows (Qt then draws a
    // plain one of its own); through XWayland the window gets GNOME's own,
    // themed title bar. So on GNOME prefer X11 unless WOLF_CE_WAYLAND=1 or the
    // user chose a platform; other Wayland desktops decorate Qt windows and use
    // Wayland natively.
    if (!qEnvironmentVariableIsSet("QT_QPA_PLATFORM") && !qEnvironmentVariableIsSet("WOLF_CE_WAYLAND") &&
        qEnvironmentVariable("XDG_CURRENT_DESKTOP").contains("GNOME", Qt::CaseInsensitive) &&
        qEnvironmentVariableIsSet("DISPLAY"))
        qputenv("QT_QPA_PLATFORM", "xcb;wayland");
    QApplication app(argc, argv);
    // Settings in ~/.config/WolfCE/WolfCE.conf, tables in ~/.local/share/WolfCE.
    app.setApplicationName("WolfCE");
    app.setOrganizationName("WolfCE");
    app.setApplicationDisplayName("Wolf CE");
    // Wayland app id: the compositor finds the icon and name in wolfce.desktop.
    app.setDesktopFileName("wolfce");
    // The folders of the builds that were still called Cheat Engine, once.
    if (const QString moved = ce::gui::migrateOldFolders(); !moved.isEmpty())
        std::fprintf(stderr, "Wolf CE: copied from the old Cheat Engine folders: %s\n", moved.toUtf8().constData());
    // The desktop's light/dark preference, used until a Theme is chosen in Settings.
    // Qt's own GNOME title bar takes its colours from the portal's color-scheme, so
    // read the same setting; the palette alone reports light under the GTK3 theme
    // even when the desktop prefers dark, which gave a light window a dark frame.
    {
        bool systemDark = app.palette().color(QPalette::Window).lightness() < 128;
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
        if (app.styleHints()->colorScheme() == Qt::ColorScheme::Dark) systemDark = true;
#endif
#ifdef CECORE_HAVE_WAYLAND_HOTKEYS   // Qt6::DBus is linked
        QDBusMessage read = QDBusMessage::createMethodCall("org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop", "org.freedesktop.portal.Settings", "ReadOne");
        read << QStringLiteral("org.freedesktop.appearance") << QStringLiteral("color-scheme");
        const QDBusMessage reply = QDBusConnection::sessionBus().call(read, QDBus::Block, 500);
        if (reply.type() == QDBusMessage::ReplyMessage && !reply.arguments().isEmpty()) {
            const uint scheme = qvariant_cast<QDBusVariant>(reply.arguments().first()).variant().toUInt();
            if (scheme == 1) systemDark = true;        // prefer dark
            else if (scheme == 2) systemDark = false;  // prefer light
        }
#endif
        app.setProperty("ceSystemDarkTheme", systemDark);
    }
    // Honor the Settings dialog's Theme choice; with none saved yet, follow the
    // desktop's light or dark preference.
    // The same helper is used by the Settings dialog so a toggle applies live.
    ce::gui::applyStoredTheme();

    // ── i18n ──
    // The interface language comes from Settings ("ui/language"), otherwise from
    // the desktop locale. The catalogue is looked up beside the executable and in
    // the built-in resources; see gui/i18n.cpp.
    ce::gui::installTranslators(app);

    // Set application icon — resolve exe path via /proc/self/exe
    QIcon appIcon;
    char exeBuf[4096];
    ssize_t exeLen = readlink("/proc/self/exe", exeBuf, sizeof(exeBuf) - 1);
    if (exeLen > 0) {
        exeBuf[exeLen] = 0;
        auto exeDir = QFileInfo(exeBuf).absolutePath();
        QStringList iconPaths = {
            exeDir + "/wolfce.png",
            exeDir + "/../packaging/wolfce.png",
        };
        for (auto& p : iconPaths) {
            QPixmap pm(p);
            if (!pm.isNull()) {
                appIcon = QIcon(pm);
                break;
            }
        }
    }

    // Fallback to embedded resource
    if (appIcon.isNull()) {
        QPixmap pm(":/icon.png");
        if (!pm.isNull()) appIcon = QIcon(pm);
    }

    app.setWindowIcon(appIcon);
    // A long Lua call (an AOBScan over a large game) keeps the window drawn
    // and answering the desktop's "is it responding" ping, without taking
    // user input until the call returns (see scripting/lua_long_call.hpp).
    ce::setLongCallPump([] { QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents, 10); });

    // One Wolf CE per user: a second start hands its arguments to the running
    // one and closes (dev and test hooks keep their own instance).
    ce::gui::SingleInstanceServer instance;
    const bool devRun = std::getenv("CE_SCREENSHOT") || app.arguments().contains(QStringLiteral("--find-writes")) ||
                        app.arguments().contains(QStringLiteral("--panel"));
    if (app.arguments().contains(QStringLiteral("--press"))) {
        // Only ever a message to the running Wolf CE: never a second window.
        if (ce::gui::handOverToRunningInstance(app.arguments())) return 0;
        std::fprintf(stderr, "wolfce --press: Wolf CE is not running\n");
        return 1;
    }
    if (!devRun) {
        // Started by an update's Restart (gui/app_updater.cpp): wait until the
        // old Wolf CE has ended, at most 30 seconds, or this start would hand
        // itself over to it and close. If it stays (its quit was cancelled),
        // this start hands over as any second start does.
        if (const QByteArray old = qgetenv("WOLFCE_AFTER_UPDATE_PID"); !old.isEmpty()) {
            qunsetenv("WOLFCE_AFTER_UPDATE_PID");
            bool ok = false;
            const qint64 pid = old.toLongLong(&ok);
            if (ok && pid > 1 && pid != QCoreApplication::applicationPid()) {
                QElapsedTimer waited;
                waited.start();
                auto running = [pid]() {
                    QFile stat(QStringLiteral("/proc/%1/stat").arg(pid));
                    if (!stat.open(QIODevice::ReadOnly)) return false;
                    const QByteArray line = stat.readAll();
                    const qsizetype close = line.lastIndexOf(')');
                    return close >= 0 && close + 2 < line.size() && line[close + 2] != 'Z';   // an ended one not yet reaped counts as gone
                };
                while (running() && waited.elapsed() < 30000) ::usleep(50 * 1000);
            }
        }
        if (ce::gui::handOverToRunningInstance(app.arguments())) return 0;
        if (!instance.listen() && ce::gui::handOverToRunningInstance(app.arguments())) return 0;
    }

    // Dev hook: CE_SPLASH_SHOT=<png> saves the splash picture and leaves.
    if (const char* shot = std::getenv("CE_SPLASH_SHOT")) return ce::gui::splashPixmap(2.0).save(QString::fromLocal8Bit(shot)) ? 0 : 1;
    // A splash while the window is built (Settings key ui/splash turns it off;
    // none for a start in the tray, a test or a screenshot run).
    std::unique_ptr<QSplashScreen> splash;
    const bool trayStart = app.arguments().contains(QStringLiteral("--tray")) || app.arguments().contains(QStringLiteral("--launch"));
    if (!devRun && !trayStart && QGuiApplication::platformName() != QLatin1String("offscreen") &&
        QSettings().value("ui/splash", true).toBool()) {
        splash = std::make_unique<QSplashScreen>(ce::gui::splashPixmap(app.devicePixelRatio()));
        splash->show();
        app.processEvents();
    }

    // A crash of Wolf CE itself leaves a short report (version, system,
    // stack; the home folder as "~") that the next start offers for a GitHub
    // issue. Not under the sanitizers, whose own handlers report there.
    const QString crashFolder = ce::gui::wolfDataFolder() + "/crashes";
#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
    if (!devRun && qEnvironmentVariableIntValue("WOLFCE_NO_CRASH_REPORT") != 1)
        ce::installCrashHandler(crashFolder.toStdString(), {"wolfce", CECORE_VERSION, qVersion(), {}});
#endif

    ce::gui::MainWindow w;
    w.setWindowIcon(appIcon);
    // SIGTERM (logout, shutdown, kill), SIGINT and SIGHUP quit as File > Quit
    // does: settings written (the game-table pairing was lost without it) and
    // cheats switched off. The handler only writes a byte; the event loop
    // does the rest. A second signal ends Wolf CE at once.
    static int signalPipe[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, signalPipe) == 0) {
        auto* notifier = new QSocketNotifier(signalPipe[0], QSocketNotifier::Read, &app);
        QObject::connect(notifier, &QSocketNotifier::activated, &w, [&w, notifier]() {
            char signal = 0;
            (void)!::read(signalPipe[0], &signal, 1);
            notifier->setEnabled(false);
            for (int s : {SIGTERM, SIGINT, SIGHUP}) std::signal(s, SIG_DFL);
            w.quitFromSignal();
        });
        struct sigaction action {};
        action.sa_handler = [](int signal) {
            const char byte = static_cast<char>(signal);
            (void)!::write(signalPipe[1], &byte, 1);
        };
        sigemptyset(&action.sa_mask);
        action.sa_flags = SA_RESTART;
        for (int s : {SIGTERM, SIGINT, SIGHUP}) sigaction(s, &action, nullptr);
    }
    instance.onSecondStart = [&w](const QStringList& args, std::function<void()> done) {
        w.handleSecondStart(args, std::move(done));
    };
    // --tray starts hidden in the system tray (start at login); --launch CMD...
    // starts a game as Wolf CE's child, so it can be read without any ptrace
    // permission (Steam Launch Options: "/path/to/wolf-ce --launch %command%").
    const QStringList startArgs = app.arguments();
    const int launchAt = startArgs.indexOf(QStringLiteral("--launch"));
    const bool startInTray = startArgs.contains(QStringLiteral("--tray")) || launchAt > 0;
    if (startInTray) w.setTrayEnabled(true);
    if (!startInTray || !QSystemTrayIcon::isSystemTrayAvailable()) w.show();
    if (splash) { splash->finish(&w); splash.reset(); }
    // The report of a crash last time: offered once, sent only by the user.
    if (!devRun && QGuiApplication::platformName() != QLatin1String("offscreen"))
        QTimer::singleShot(1500, &w, [&w, crashFolder] {
            const auto report = ce::pendingCrashReport(crashFolder.toStdString());
            if (!report) return;
            ce::markCrashReportSeen(report->path);
            QMessageBox box(QMessageBox::Warning, QObject::tr("Wolf CE closed unexpectedly"),
                            QObject::tr("Wolf CE crashed last time. A short report was saved: the version, your "
                                        "system and where in Wolf CE it happened, with no personal data. Sending "
                                        "it as a GitHub issue helps fix it; you see the issue before it is posted."),
                            QMessageBox::NoButton, &w);
            box.setDetailedText(QString::fromStdString(report->text));
            auto* send = box.addButton(QObject::tr("Report on GitHub..."), QMessageBox::AcceptRole);
            box.addButton(QMessageBox::Close);
            box.exec();
            if (box.clickedButton() == send)
                QDesktopServices::openUrl(QUrl(QString::fromStdString(ce::crashIssueUrl("wolfyrion/Wolf-CE", *report))));
        });
    if (launchAt > 0) {
        QStringList command = startArgs.mid(launchAt + 1);
        if (!command.isEmpty() && command.first() == QLatin1String("--")) command.removeFirst();
        w.launchGame(command);
    }

    // `--pid <N>` attaches to a running process on launch (no picker dialog);
    // `--memview <addr>` then opens the Memory Viewer there.
    const QStringList cliArgs = app.arguments();
    uintptr_t memviewAddr = 0;
    bool wantMemview = false, wantSettings = false, wantFindWrites = false;
    uintptr_t findWritesAddr = 0;
    QString wantPanel, wantSettingsPage;
    for (int i = 1; i < cliArgs.size(); ++i) {
        if (i + 1 < cliArgs.size() && cliArgs.at(i) == QLatin1String("--find-writes")) {
            bool ok = false;
            findWritesAddr = static_cast<uintptr_t>(cliArgs.at(i + 1).toULongLong(&ok, 0));
            wantFindWrites = ok;
        } else if (cliArgs.at(i) == QLatin1String("--settings")) {
            wantSettings = true;
        } else if (i + 1 < cliArgs.size() && cliArgs.at(i) == QLatin1String("--settings-page")) {
            wantSettings = true;
            wantSettingsPage = cliArgs.at(i + 1);
        } else if (i + 1 < cliArgs.size() && cliArgs.at(i) == QLatin1String("--panel")) {
            wantPanel = cliArgs.at(i + 1);
        } else if (i + 1 < cliArgs.size() && cliArgs.at(i) == QLatin1String("--pid")) {
            bool ok = false;
            const long pid = cliArgs.at(i + 1).toLong(&ok);
            if (ok && pid > 0) w.attachToPid(static_cast<pid_t>(pid), QString());
        } else if (i + 1 < cliArgs.size() && cliArgs.at(i) == QLatin1String("--memview")) {
            bool ok = false;
            memviewAddr = static_cast<uintptr_t>(cliArgs.at(i + 1).toULongLong(&ok, 0));
            wantMemview = ok;
        }
    }
    QWidget* shotTarget = &w;
    if (wantMemview) {
        if (auto* mb = w.openMemoryView(memviewAddr))
            shotTarget = mb;   // MemoryBrowser is-a QWidget (implicit upcast)
    }
    // `--settings` opens the Settings dialog on launch (jump straight to it).
    if (wantSettings) {
        if (auto* dlg = w.openSettingsDialog(wantSettingsPage))
            shotTarget = dlg;
    }
    // `--panel <name>` opens the panel whose menu entry contains <name> (for
    // screenshot/UI auditing), e.g. `--panel Dissect`, `--panel "Pointer scan"`.
    if (!wantPanel.isEmpty()) {
        if (auto* p = w.openPanelByName(wantPanel))
            shotTarget = p;
    }

    // Test hook: `--find-writes <addr>` drives the real "find what writes" GUI path
    // headlessly against a repro process, then quits after a fixed window (used to
    // reproduce/debug the Wine/Proton watchpoint crash without the game).
    if (wantFindWrites) {
        w.startFindWritesForTest(findWritesAddr);
        QTimer::singleShot(15000, []() { QApplication::quit(); });
    }

    // Dev hook: CE_SCREENSHOT=<path> grabs the target window shortly after it is
    // shown and exits (used for UI/layout verification; no effect unless set).
    // With --memview it grabs the Memory Viewer, otherwise the main window.
    if (const char* shot = std::getenv("CE_SCREENSHOT")) {
        const QString shotPath = QString::fromLocal8Bit(shot);
        // CE_SCREENSHOT_PAGE=game shows that page first; CE_SCREENSHOT_SIZE=1400x900 sizes the window.
        if (const char* size = std::getenv("CE_SCREENSHOT_SIZE")) {
            const QStringList parts = QString::fromLocal8Bit(size).split(QLatin1Char('x'));
            if (parts.size() == 2 && parts[0].toInt() > 200 && parts[1].toInt() > 200) w.resize(parts[0].toInt(), parts[1].toInt());
        }
        if (std::getenv("WOLFCE_TIME_GAME_PAGE")) {
            // A developer's measurement: say when the event loop was held up.
            auto* watch = new QTimer(&w);
            auto* clock = new QElapsedTimer;
            clock->start();
            auto* last = new qint64(0);
            QObject::connect(watch, &QTimer::timeout, &w, [clock, last]() {
                const qint64 now = clock->elapsed();
                if (now - *last > 150) std::fprintf(stderr, "event loop held for %lld ms (until %lld ms)\n", (long long)(now - *last), (long long)now);
                *last = now;
            });
            watch->start(20);
            QTimer::singleShot(2200, &w, [&w]() { std::fprintf(stderr, "second rebuild\n"); w.rebuildGamePageForTest(); });
        }
        if (const char* page = std::getenv("CE_SCREENSHOT_PAGE")) {
            const QString id = QString::fromLocal8Bit(page);
            QTimer::singleShot(300, &w, [&w, id]() { w.showPage(id); });
        }
        QTimer::singleShot(std::getenv("CE_SCREENSHOT_PAGE") ? 1500 : 600, [shotTarget, shotPath]() {
            shotTarget->grab().save(shotPath);
            QApplication::quit();
        });
    }

    // Open a cheat table passed on the command line (double-click a .CT / .json,
    // or `wolfce table.ct`), matching CE's file-association behaviour.
    for (int i = 1; i < cliArgs.size(); ++i) {
        const QString& arg = cliArgs.at(i);
        // Flags that take a value consume it; that value is never a table path.
        // `--trainer <table.wce>`: a trainer exported from Wolf CE (core/trainer_export.hpp).
        if (arg == QLatin1String("--trainer") && i + 1 < cliArgs.size()) { w.startTrainer(cliArgs.at(i + 1)); break; }
        if (arg == QLatin1String("--pid") || arg == QLatin1String("--memview") ||
            arg == QLatin1String("--find-writes") || arg == QLatin1String("--settings-page") ||
            arg == QLatin1String("--panel")) { ++i; continue; }
        if (arg == QLatin1String("--launch")) break;   // the rest is the game's command line
        if (arg.startsWith(QLatin1String("--"))) continue;      // other flags: no value
        if (QFile::exists(arg)) {
            if (ce::gui::MainWindow::isTrainerFile(arg)) w.startTrainer(arg);   // a trainer .wce opens as a trainer
            else w.loadTableFromPath(arg);
            break;
        }
    }

    return app.exec();
}

// The updater with a scripted GitHub (gui/app_updater): nothing leaves the
// machine. A newer release is found and offered; the AppImage is downloaded,
// checked against the release's SHA-256 and put in place of the old one; a
// file that does not match is not used; the same version, a skipped version,
// a private repository's refusal and a build from source are handled.
#include "core/signing.hpp"
#include "gui/app_updater.hpp"
#include "gui/app_paths.hpp"
#include <functional>
#include "gui/table_browser.hpp"
#include "gui/theme.hpp"
#include "core/ct_file.hpp"
#include <QCheckBox>
#include <QLineEdit>
#include <QTableWidget>
#include <QDir>

#include <QApplication>
#include <QDialog>
#include <QDir>
#include <QFile>
#include <QLabel>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSettings>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QThread>

#include <cstdio>

using ce::gui::AppUpdater;

namespace {
QByteArray releaseJson(const QString& version, const QByteArray& package) {
    const QString name = QStringLiteral("WolfCE-%1-x86_64.AppImage").arg(version);
    auto asset = [&](const QString& file, qint64 size, int id) {
        return QStringLiteral("{\"name\":\"%1\",\"size\":%2,\"url\":\"https://api.github.com/repos/wolfyrion/Wolf-CE/releases/assets/%3\","
                              "\"browser_download_url\":\"https://github.com/wolfyrion/Wolf-CE/releases/download/v%4/%1\"}").arg(file).arg(size).arg(id).arg(version);
    };
    return QStringLiteral("{\"tag_name\":\"v%1\",\"name\":\"Wolf CE %1\",\"html_url\":\"https://github.com/wolfyrion/Wolf-CE/releases/tag/v%1\","
                          "\"published_at\":\"2026-12-01T10:00:00Z\",\"body\":\"- A new thing\\n- Another\",\"assets\":[%2,%3]}")
        .arg(version, asset(name, package.size(), 1), asset(name + ".sha256", 80, 2)).toUtf8();
}
} // namespace

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QStandardPaths::setTestModeEnabled(true);
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("WolfCE-update-smoke");
    QCoreApplication::setApplicationName("WolfCE-update-smoke");
    QSettings().clear();
    int failed = 0;
    auto check = [&](const char* what, bool ok) {
        std::printf("  %s: %s\n", what, ok ? "OK" : "FAILED");
        failed += ok ? 0 : 1;
    };
    // A game started from the AppImage on an older system: the C++ library
    // folder its AppRun put first is not passed on; other folders are.
    {
        QProcessEnvironment env;
        env.insert("WOLFCE_BUNDLED_LIBSTDCXX", "/tmp/.mount_x/usr/optional/libstdc++");
        env.insert("LD_LIBRARY_PATH", "/tmp/.mount_x/usr/optional/libstdc++:/opt/game/lib");
        const QProcessEnvironment game = ce::gui::gameEnvironment(env);
        QProcessEnvironment alone;
        alone.insert("WOLFCE_BUNDLED_LIBSTDCXX", "/tmp/.mount_x/usr/optional/libstdc++");
        alone.insert("LD_LIBRARY_PATH", "/tmp/.mount_x/usr/optional/libstdc++");
        QProcessEnvironment plain;
        plain.insert("LD_LIBRARY_PATH", "/opt/game/lib");
        check("a started game gets the system's C++ library, not the AppImage's",
              game.value("LD_LIBRARY_PATH") == "/opt/game/lib" && !game.contains("WOLFCE_BUNDLED_LIBSTDCXX") &&
              !ce::gui::gameEnvironment(alone).contains("LD_LIBRARY_PATH") &&
              ce::gui::gameEnvironment(plain).value("LD_LIBRARY_PATH") == "/opt/game/lib");
    }
    QTemporaryDir dir;
    const QString appImage = dir.path() + "/WolfCE.AppImage";
    { QFile f(appImage); f.open(QIODevice::WriteOnly); f.write("the old version"); }
    const QByteArray package = "the new version, " + QByteArray(4000, 'x');
    const auto digest = ce::sign::sha256(reinterpret_cast<const uint8_t*>(package.constData()), static_cast<size_t>(package.size()));
    QByteArray sum = QByteArray::fromStdString(ce::sign::toHex(*digest)) + "  WolfCE-2.3.0-x86_64.AppImage\n";

    QWidget window;
    ce::InstallFacts facts;
    facts.program = "/tmp/.mount_x/usr/bin/wolfce";
    facts.appImage = appImage.toStdString();
    QStringList asked;
    QByteArrayList tokens;
    QByteArray latest = releaseJson("2.3.0", package), served = package;
    auto github = [&](const AppUpdater::Request& request, AppUpdater::Progress progress, AppUpdater::Done done) {
        asked << request.url.toString();
        tokens << request.token;
        const QString url = request.url.toString();
        if (url.endsWith("/releases/latest")) { done(latest, {}); return; }
        if (url.endsWith(".sha256")) { done(sum, {}); return; }
        if (progress) progress(served.size() / 2, served.size());
        done(served, {});
    };
    auto updaterFor = [&](const ce::InstallFacts& how) {
        auto* updater = new AppUpdater(&window);
        updater->setFetch(github);
        updater->setFacts(how);
        updater->setCurrentVersion("2.2.0");
        updater->setPkexec("");
        updater->setDownloadFolder(dir.path() + "/downloads");
        // Whatever key the build carries (packaging/release-key.pub): these
        // checks start without one; the signed-release checks set their own.
        updater->setReleaseKeys({});
        return updater;
    };

    // A newer release: found, announced, offered with its notes and how it will be installed.
    AppUpdater* updater = updaterFor(facts);
    QString announced, restarted;
    QObject::connect(updater, &AppUpdater::checked, [&](const QString& newer, const QString&) { announced = newer; });
    updater->setRestart([&](const QString& program) { restarted = program; });
    updater->check(true);
    QDialog* dialog = updater->dialog();
    QString notes, texts;
    QPushButton *install = nullptr, *restart = nullptr;
    if (dialog) {
        if (auto* edit = dialog->findChild<QPlainTextEdit*>()) notes = edit->toPlainText();
        for (auto* label : dialog->findChildren<QLabel*>()) texts += label->text() + "\n";
        for (auto* button : dialog->findChildren<QPushButton*>()) {
            if (button->text() == "Install") install = button;
            if (button->text() == "Restart Wolf CE") restart = button;
        }
    }
    check("a newer release is found and announced", announced == "2.3.0" && updater->available() == "2.3.0" && asked.size() == 1 &&
                                                        asked[0] == "https://api.github.com/repos/wolfyrion/Wolf-CE/releases/latest");
    const bool offered = dialog && dialog->isVisible() && !dialog->isModal() && dialog->windowTitle() == "Wolf CE 2.3.0 is available" && notes.contains("A new thing") &&
                         texts.contains("You have Wolf CE 2.2.0, installed as the AppImage") && texts.contains(appImage) && install && !restart;
    if (!offered)
        std::printf("    dialog=%d visible=%d modal=%d title='%s' notes='%s' install=%d restart=%d\n    labels: %s\n", dialog != nullptr,
                    dialog && dialog->isVisible(), dialog && dialog->isModal(), dialog ? qPrintable(dialog->windowTitle()) : "", qPrintable(notes), install != nullptr,
                    restart != nullptr, qPrintable(texts));
    check("it is offered with its notes, how this copy was installed and what the install does, with no Restart button yet", offered);

    // Attached to a game: Install refuses before anything is downloaded.
    bool ok = true;
    QString message;
    QObject::connect(updater, &AppUpdater::installed, [&](bool good, const QString& text) { ok = good; message = text; });
    const int asksBefore = asked.size();
    bool attached = true;
    updater->setGameAttached([&attached]() { return attached; });
    if (install) install->click();
    check("attached to a game, Install refuses and downloads nothing",
          !ok && message.contains("attached to a game") && asked.size() == asksBefore && install && install->isEnabled() && !updater->busy());
    attached = false;

    // A download that is not the release's file is not used: the old AppImage stays.
    served = "something else of the same length" + QByteArray(package.size() - 33, 'y');
    ok = true;
    if (install) install->click();
    QFile same(appImage);
    same.open(QIODevice::ReadOnly);
    check("a file without the release's SHA-256 is not used", !ok && message.contains("SHA-256") && same.readAll() == "the old version" &&
                                                                  install && install->isEnabled() && !updater->busy());
    same.close();
    served = package.left(100);
    if (install) install->click();
    check("a download of another size is refused", !ok && message.contains("bytes"));

    // The real file: checked, put in place of the old one, executable, and Restart starts it.
    served = package;
    if (install) install->click();
    QFile now(appImage);
    now.open(QIODevice::ReadOnly);
    check("the checked file takes the place of the old AppImage, executable",
          ok && now.readAll() == package && (QFile::permissions(appImage) & QFileDevice::ExeOwner) && !QFile::exists(appImage + ".new") &&
              asked.contains("https://github.com/wolfyrion/Wolf-CE/releases/download/v2.3.0/WolfCE-2.3.0-x86_64.AppImage"));
    if (dialog)
        for (auto* button : dialog->findChildren<QPushButton*>()) if (button->text() == "Restart Wolf CE") restart = button;
    if (restart) restart->click();
    check("Restart appears after the install and starts the new AppImage", restart && restart->isVisible() == dialog->isVisible() && restarted == appImage);
    auto closeDialog = [&](AppUpdater* of) {
        if (of->dialog()) of->dialog()->close();
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);   // the closed window goes now
    };
    closeDialog(updater);

    // With a token the files come through the API, and the token is offered to the fetch for every request.
    // (The fetch itself sends it to api.github.com alone: core/app_update's updateTokenAllowed, checked in cecore_test.)
    check("without a saved token none is used", !AppUpdater::hasToken() && std::all_of(tokens.begin(), tokens.end(), [](const QByteArray& t) { return t.isEmpty(); }));

    // The same version, an older one, a skipped one.
    latest = releaseJson("2.2.0", package);
    announced = "x";
    updater->check(true);
    check("the same version: nothing to install", announced.isEmpty() && updater->available().isEmpty() && updater->status().contains("latest version") && !updater->dialog());
    latest = releaseJson("2.3.0", package);
    QSettings().setValue("update/skipped", "2.3.0");
    announced = "x";
    updater->check(false);
    check("a skipped version is not announced by the check at start", announced.isEmpty() && updater->available() == "2.3.0" && !updater->dialog());
    updater->check(true);
    check("asked for by hand, a skipped version is shown again", announced == "2.3.0" && updater->dialog());
    closeDialog(updater);
    QSettings().remove("update/skipped");

    // A private repository answers "Not Found" without a token: said in plain words.
    latest = "{\"message\":\"Not Found\",\"documentation_url\":\"https://docs.github.com/rest\"}";
    updater->check(true);
    check("a private repository without a token is explained", updater->status().contains("without a token") && !updater->dialog());
    latest = "<html>not json</html>";
    updater->check(true);
    check("an answer that is not a release is an error, not a crash", updater->status().contains("failed"));

    // A build from source: shown, with what to do, and no Install button. A .deb without pkexec: Download, then the command.
    latest = releaseJson("2.3.0", package);
    ce::InstallFacts local;
    local.program = "/home/u/.local/bin/wolfce";
    AppUpdater* source = updaterFor(local);
    source->check(true);
    bool anyInstall = false;
    const bool shown = source->dialog() != nullptr;
    QString sourceTexts;
    if (source->dialog()) {
        for (auto* button : source->dialog()->findChildren<QPushButton*>()) anyInstall = anyInstall || button->text() == "Install" || button->text() == "Download";
        for (auto* label : source->dialog()->findChildren<QLabel*>()) sourceTexts += label->text() + "\n";
    }
    closeDialog(source);
    check("a build from source sees the new version and is told to update its source, with no Install button",
          shown && !anyInstall && sourceTexts.contains("git pull") && sourceTexts.contains("a build from source"));
    // A .deb on a system without pkexec: the file is downloaded and checked, and the command to type is shown.
    ce::InstallFacts deb;
    deb.program = "/usr/bin/wolfce";
    deb.dpkgOwns = true;
    QByteArray debLatest = latest;
    debLatest.replace("-x86_64.AppImage", "_amd64.deb");
    latest = debLatest;
    AppUpdater* packaged = updaterFor(deb);
    bool debOk = false;
    QString debMessage;
    QObject::connect(packaged, &AppUpdater::installed, [&](bool good, const QString& text) { debOk = good; debMessage = text; });
    packaged->check(true);
    QPushButton* download = nullptr;
    if (packaged->dialog())
        for (auto* button : packaged->dialog()->findChildren<QPushButton*>()) if (button->text() == "Download") download = button;
    if (download) download->click();
    check("a .deb without pkexec is downloaded, checked and left with the command to type",
          download && debOk && debMessage.contains("sudo apt-get install -y") && QFile::exists(dir.path() + "/downloads/WolfCE-2.3.0_amd64.deb"));
    closeDialog(packaged);
    // A .deb with pkexec: the package manager runs on root's own copy, checked
    // again. A stand-in pkexec runs the script as this user with `test -s` for
    // apt-get; with FAKE_TAMPER it changes the file first, which is refused.
    const QString fakePkexec = dir.path() + "/pkexec";
    {
        QFile f(fakePkexec);
        f.open(QIODevice::WriteOnly);
        f.write("#!/bin/sh\nprog=$1; flag=$2; script=$(printf '%s' \"$3\" | sed 's/apt-get install -y/test -s/'); shift 3\n"
                "[ -n \"$FAKE_TAMPER\" ] && printf x >> \"$2\"\nexec \"$prog\" \"$flag\" \"$script\" \"$@\"\n");
        f.close();
        f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
    }
    auto installWithPkexec = [&](bool tamper, QString& message) {
        if (tamper) qputenv("FAKE_TAMPER", "1"); else qunsetenv("FAKE_TAMPER");
        AppUpdater* rooted = updaterFor(deb);
        rooted->setPkexec(fakePkexec);
        bool finished = false, good = false;
        QObject::connect(rooted, &AppUpdater::installed, [&](bool ok, const QString& text) { finished = true; good = ok; message = text; });
        rooted->check(true);
        QPushButton* button = nullptr;
        if (rooted->dialog())
            for (auto* b : rooted->dialog()->findChildren<QPushButton*>()) if (b->text() == "Install") button = b;
        if (button) button->click();
        for (int i = 0; i < 1000 && !finished; ++i) { QCoreApplication::processEvents(QEventLoop::AllEvents, 10); QThread::msleep(5); }
        closeDialog(rooted);
        qunsetenv("FAKE_TAMPER");
        return finished && good;
    };
    QString rootMessage, tamperMessage;
    const bool rootOk = installWithPkexec(false, rootMessage);
    check("a .deb with pkexec is installed from a copy root checked", rootOk && rootMessage.contains("is installed"));
    const bool tamperOk = installWithPkexec(true, tamperMessage);
    check("a package changed after the check is not installed", !tamperOk && tamperMessage.contains("changed after Wolf CE checked it"));

    // The portable folder: the release's archive is unpacked by tar beside the folder and takes its place; the old one is kept.
    {
        const QString home = dir.path() + "/portable";
        QDir().mkpath(home + "/WolfCE-2.2.0-x86_64/usr/bin");
        QDir().mkpath(home + "/pack/WolfCE-2.3.0-x86_64/usr/bin");
        auto write = [](const QString& path, const QByteArray& text) { QFile f(path); f.open(QIODevice::WriteOnly); f.write(text); };
        write(home + "/WolfCE-2.2.0-x86_64/usr/bin/wolfce", "old program");
        write(home + "/WolfCE-2.2.0-x86_64/README.txt", "Wolf CE Linux, portable build (x86-64)\n");
        write(home + "/pack/WolfCE-2.3.0-x86_64/usr/bin/wolfce", "new program");
        write(home + "/pack/WolfCE-2.3.0-x86_64/wolf-ce", "#!/bin/sh\n");
        QProcess tar;
        tar.start("tar", {"-czf", home + "/new.tar.gz", "-C", home + "/pack", "WolfCE-2.3.0-x86_64"});
        tar.waitForFinished(20000);
        QFile archive(home + "/new.tar.gz");
        archive.open(QIODevice::ReadOnly);
        const QByteArray bytes = archive.readAll();
        const auto archiveDigest = ce::sign::sha256(reinterpret_cast<const uint8_t*>(bytes.constData()), static_cast<size_t>(bytes.size()));
        const QByteArray keptSum = sum, keptServed = served;
        sum = QByteArray::fromStdString(ce::sign::toHex(*archiveDigest)) + "  WolfCE-2.3.0-x86_64-portable.tar.gz\n";
        served = bytes;
        QByteArray folderLatest = releaseJson("2.3.0", bytes);
        folderLatest.replace("-x86_64.AppImage", "-x86_64-portable.tar.gz");
        latest = folderLatest;
        ce::InstallFacts folder;
        folder.program = (home + "/WolfCE-2.2.0-x86_64/usr/bin/wolfce").toStdString();
        folder.portableReadme = true;
        AppUpdater* portable = updaterFor(folder);
        bool finished = false, good = false;
        QString text, started;
        QObject::connect(portable, &AppUpdater::installed, [&](bool okNow, const QString& message) { finished = true; good = okNow; text = message; });
        portable->setRestart([&](const QString& program) { started = program; });
        portable->check(true);
        QPushButton *go = nullptr, *again = nullptr;
        if (portable->dialog())
            for (auto* button : portable->dialog()->findChildren<QPushButton*>()) if (button->text() == "Install") go = button;
        if (go) go->click();
        for (int i = 0; i < 4000 && !finished; ++i) { QCoreApplication::processEvents(QEventLoop::AllEvents, 10); QThread::msleep(5); }
        if (portable->dialog())
            for (auto* button : portable->dialog()->findChildren<QPushButton*>()) if (button->text() == "Restart Wolf CE") again = button;
        QFile program(home + "/WolfCE-2.2.0-x86_64/usr/bin/wolfce"), old(home + "/WolfCE-2.2.0-x86_64.old/usr/bin/wolfce");
        program.open(QIODevice::ReadOnly);
        old.open(QIODevice::ReadOnly);
        if (again) again->click();
        const QStringList left = QDir(home).entryList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot);
        check("the portable folder is updated by unpacking the archive; the old folder is kept and nothing else is left",
              go && finished && good && program.readAll() == "new program" && old.readAll() == "old program" &&
                  started == home + "/WolfCE-2.2.0-x86_64/wolf-ce" && !left.contains(".wolfce-update-" + QString::number(QCoreApplication::applicationPid())));
        if (!(finished && good)) std::printf("    %s | %s\n", qPrintable(text), qPrintable(left.join(" ")));
        closeDialog(portable);
        sum = keptSum;
        served = keptServed;
    }

    // A build with the publisher's key: an unsigned release, another key's
    // signature and a signed checksum of another file install nothing; the
    // publisher's signature does.
    if (ce::sign::available()) {
        const auto publisher = ce::sign::generate();
        const auto stranger = ce::sign::generate();
        const QString signedImage = dir.path() + "/Signed.AppImage";
        auto resetImage = [&] { QFile f(signedImage); f.open(QIODevice::WriteOnly | QIODevice::Truncate); f.write("the old version"); };
        resetImage();
        ce::InstallFacts signedFacts = facts;
        signedFacts.appImage = signedImage.toStdString();
        const QByteArray keptLatest = latest, keptSum = sum, keptServed = served;
        served = package;
        const QByteArray unsignedLatest = releaseJson("2.3.0", package);
        QByteArray signedLatest = unsignedLatest;
        signedLatest.replace("]}", ",{\"name\":\"WolfCE-2.3.0-x86_64.AppImage.sha256.sig\",\"size\":129,"
                                   "\"url\":\"https://api.github.com/repos/wolfyrion/Wolf-CE/releases/assets/3\","
                                   "\"browser_download_url\":\"https://github.com/wolfyrion/Wolf-CE/releases/download/v2.3.0/WolfCE-2.3.0-x86_64.AppImage.sha256.sig\"}]}");
        QByteArray signature;
        auto signedGithub = [&](const AppUpdater::Request& request, AppUpdater::Progress progress, AppUpdater::Done done) {
            const QString url = request.url.toString();
            asked << url;
            if (url.endsWith(".sig")) { done(signature, {}); return; }
            github(request, progress, done);
        };
        std::vector<ce::ReleaseKey> keys;
        if (publisher) keys.push_back(publisher->publicKey);
        bool offeredInstall = false;
        QString offerText;
        auto attempt = [&](const QByteArray& description, bool& good, QString& text) {
            resetImage();
            latest = description;
            asked.clear();
            auto* updater = updaterFor(signedFacts);
            updater->setFetch(signedGithub);
            updater->setReleaseKeys(keys);
            good = true;
            text.clear();
            offeredInstall = false;
            offerText.clear();
            QObject::connect(updater, &AppUpdater::installed, [&](bool ok, const QString& message) { good = ok; text = message; });
            updater->check(true);
            if (updater->dialog()) {
                for (auto* label : updater->dialog()->findChildren<QLabel*>()) offerText += label->text() + "\n";
                for (auto* button : updater->dialog()->findChildren<QPushButton*>())
                    if (button->text().startsWith("Install")) { offeredInstall = true; button->click(); break; }
            }
            if (updater->dialog()) updater->dialog()->close();
            updater->deleteLater();
            QFile f(signedImage);
            f.open(QIODevice::ReadOnly);
            return f.readAll();
        };
        bool good = true;
        QString text;
        QByteArray now = attempt(unsignedLatest, good, text);
        const bool unsignedRefused = !offeredInstall && offerText.contains("not signed") && now == "the old version" &&
                                     !asked.contains("https://github.com/wolfyrion/Wolf-CE/releases/download/v2.3.0/WolfCE-2.3.0-x86_64.AppImage");
        check("with the publisher's key, an unsigned release is said to be unsigned up front, with no Install button", unsignedRefused);
        if (!unsignedRefused) std::printf("    %s\n", qPrintable(offerText));

        signature = QByteArray::fromStdString(stranger ? ce::signChecksum(stranger->secretKey, sum.toStdString()).value_or("") : "");
        now = attempt(signedLatest, good, text);
        const bool strangerRefused = !good && text.contains("signature") && now == "the old version" &&
                                     !asked.contains("https://github.com/wolfyrion/Wolf-CE/releases/download/v2.3.0/WolfCE-2.3.0-x86_64.AppImage");
        check("a release signed by another key is refused before the package is downloaded", strangerRefused);
        if (!strangerRefused) std::printf("    %s\n", qPrintable(text));

        // The publisher's own signature of an older file's checksum, served for this one.
        const QByteArray olderSum = sum.left(64) + "  WolfCE-2.1.0-x86_64.AppImage\n";
        const QByteArray rightSum = sum;
        sum = olderSum;
        signature = QByteArray::fromStdString(publisher ? ce::signChecksum(publisher->secretKey, sum.toStdString()).value_or("") : "");
        now = attempt(signedLatest, good, text);
        check("the publisher's signature of another file's checksum is refused", !good && text.contains("another file") && now == "the old version");
        sum = rightSum;

        signature = QByteArray::fromStdString(publisher ? ce::signChecksum(publisher->secretKey, sum.toStdString()).value_or("") : "");
        now = attempt(signedLatest, good, text);
        check("the publisher's signed release is installed", good && now == package);
        if (!(good && now == package)) std::printf("    %s\n", qPrintable(text));
        // While the publisher changes keys the build lists both: a release signed by the new one is installed.
        if (stranger && publisher) {
            keys = {stranger->publicKey, publisher->publicKey};
            now = attempt(signedLatest, good, text);
            check("with two keys listed, a release signed by either is installed", good && now == package);
        }
        // A build whose keys cannot be read installs nothing, whatever the release carries.
        {
            resetImage();
            latest = signedLatest;
            auto* broken = updaterFor(signedFacts);
            broken->setFetch(signedGithub);
            broken->setReleaseKeys(std::unexpected(std::string("unreadable")));
            broken->check(true);
            QString texts;
            bool install = false;
            if (broken->dialog()) {
                for (auto* label : broken->dialog()->findChildren<QLabel*>()) texts += label->text() + "\n";
                for (auto* button : broken->dialog()->findChildren<QPushButton*>()) install = install || button->text().startsWith("Install");
            }
            bool refused = false;
            QObject::connect(broken, &AppUpdater::installed, [&](bool ok, const QString&) { refused = !ok; });
            broken->install();
            check("a build whose release keys cannot be read installs no update and says so",
                  broken->dialog() && !install && texts.contains("cannot read the release keys") && refused);
            if (broken->dialog()) broken->dialog()->close();
            broken->deleteLater();
        }
        latest = keptLatest;
        sum = keptSum;
        served = keptServed;
    }

    // The check by itself does not run under a test, at start or on the hourly timer.
    check("no automatic check in a test run", !AppUpdater::automaticCheckDue(true) && !AppUpdater::automaticCheckDue(false));

    // WOLFCE_UPDATE_LIVE=1: the real network code against GitHub, on a public project's release
    // (not run in CI): the API's answer is read, and a small file is fetched through GitHub's
    // redirect to its file servers.
    if (qEnvironmentVariableIsSet("WOLFCE_UPDATE_LIVE")) {
        AppUpdater* live = new AppUpdater(&window);
        auto wait = [&](bool& flag) { for (int i = 0; i < 6000 && !flag; ++i) { QCoreApplication::processEvents(QEventLoop::AllEvents, 10); QThread::msleep(5); } };
        bool done = false;
        QByteArray body;
        QString error;
        AppUpdater::Request request;
        request.url = QUrl("https://api.github.com/repos/cli/cli/releases/latest");
        request.most = 2 << 20;
        live->fetchForTest(request, [&](const QByteArray& b, const QString& e) { body = b; error = e; done = true; });
        wait(done);
        const auto release = ce::parseReleaseInfo(body.toStdString());
        std::printf("    live: %lld bytes, %s%s\n", static_cast<long long>(body.size()), release ? release->tag.c_str() : release.error().c_str(),
                    error.isEmpty() ? "" : qPrintable(" error: " + error));
        check("live: GitHub's description of a public release is read", error.isEmpty() && release && !release->assets.empty() && !release->page.empty());
        const ce::ReleaseAsset* small = nullptr;
        if (release) for (const auto& a : release->assets) if (a.name.find("checksums") != std::string::npos && !a.url.empty()) small = &a;
        if (small) {
            done = false;
            AppUpdater::Request file;
            file.url = QUrl(QString::fromStdString(small->url));
            file.binary = true;
            file.most = static_cast<qint64>(small->size) + 1024;
            live->fetchForTest(file, [&](const QByteArray& b, const QString& e) { body = b; error = e; done = true; });
            wait(done);
            std::printf("    live: %s, %lld of %llu bytes%s\n", small->name.c_str(), static_cast<long long>(body.size()),
                        static_cast<unsigned long long>(small->size), error.isEmpty() ? "" : qPrintable(" error: " + error));
            check("live: a release's file comes through GitHub's redirect, whole", error.isEmpty() && static_cast<uint64_t>(body.size()) == small->size);
            done = false;
            file.most = 10;
            live->fetchForTest(file, [&](const QByteArray&, const QString& e) { error = e; done = true; });
            wait(done);
            check("live: an answer larger than allowed is refused", !error.isEmpty());
        }
        done = false;
        AppUpdater::Request elsewhere;
        elsewhere.url = QUrl("https://example.com/");
        elsewhere.most = 1000;
        live->fetchForTest(elsewhere, [&](const QByteArray&, const QString& e) { error = e; done = true; });
        check("live: an address that is not GitHub's is not asked", done && error.contains("Not an address of GitHub"));
    }

    // The Shared Tables window (gui/table_browser): a scripted list, nothing leaves the machine.
    {
        QTemporaryDir tables;
        const QByteArray clean = "<?xml version=\"1.0\"?>\n<CheatTable><CheatEntries><CheatEntry><ID>1</ID><Description>\"Health\"</Description>"
                                 "<VariableType>4 Bytes</VariableType><Address>game.exe+10</Address></CheatEntry></CheatEntries></CheatTable>\n";
        const QByteArray risky = "<?xml version=\"1.0\"?>\n<CheatTable><CheatEntries><CheatEntry><ID>1</ID><Description>\"Gold\"</Description>"
                                 "<VariableType>4 Bytes</VariableType><Address>game.exe+20</Address></CheatEntry></CheatEntries>"
                                 "<LuaScript>os.execute('true')</LuaScript></CheatTable>\n";
        auto entryOf = [](const QByteArray& bytes, const char* file, const char* game, const char* process) {
            ce::CheatTable table;
            table.loadFromString(bytes.toStdString());
            ce::CatalogEntry e = ce::catalogEntryFor(table, std::string_view(bytes.constData(), static_cast<size_t>(bytes.size())), file);
            e.game = game;
            e.processes = {process};
            e.author = "someone";
            e.updated = "2026-12-01";
            return e;
        };
        ce::TableCatalog catalog;
        catalog.entries = {entryOf(clean, "tables/first-game/First Game.CT", "First Game", "firstgame.exe"),
                           entryOf(risky, "tables/second-game/second.CT", "Second Game", "second")};
        const QByteArray index = QByteArray::fromStdString(ce::writeTableCatalog(catalog));
        QStringList asked;
        QByteArray firstBody = clean;
        auto scripted = [&](const QUrl& url, qint64 most, ce::gui::TableBrowserDialog::Done done) {
            asked << url.toString(QUrl::FullyEncoded);
            const QString text = url.toString(QUrl::FullyEncoded);
            QByteArray body;
            if (text.endsWith("/index.json")) body = index;
            else if (text.endsWith("/First%20Game.CT")) body = firstBody;
            else if (text.endsWith("/second.CT")) body = risky;
            else { done({}, "It is not there (the list answered 404)."); return; }
            if (body.size() > most) { done({}, "The answer is larger than expected."); return; }
            done(body, QString());
        };
        ce::gui::TableBrowserDialog browser("firstgame.exe");
        browser.setFetch(scripted);
        browser.setFolder(tables.path());
        QString saved, review;
        int downloads = 0;
        QObject::connect(&browser, &ce::gui::TableBrowserDialog::tableDownloaded, [&](const QString& path, const QString& found) {
            saved = path; review = found; ++downloads;
        });
        browser.refresh();
        auto* only = browser.findChild<QCheckBox*>("tableOnlyGame");
        auto* search = browser.findChild<QLineEdit*>("tableSearch");
        auto* list = browser.findChild<QTableWidget*>("tableList");
        check("shared tables: the list is fetched from the repository's raw files, the open game's table first and alone",
              only && search && list && asked.size() == 1 &&
                  asked[0] == "https://raw.githubusercontent.com/wolfyrion/Wolf-CE-tables/main/index.json" && browser.listed() == 1 &&
                  list->item(0, 0)->text() == "First Game" && only->isChecked());
        only->setChecked(false);
        const int all = browser.listed();
        search->setText("second");
        check("shared tables: every game without the tick, and a search by word", all == 2 && browser.listed() == 1 &&
                                                                                   list->item(0, 0)->text() == "Second Game");
        search->clear();
        list->selectRow(0);
        if (const char* shot = std::getenv("SHARED_TABLES_SHOT")) {   // a picture for the docs and reviews
            ce::gui::applyTheme(true);
            browser.show();
            app.processEvents();
            browser.grab().save(QString::fromLocal8Bit(shot));
        }
        browser.downloadSelected();
        const QString firstPath = saved;
        QFile kept(firstPath);
        check("shared tables: a table whose size and SHA-256 match is saved in the tables folder, clean",
              downloads == 1 && firstPath == tables.path() + "/First Game.CT" && kept.open(QIODevice::ReadOnly) && kept.readAll() == clean &&
                  review.isEmpty() && asked.last().endsWith("/tables/first-game/First%20Game.CT"));
        browser.downloadSelected();
        check("shared tables: the same table again is the same file, not a second copy",
              downloads == 2 && saved == firstPath && QDir(tables.path()).entryList(QDir::Files).size() == 1);
        firstBody = clean;
        firstBody[30] = 'X';
        browser.downloadSelected();
        check("shared tables: a download that is not the listed file is not kept",
              downloads == 2 && browser.status().contains("not kept") && QDir(tables.path()).entryList(QDir::Files).size() == 1);
        list->selectRow(1);
        browser.downloadSelected();
        check("shared tables: a listed table the review holds is saved with what was found, for the user to read first",
              downloads == 3 && saved == tables.path() + "/second.CT" && review.contains("os.execute"));
        // A name already taken by another file: a numbered copy, nothing overwritten.
        { QFile other(tables.path() + "/First Game.CT"); other.open(QIODevice::WriteOnly | QIODevice::Truncate); other.write("mine"); }
        firstBody = clean;
        list->selectRow(0);
        browser.downloadSelected();
        QFile mine(tables.path() + "/First Game.CT");
        check("shared tables: a file of that name is not overwritten",
              downloads == 4 && saved == tables.path() + "/First Game (2).CT" && mine.open(QIODevice::ReadOnly) && mine.readAll() == "mine");
        // A list that is not one, and a repository that is not allowed.
        ce::gui::TableBrowserDialog broken("");
        broken.setFetch([&](const QUrl&, qint64, ce::gui::TableBrowserDialog::Done done) { done("<html>not json</html>", QString()); });
        broken.refresh();
        const bool unread = broken.listed() == 0 && broken.status().contains("could not be read");
        int calls = 0;
        ce::gui::TableBrowserDialog elsewhere("");
        ce::CatalogSource odd;
        odd.repository = "someone/../else";
        elsewhere.setSource(odd);
        elsewhere.setFetch([&](const QUrl&, qint64, ce::gui::TableBrowserDialog::Done done) { ++calls; done({}, QString()); });
        elsewhere.refresh();
        check("shared tables: a list that is not one is refused, and a repository that is not allowed is not asked",
              unread && calls == 0 && elsewhere.status().contains("no valid address"));
        // With WOLFCE_UPDATE_LIVE=1: the real network code against GitHub's raw
        // files. A public repository without an index answers 404, which is
        // said plainly (what a user sees until the list's repository exists).
        if (qEnvironmentVariable("WOLFCE_UPDATE_LIVE") == "1") {
            ce::gui::TableBrowserDialog liveList("");
            ce::CatalogSource program;
            program.repository = "wolfyrion/Wolf-CE";
            liveList.setSource(program);
            liveList.refresh();
            for (int i = 0; i < 6000 && liveList.status().contains("Fetching"); ++i) {
                QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
                QThread::msleep(5);
            }
            std::printf("    live: %s\n", qPrintable(liveList.status()));
            check("live: a repository without a list answers 404, and the window says so", liveList.status().contains("404"));
        }
        // And the list itself: it is fetched and read, and its first table is
        // downloaded, checked against the list and saved.
        if (qEnvironmentVariable("WOLFCE_UPDATE_LIVE") == "1") {
            QTemporaryDir liveTables;
            ce::gui::TableBrowserDialog theList("");
            theList.setFolder(liveTables.path());
            QString livePath;
            QObject::connect(&theList, &ce::gui::TableBrowserDialog::tableDownloaded, [&](const QString& path, const QString&) { livePath = path; });
            theList.refresh();
            auto settle = [&](const char* word) {
                for (int i = 0; i < 6000 && theList.status().contains(word); ++i) {
                    QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
                    QThread::msleep(5);
                }
            };
            settle("Fetching");
            std::printf("    live: %s\n", qPrintable(theList.status()));
            check("live: the shared tables list is fetched and read", theList.status().contains("table(s)") && theList.listed() >= 1);
            if (theList.listed() >= 1) {
                theList.downloadSelected();
                settle("Downloading");
                std::printf("    live: %s\n", qPrintable(theList.status()));
                check("live: its first table is downloaded, matches the list and is saved", !livePath.isEmpty() && QFile::exists(livePath));
            }
        }
        // Without a fetch of its own, a test run does not use the network.
        ce::gui::TableBrowserDialog quiet("");
        quiet.refreshOnOpen();
        check("shared tables: a test run does not use the network", quiet.status().contains("test run"));
    }

    // A real update, run by hand after a release (not in CI): WOLFCE_UPDATE_FROM is the old
    // version, WOLFCE_UPDATE_APPIMAGE its AppImage and WOLFCE_UPDATE_PORTABLE its portable
    // archive, WOLFCE_UPDATE_EXPECT the folder with the new release's files. A copy of each
    // is updated from the public project's latest release through the real network code and
    // this build's release key, and must end as the release's own file.
    if (const QString from = qEnvironmentVariable("WOLFCE_UPDATE_FROM"); !from.isEmpty()) {
        const QString expect = qEnvironmentVariable("WOLFCE_UPDATE_EXPECT");
        auto settleWhile = [](const std::function<bool()>& busy, int seconds) {
            for (int i = 0; i < seconds * 100 && busy(); ++i) { QCoreApplication::processEvents(QEventLoop::AllEvents, 10); QThread::msleep(5); }
        };
        auto realUpdate = [&](const QString& what, const ce::InstallFacts& how) -> QString {
            auto* real = new AppUpdater(&window);
            real->setFacts(how);
            real->setCurrentVersion(from);
            real->setDownloadFolder(dir.path() + "/real-" + what);
            real->setRestart([](const QString&) {});
            bool ended = false, good = false;
            QString text;
            QObject::connect(real, &AppUpdater::installed, [&](bool o, const QString& t) { ended = true; good = o; text = t; });
            real->check(true);
            settleWhile([real]() { return real->busy(); }, 60);
            QPushButton* go = nullptr;
            if (real->dialog())
                for (auto* button : real->dialog()->findChildren<QPushButton*>()) if (button->text() == "Install") go = button;
            std::printf("    real %s: %s\n", qPrintable(what), qPrintable(real->status()));
            if (go) go->click();
            settleWhile([&ended]() { return !ended; }, 600);
            std::printf("    real %s: %s\n", qPrintable(what), qPrintable(text));
            const QString version = real->available();
            if (real->dialog()) real->dialog()->close();
            return good ? version : QString();
        };
        if (const QString old = qEnvironmentVariable("WOLFCE_UPDATE_APPIMAGE"); !old.isEmpty()) {
            const QString copy = dir.path() + "/real/WolfCE.AppImage";
            QDir().mkpath(dir.path() + "/real");
            QFile::copy(old, copy);
            ce::InstallFacts how;
            how.program = "/tmp/.mount_real/usr/bin/wolfce";
            how.appImage = copy.toStdString();
            const QString version = realUpdate("AppImage", how);
            QFile now(copy), want(expect + "/WolfCE-" + version + "-x86_64.AppImage");
            const bool same = !version.isEmpty() && now.open(QIODevice::ReadOnly) && want.open(QIODevice::ReadOnly) && now.readAll() == want.readAll();
            check("real: the old AppImage is now the release's AppImage, byte for byte", same && (QFile::permissions(copy) & QFileDevice::ExeOwner));
        }
        if (const QString old = qEnvironmentVariable("WOLFCE_UPDATE_PORTABLE"); !old.isEmpty()) {
            const QString parent = dir.path() + "/real-portable-folder";
            QDir().mkpath(parent);
            QProcess::execute("tar", {"-xzf", old, "-C", parent});
            const QStringList tops = QDir(parent).entryList(QDir::Dirs | QDir::NoDotAndDotDot);
            const QString folder = tops.size() == 1 ? parent + "/" + tops[0] : QString();
            ce::InstallFacts how;
            how.program = (folder + "/usr/bin/wolfce").toStdString();
            how.portableReadme = true;
            const QString version = folder.isEmpty() ? QString() : realUpdate("portable", how);
            QProcess cli;
            cli.start(folder + "/usr/bin/wolfce-cli", {"--version"});
            cli.waitForFinished(30000);
            const QString said = QString::fromUtf8(cli.readAllStandardOutput()).trimmed();
            std::printf("    real portable: the folder's wolfce-cli says '%s'\n", qPrintable(said));
            check("real: the old portable folder holds the release's version, the old one kept as .old",
                  !version.isEmpty() && said.endsWith(version) && QDir(folder + ".old").exists());
        }
    }

    std::printf("gui update smoke: %s\n", failed ? "FAILED" : "OK");
    return failed ? 1 : 0;
}

#include "gui/app_updater.hpp"

#include "core/signing.hpp"
#include "gui/secret_store.hpp"
#include "gui/theme.hpp"

#include <QApplication>
#include <QDateTime>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QLabel>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QSaveFile>
#include <QSettings>
#include <QStandardPaths>
#include <QVBoxLayout>

namespace ce::gui {

namespace {
constexpr const char* kCheckAtStart = "update/checkAtStart";   // 2.2.16 and older: a yes or no
constexpr const char* kSchedule = "update/schedule";            // ce::updateScheduleName
constexpr const char* kLastCheck = "update/lastCheck";
constexpr const char* kSkipped = "update/skipped";
constexpr const char* kTokenAccount = "github-update";
constexpr int kMaxRedirects = 5;

QString launcherOf(const ce::InstallFacts& facts, const ce::UpdatePlan& plan) {
    if (plan.step == ce::UpdatePlan::Step::ReplaceFile) return QString::fromStdString(plan.target);
    if (plan.step == ce::UpdatePlan::Step::ReplaceFolder) return QString::fromStdString(plan.target) + "/wolf-ce";
    return QString::fromStdString(facts.program);
}
} // namespace

AppUpdater::AppUpdater(QWidget* window) : QObject(window), window_(window) {
    facts_ = ce::installFacts();
    current_ = QStringLiteral(CECORE_VERSION);
    folder_ = QStandardPaths::writableLocation(QStandardPaths::CacheLocation) + "/updates";
    restart_ = [](const QString& program) {
        // The new Wolf CE waits until this one has ended (gui/main.cpp), or it
        // would hand itself over to this one, which is still running, and close.
        QProcess next;
        next.setProgram(program);
        QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
        environment.insert(QStringLiteral("WOLFCE_AFTER_UPDATE_PID"), QString::number(QCoreApplication::applicationPid()));
        next.setProcessEnvironment(environment);
        if (next.startDetached()) QApplication::quit();
    };
}

ce::UpdateSchedule AppUpdater::schedule() {
    QSettings s;
    return ce::updateScheduleFrom(s.value(kSchedule).toString().toStdString(), s.value(kCheckAtStart, true).toBool());
}

bool AppUpdater::automaticCheckDue(bool atStart) {
    if (qEnvironmentVariableIsSet("WOLFCE_NO_UPDATE_CHECK") || QGuiApplication::platformName() == QLatin1String("offscreen")) return false;
    const QDateTime last = QSettings().value(kLastCheck).toDateTime();
    return ce::updateCheckDue(schedule(), atStart, last.isValid() ? last.secsTo(QDateTime::currentDateTime()) : -1);
}

bool AppUpdater::hasToken() { return QSettings().value("update/token", false).toBool(); }

bool AppUpdater::storeToken(const QString& token, QString* error) {
    SecretStore store(kTokenAccount);
    const bool ok = store.store(token.trimmed(), error);
    QSettings().setValue("update/token", true);   // only that there is one; the token itself is in the keyring
    return ok;
}

void AppUpdater::removeToken() {
    SecretStore(kTokenAccount).remove();
    QSettings().remove("update/token");
}

QByteArray AppUpdater::token() const {
    // The keyring is asked only when the user saved a token, so nobody gets an unlock prompt for nothing.
    if (!hasToken()) return {};
    const auto secret = SecretStore(kTokenAccount).lookup();
    return secret ? secret->toUtf8() : QByteArray();
}

void AppUpdater::setStatus(const QString& text) {
    status_ = text;
    if (dialogStatus_) dialogStatus_->setText(text);
}

QDialog* AppUpdater::dialog() const { return dialog_; }

void AppUpdater::fetchReal(const Request& request, Progress progress, Done done, int redirects) {
    const std::string url = request.url.toString(QUrl::FullyEncoded).toStdString();
    if (!ce::updateUrlAllowed(url)) { done({}, tr("Not an address of GitHub: %1").arg(request.url.host())); return; }
    if (!network_) network_ = new QNetworkAccessManager(this);
    QNetworkRequest http(request.url);
    http.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("WolfCE/%1 (update check)").arg(CECORE_VERSION));
    http.setRawHeader("Accept", request.binary && ce::updateTokenAllowed(url) ? "application/octet-stream" : "application/vnd.github+json");
    // The token goes to GitHub's API alone: a redirect to its file servers is followed without it.
    if (!request.token.isEmpty() && ce::updateTokenAllowed(url)) http.setRawHeader("Authorization", "Bearer " + request.token);
    http.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    http.setTransferTimeout(30000);
    QNetworkReply* reply = network_->get(http);
    auto body = std::make_shared<QByteArray>();
    const qint64 most = request.most;
    connect(reply, &QNetworkReply::readyRead, reply, [reply, body, most]() {
        body->append(reply->readAll());
        if (body->size() > most) reply->abort();
    });
    connect(reply, &QNetworkReply::downloadProgress, reply, [progress](qint64 received, qint64 total) { if (progress) progress(received, total); });
    connect(reply, &QNetworkReply::finished, this, [this, reply, body, request, progress, done, redirects, most]() {
        reply->deleteLater();
        body->append(reply->readAll());
        const int code = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QUrl to = reply->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl();
        if (code >= 300 && code < 400 && to.isValid()) {
            if (redirects >= kMaxRedirects) { done({}, tr("Too many redirects.")); return; }
            Request next = request;
            next.url = request.url.resolved(to);
            fetchReal(next, progress, done, redirects + 1);
            return;
        }
        if (body->size() > most) { done({}, tr("The answer is larger than expected.")); return; }
        // GitHub explains a refusal in the body (a private repository without a token: "Not Found").
        if (reply->error() != QNetworkReply::NoError && body->isEmpty()) { done({}, reply->errorString()); return; }
        if (code >= 400 && request.binary) { done({}, tr("GitHub answered %1.").arg(code)); return; }
        done(*body, QString());
    });
}

void AppUpdater::check(bool manual) {
    if (busy_) return;
    busy_ = true;
    setStatus(tr("Asking GitHub for the latest release..."));
    QSettings().setValue(kLastCheck, QDateTime::currentDateTime());
    Request request;
    request.url = QUrl(QString::fromStdString(ce::latestReleaseUrl()));
    request.token = token();
    request.most = static_cast<qint64>(ce::kMaxReleaseJson);
    auto done = [this, manual](const QByteArray& body, const QString& error) {
        busy_ = false;
        available_.clear();
        if (!error.isEmpty()) {
            setStatus(tr("The update check failed: %1").arg(error));
            emit checked(QString(), status_);
            return;
        }
        const auto release = ce::parseReleaseInfo(body.toStdString());
        if (!release) {
            QString why = QString::fromStdString(release.error());
            if (why.contains("Not Found") && !hasToken())
                why = tr("GitHub does not show this repository's releases without a token (it is private). Save one in Settings > Network.");
            setStatus(tr("The update check failed: %1").arg(why));
            emit checked(QString(), status_);
            return;
        }
        const QString version = QString::fromStdString(release->version);
        if (ce::compareVersions(release->version, current_.toStdString()) <= 0) {
            setStatus(tr("Wolf CE %1 is the latest version.").arg(current_));
            emit checked(QString(), status_);
            return;
        }
        available_ = version;
        setStatus(tr("Wolf CE %1 is available (you have %2).").arg(version, current_));
        release_ = *release;
        // A version the user chose to skip is not announced again by the check at start.
        if (manual || QSettings().value(kSkipped).toString() != version) emit checked(version, status_);
        else emit checked(QString(), status_);
        if (manual) offer(*release);
    };
    if (fetch_) fetch_(request, {}, done);
    else fetchReal(request, {}, done, 0);
}

void AppUpdater::offer(const ce::ReleaseInfo& release) {
    release_ = release;
    if (dialog_) dialog_->close();
    const ce::InstallKind kind = ce::installKindOf(facts_);
    const auto files = ce::updateFilesFor(release, kind);
    if (!pkexecSet_) pkexec_ = QStandardPaths::findExecutable("pkexec");
    const ce::UpdatePlan plan = ce::updatePlanFor(kind, facts_, (folder_ + "/" + (files ? QString::fromStdString(files->package.name) : QString())).toStdString(),
                                                  pkexec_.toStdString());
    auto* dialog = new QDialog(window_);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowTitle(tr("Wolf CE %1 is available").arg(QString::fromStdString(release.version)));
    auto* layout = new QVBoxLayout(dialog);
    auto* intro = new QLabel(tr("You have Wolf CE %1, installed as %2. Version %3 was released on %4.")
                                 .arg(current_, QString::fromStdString(ce::installKindText(kind)), QString::fromStdString(release.version),
                                      QString::fromStdString(release.published)));
    intro->setWordWrap(true);
    intro->setTextFormat(Qt::PlainText);   // the version and the date come from the release: never read as markup
    layout->addWidget(intro);
    auto* notes = new QPlainTextEdit(QString::fromStdString(release.notes));   // plain text: nothing in it is run or loaded
    notes->setReadOnly(true);
    notes->setAccessibleName(tr("What is new"));
    layout->addWidget(notes, 1);
    // A build with the publisher's key says at once that an unsigned release is not installed;
    // a build whose keys cannot be read installs nothing.
    const bool brokenKeys = !releaseKeys_.has_value();
    const bool unsignedRelease = files && !brokenKeys && !releaseKeys_->empty() && !files->signature;
    auto* how = new QLabel(brokenKeys ? tr("This copy of Wolf CE cannot read the release keys it was built with, so it installs no updates. "
                                           "Open the release page to download the new version by hand.")
                           : unsignedRelease ? tr("This release is not signed, and this copy of Wolf CE only installs signed releases. "
                                                "Open the release page to download it by hand if you trust it.")
                           : files ? QString::fromStdString(plan.explain)
                                 : kind == ce::InstallKind::Local ? QString::fromStdString(plan.explain)
                                 : tr("This release has no file for %1.").arg(QString::fromStdString(ce::installKindText(kind))));
    how->setWordWrap(true);
    how->setTextFormat(Qt::PlainText);
    how->setProperty("secondary", true);
    layout->addWidget(how);
    auto* progress = new QProgressBar;
    progress->setAccessibleName(tr("Download progress"));
    progress->setVisible(false);
    layout->addWidget(progress);
    auto* status = new QLabel;
    status->setWordWrap(true);
    status->setTextFormat(Qt::PlainText);   // errors can quote GitHub's answer
    layout->addWidget(status);
    auto* buttons = new QDialogButtonBox;
    QPushButton* installButton = nullptr;
    if (files && !unsignedRelease && !brokenKeys) {
        installButton = buttons->addButton(plan.step == ce::UpdatePlan::Step::None ? tr("Download") : tr("Install"), QDialogButtonBox::ActionRole);
        installButton->setProperty("primary", true);
        installButton->setDefault(true);
        connect(installButton, &QPushButton::clicked, this, &AppUpdater::install);
    }
    if (!release.page.empty()) {
        auto* page = buttons->addButton(tr("Open the Release Page"), QDialogButtonBox::ActionRole);
        const QString url = QString::fromStdString(release.page);
        connect(page, &QPushButton::clicked, this, [url] { QDesktopServices::openUrl(QUrl(url)); });
    }
    auto* skip = buttons->addButton(tr("Skip This Version"), QDialogButtonBox::ActionRole);
    const QString version = QString::fromStdString(release.version);
    connect(skip, &QPushButton::clicked, dialog, [dialog, version] { QSettings().setValue(kSkipped, version); dialog->close(); });
    auto* later = buttons->addButton(tr("Later"), QDialogButtonBox::RejectRole);
    connect(later, &QPushButton::clicked, dialog, &QDialog::close);
    layout->addWidget(buttons);
    dialog->resize(640, 480);
    dialog_ = dialog;
    dialogStatus_ = status;
    dialogProgress_ = progress;
    installButton_ = installButton;
    restartButton_ = nullptr;   // added after an install: a hidden button in the box is shown again by some Qt versions' layout
    buttons_ = buttons;
    dialog->show();
}

void AppUpdater::failInstall(const QString& why) {
    busy_ = false;
    if (dialogProgress_) dialogProgress_->setVisible(false);
    if (installButton_) installButton_->setEnabled(true);
    setStatus(why);
    emit installed(false, why);
}

void AppUpdater::install() {
    if (busy_) return;
    // Installing ends with a restart, which would detach from the game and
    // leave its scripts and frozen values behind: the user detaches first.
    if (gameAttached_ && gameAttached_()) {
        failInstall(tr("Wolf CE is attached to a game. Detach from it (or close the game) first, then choose Install."));
        return;
    }
    const ce::InstallKind kind = ce::installKindOf(facts_);
    const auto files = ce::updateFilesFor(release_, kind);
    if (!files) { failInstall(tr("This release has no file for %1.").arg(QString::fromStdString(ce::installKindText(kind)))); return; }
    // A build with the publisher's key takes nothing that key did not sign.
    if (!releaseKeys_) {
        failInstall(tr("This copy of Wolf CE cannot read the release keys it was built with, so it installs no updates."));
        return;
    }
    if (!releaseKeys_->empty() && !files->signature) {
        failInstall(tr("This release is not signed, and this copy of Wolf CE only installs signed releases. Nothing was downloaded."));
        return;
    }
    busy_ = true;
    if (installButton_) installButton_->setEnabled(false);
    if (dialogProgress_) { dialogProgress_->setRange(0, 0); dialogProgress_->setVisible(true); }
    setStatus(tr("Downloading %1...").arg(QString::fromStdString(files->package.name)));
    const QByteArray auth = token();
    // The file through the API when a token is needed for it, else as a browser gets it.
    auto urlOf = [&auth](const ce::ReleaseAsset& asset) {
        return QUrl(QString::fromStdString(!auth.isEmpty() && !asset.apiUrl.empty() ? asset.apiUrl : !asset.url.empty() ? asset.url : asset.apiUrl));
    };
    Request sum;
    sum.url = urlOf(files->checksum);
    sum.token = auth;
    sum.binary = true;
    sum.most = 4096;
    Request package;
    package.url = urlOf(files->package);
    package.token = auth;
    package.binary = true;
    package.most = static_cast<qint64>(files->package.size) + 1024;
    const QString name = QString::fromStdString(files->package.name);
    const qint64 expectedSize = static_cast<qint64>(files->package.size);
    auto get = [this](const Request& request, Progress progress, Done done) {
        if (fetch_) fetch_(request, progress, done);
        else fetchReal(request, progress, done, 0);
    };
    // The package, once the checksum file is trusted: at once in a build
    // without a key, after its signature in a build with one.
    auto fetchPackage = [this, get, package, name, expectedSize](const QByteArray& sumBody) {
        const auto digest = ce::parseSha256File(sumBody.toStdString());
        if (!digest) { failInstall(tr("The release's checksum file is not a SHA-256.")); return; }
        Progress progress = [this](qint64 received, qint64 total) {
            if (dialogProgress_ && total > 0) { dialogProgress_->setRange(0, 1000); dialogProgress_->setValue(static_cast<int>(received * 1000 / total)); }
        };
        get(package, progress, [this, digest, name, expectedSize](const QByteArray& body, const QString& error) {
            if (!error.isEmpty()) { failInstall(tr("The download failed: %1").arg(error)); return; }
            if (body.size() != expectedSize) { failInstall(tr("The download is %1 bytes, the release says %2.").arg(body.size()).arg(expectedSize)); return; }
            if (!ce::sha256Matches(reinterpret_cast<const uint8_t*>(body.constData()), static_cast<size_t>(body.size()), *digest)) {
                failInstall(tr("The downloaded file does not have the release's SHA-256: it is not used."));
                return;
            }
            QDir().mkpath(folder_);
            QFile::setPermissions(folder_, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
            const QString path = folder_ + "/" + name;
            QSaveFile file(path);
            if (!file.open(QIODevice::WriteOnly) || file.write(body) != body.size() || !file.commit()) {
                failInstall(tr("Could not save %1: %2").arg(path, file.errorString()));
                return;
            }
            finishInstall(path, QString::fromStdString(ce::sign::toHex(*digest)));
        });
    };
    Request signature;
    if (!releaseKeys_->empty()) {
        signature.url = urlOf(*files->signature);
        signature.token = auth;
        signature.binary = true;
        signature.most = 1024;
    }
    const std::vector<ce::ReleaseKey> keys = *releaseKeys_;
    get(sum, {}, [this, get, fetchPackage, signature, keys, name](const QByteArray& sumBody, const QString& sumError) {
        if (!sumError.isEmpty()) { failInstall(tr("The checksum could not be downloaded: %1").arg(sumError)); return; }
        if (keys.empty()) { fetchPackage(sumBody); return; }
        get(signature, {}, [this, fetchPackage, sumBody, keys, name](const QByteArray& signatureBody, const QString& error) {
            if (!error.isEmpty()) { failInstall(tr("The release's signature could not be downloaded: %1").arg(error)); return; }
            const std::string sumText = sumBody.toStdString();
            if (!ce::checksumSignedByAny(keys, sumText, signatureBody.toStdString())) {
                failInstall(tr("The release's signature is not the one of Wolf CE's publisher: nothing is installed."));
                return;
            }
            if (!ce::checksumNames(sumText, name.toStdString())) {
                failInstall(tr("The signed checksum is for another file than %1: nothing is installed.").arg(name));
                return;
            }
            fetchPackage(sumBody);
        });
    });
}

void AppUpdater::finishInstall(const QString& file, const QString& sha256) {
    const ce::InstallKind kind = ce::installKindOf(facts_);
    const ce::UpdatePlan plan = ce::updatePlanFor(kind, facts_, file.toStdString(), pkexec_.toStdString(), sha256.toStdString());
    auto succeed = [this, plan](const QString& message) {
        busy_ = false;
        if (dialogProgress_) dialogProgress_->setVisible(false);
        setStatus(message);
        if (buttons_ && !restartButton_ && plan.restart) {
            const QString program = launcherOf(facts_, plan);
            restartButton_ = buttons_->addButton(tr("Restart Wolf CE"), QDialogButtonBox::ActionRole);
            restartButton_->setProperty("primary", true);
            restartButton_->setDefault(true);
            connect(restartButton_, &QPushButton::clicked, this, [this, program] { if (restart_) restart_(program); });
        }
        emit installed(true, message);
    };
    switch (plan.step) {
        case ce::UpdatePlan::Step::ReplaceFile: {
            const auto replaced = ce::replaceAppImage(file.toStdString(), plan.target);
            if (!replaced) { failInstall(QString::fromStdString(replaced.error())); return; }
            QFile::remove(file);
            succeed(tr("Wolf CE %1 is in place. It runs the next time Wolf CE starts.").arg(QString::fromStdString(release_.version)));
            return;
        }
        case ce::UpdatePlan::Step::ReplaceFolder: {
            // Unpacked beside the folder (the same file system), by the system's tar, started without a shell.
            const QFileInfo target(QString::fromStdString(plan.target));
            const QString staging = target.absolutePath() + "/.wolfce-update-" + QString::number(QCoreApplication::applicationPid());
            QDir(staging).removeRecursively();
            if (!QDir().mkpath(staging)) { failInstall(tr("Cannot write beside %1.").arg(target.absoluteFilePath())); return; }
            auto* tar = new QProcess(this);
            tar->setProgram(QStandardPaths::findExecutable("tar"));
            tar->setArguments({"--no-same-owner", "-xzf", file, "-C", staging});
            setStatus(tr("Unpacking..."));
            connect(tar, &QProcess::finished, this, [this, tar, staging, plan, file, succeed](int code, QProcess::ExitStatus how) {
                tar->deleteLater();
                const QStringList tops = QDir(staging).entryList(QDir::Dirs | QDir::NoDotAndDotDot);
                if (how != QProcess::NormalExit || code != 0 || tops.size() != 1) {
                    QDir(staging).removeRecursively();
                    failInstall(tr("The downloaded archive could not be unpacked."));
                    return;
                }
                const auto swapped = ce::replacePortableFolder((staging + "/" + tops.first()).toStdString(), plan.target);
                QDir(staging).removeRecursively();
                if (!swapped) { failInstall(QString::fromStdString(swapped.error())); return; }
                QFile::remove(file);
                succeed(tr("Wolf CE %1 is in place; the old folder is kept beside it with \".old\" at its name's end.")
                            .arg(QString::fromStdString(release_.version)));
            });
            connect(tar, &QProcess::errorOccurred, this, [this, tar, staging](QProcess::ProcessError) {
                if (tar->state() != QProcess::NotRunning) return;
                tar->deleteLater();
                QDir(staging).removeRecursively();
                failInstall(tr("tar could not be started."));
            });
            tar->start();
            return;
        }
        case ce::UpdatePlan::Step::PackageManager: {
            auto* run = new QProcess(this);
            QStringList arguments;
            for (size_t i = 1; i < plan.command.size(); ++i) arguments << QString::fromStdString(plan.command[i]);
            run->setProgram(QString::fromStdString(plan.command.front()));
            run->setArguments(arguments);
            run->setProcessChannelMode(QProcess::MergedChannels);
            setStatus(tr("The package manager is asking for your password..."));
            connect(run, &QProcess::finished, this, [this, run, succeed, file](int code, QProcess::ExitStatus how) {
                run->deleteLater();
                if (how == QProcess::NormalExit && code == 0) {
                    QFile::remove(file);
                    succeed(tr("Wolf CE %1 is installed. Close Wolf CE and start it again.").arg(QString::fromStdString(release_.version)));
                    return;
                }
                // 126 and 127 are pkexec's "not authorized" and "dismissed".
                const QString tail = QString::fromLocal8Bit(run->readAll()).trimmed().right(400);
                failInstall(code == 126 || code == 127 ? tr("Not installed: the password prompt was closed. The file is kept: %1").arg(file)
                                                       : tr("The package manager failed (%1). The file is kept: %2\n%3").arg(code).arg(file, tail));
            });
            connect(run, &QProcess::errorOccurred, this, [this, run, file](QProcess::ProcessError) {
                if (run->state() != QProcess::NotRunning) return;
                run->deleteLater();
                failInstall(tr("The package manager could not be started. The file is kept: %1").arg(file));
            });
            run->start();
            return;
        }
        case ce::UpdatePlan::Step::None:
            busy_ = false;
            if (dialogProgress_) dialogProgress_->setVisible(false);
            setStatus(tr("Downloaded and checked: %1. %2").arg(file, QString::fromStdString(plan.explain)));
            emit installed(true, status_);
            return;
    }
}

} // namespace ce::gui

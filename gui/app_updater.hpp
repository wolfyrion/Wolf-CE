#pragma once
/// A newer Wolf CE, offered and installed from inside the app
/// (core/app_update.hpp does the thinking; this fetches and shows).
///
/// The check is one https request to GitHub's API for the latest release.
/// It runs when the user asks (Help > Check for Updates...) and, unless
/// switched off in Settings > Network, after each start (and every hour
/// when chosen there). It
/// sends nothing about the user or their games. A newer version is shown
/// with its notes; the user chooses Install, Later or Skip This Version.
/// The file is downloaded from GitHub only, used only when its SHA-256
/// equals the one the release publishes, and put in place the way this
/// copy was installed.
///
/// While the repository is private the API needs a token: one saved in the
/// desktop's keyring (Settings > Network) is sent to api.github.com alone.
/// A public repository needs none.
#include "core/app_update.hpp"

#include <QByteArray>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QUrl>

#include <expected>
#include <functional>
#include <optional>

class QDialog;
class QDialogButtonBox;
class QLabel;
class QNetworkAccessManager;
class QProgressBar;
class QPushButton;
class QWidget;

namespace ce::gui {

class AppUpdater : public QObject {
    Q_OBJECT
public:
    explicit AppUpdater(QWidget* window);

    /// What a fetch is asked for and how it answers: `done(body, error)`,
    /// error empty on success. `binary` asks for a file (through the API
    /// with a token), `most` is the largest answer taken.
    struct Request {
        QUrl url;
        QByteArray token;
        bool binary = false;
        qint64 most = 0;
    };
    using Done = std::function<void(const QByteArray& body, const QString& error)>;
    using Progress = std::function<void(qint64 received, qint64 total)>;
    using Fetch = std::function<void(const Request&, Progress, Done)>;
    /// Tests give their own fetch, install facts, version and restart, so nothing leaves the machine.
    void setFetch(Fetch fetch) { fetch_ = std::move(fetch); }
    void setFacts(const ce::InstallFacts& facts) { facts_ = facts; }
    void setCurrentVersion(const QString& version) { current_ = version; }
    void setPkexec(const QString& path) { pkexec_ = path; pkexecSet_ = true; }
    /// The key releases must be signed with; a test sets one (or none).
    void setReleaseKey(const std::optional<ce::ReleaseKey>& key) { releaseKeys_ = key ? std::vector<ce::ReleaseKey>{*key} : std::vector<ce::ReleaseKey>{}; }
    void setReleaseKeys(std::expected<std::vector<ce::ReleaseKey>, std::string> keys) { releaseKeys_ = std::move(keys); }
    void setRestart(std::function<void(const QString& program)> restart) { restart_ = std::move(restart); }
    void setDownloadFolder(const QString& folder) { folder_ = folder; }
    /// One request through the real network code (its redirects and limits), for the live check.
    void fetchForTest(const Request& request, Done done) { fetchReal(request, {}, std::move(done), 0); }

    /// When the user wants Wolf CE to look by itself (Settings > Network).
    static ce::UpdateSchedule schedule();
    /// Whether a check by itself is due (ce::updateCheckDue): `atStart` for
    /// the one a while after start, else the hourly timer. Never in a test
    /// (the offscreen platform) or with WOLFCE_NO_UPDATE_CHECK.
    static bool automaticCheckDue(bool atStart = true);
    /// Whether Wolf CE is attached to a game now: Install then refuses.
    void setGameAttached(std::function<bool()> attached) { gameAttached_ = std::move(attached); }
    /// Ask GitHub for the latest release. `manual`: the user asked, so the
    /// answer is always shown (also "you have the latest" and errors);
    /// otherwise only a newer version that was not skipped is announced.
    void check(bool manual);
    /// Show `release` with Install, Later and Skip (what check() does for a newer one).
    void offer(const ce::ReleaseInfo& release);
    /// Download, check and install the offered release (the Install button).
    void install();

    QString status() const { return status_; }
    /// The newer version found by the last check, or empty.
    QString available() const { return available_; }
    QDialog* dialog() const;
    bool busy() const { return busy_; }

    /// The token for a private repository, in the desktop's keyring.
    static bool hasToken();
    static bool storeToken(const QString& token, QString* error = nullptr);
    static void removeToken();

signals:
    /// A check ended: `newer` is the version to offer, or empty.
    void checked(const QString& newer, const QString& status);
    /// An install ended; `restartNeeded` when the new version runs after a restart.
    void installed(bool ok, const QString& message);

private:
    void fetchReal(const Request& request, Progress progress, Done done, int redirects);
    void setStatus(const QString& text);
    void finishInstall(const QString& file, const QString& sha256);
    void failInstall(const QString& why);
    QByteArray token() const;

    QWidget* window_;
    Fetch fetch_;
    QNetworkAccessManager* network_ = nullptr;
    ce::InstallFacts facts_;
    // Empty: the SHA-256 alone. An error: the build's keys cannot be read, and nothing is installed.
    std::expected<std::vector<ce::ReleaseKey>, std::string> releaseKeys_ = ce::releaseKeys();
    QString current_, status_, available_, pkexec_, folder_;
    bool pkexecSet_ = false, busy_ = false;
    ce::ReleaseInfo release_;
    std::function<void(const QString&)> restart_;
    std::function<bool()> gameAttached_;
    QPointer<QDialog> dialog_;
    QPointer<QLabel> dialogStatus_;
    QPointer<QProgressBar> dialogProgress_;
    QPointer<QPushButton> installButton_, restartButton_;
    QPointer<QDialogButtonBox> buttons_;   // Restart is added to it only once an install worked
};

} // namespace ce::gui

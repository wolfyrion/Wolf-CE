// File > Browse Shared Tables...: see table_browser.hpp.
#include "gui/table_browser.hpp"

#include "gui/app_paths.hpp"
#include "gui/theme.hpp"

#include <QCheckBox>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

#include <memory>

namespace ce::gui {

namespace {
ce::RunningGame gameOfProcess(const QString& process) {
    ce::RunningGame game;
    if (!process.isEmpty()) game.processes.push_back(process.toStdString());
    return game;
}
} // namespace

TableBrowserDialog::TableBrowserDialog(const QString& process, QWidget* parent)
    : TableBrowserDialog(gameOfProcess(process), process, parent) {}

TableBrowserDialog::TableBrowserDialog(const ce::RunningGame& game, const QString& gameLabel, QWidget* parent)
    : QDialog(parent), game_(game), process_(game.known() ? gameLabel : QString()), folder_(wolfDataFolder() + QStringLiteral("/tables")) {
    setWindowTitle(tr("Shared Tables"));
    auto* layout = new QVBoxLayout(this);

    auto* intro = new QLabel(tr("Tables other people shared, from the public list at github.com/%1. Each one was checked "
                                "before it was listed; its scripts still ask before they run.")
                                 .arg(QString::fromStdString(source_.repository)), this);
    intro->setWordWrap(true);
    layout->addWidget(intro);

    auto* row = new QHBoxLayout;
    auto* label = new QLabel(tr("&Search:"), this);
    search_ = new QLineEdit(this);
    search_->setObjectName("tableSearch");
    search_->setPlaceholderText(tr("A game, a cheat or an author"));
    search_->setClearButtonEnabled(true);
    label->setBuddy(search_);
    row->addWidget(label);
    row->addWidget(search_, 1);
    onlyGame_ = new QCheckBox(process_.isEmpty() ? tr("Only for the game that is open") : tr("Only for %1").arg(process_), this);
    onlyGame_->setObjectName("tableOnlyGame");
    onlyGame_->setEnabled(!process_.isEmpty());
    onlyGame_->setChecked(!process_.isEmpty());
    row->addWidget(onlyGame_);
    layout->addLayout(row);

    list_ = new QTableWidget(0, 5, this);
    list_->setObjectName("tableList");
    list_->setAccessibleName(tr("Shared tables"));
    list_->setHorizontalHeaderLabels({tr("Game"), tr("Table"), tr("Cheats"), tr("Author"), tr("Updated")});
    styleDataTable(list_, false);
    list_->setSelectionBehavior(QAbstractItemView::SelectRows);
    list_->setSelectionMode(QAbstractItemView::SingleSelection);
    list_->horizontalHeader()->setStretchLastSection(false);
    // The table's title takes what is left; the other columns are as wide as what they hold.
    for (const int column : {0, 2, 3, 4}) list_->horizontalHeader()->setSectionResizeMode(column, QHeaderView::ResizeToContents);
    list_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    setEmptyHint(list_, tr("The list is being fetched."));
    layout->addWidget(list_, 1);

    status_ = new QLabel(this);
    status_->setObjectName("tableStatus");
    status_->setWordWrap(true);
    layout->addWidget(status_);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    download_ = buttons->addButton(tr("&Download"), QDialogButtonBox::ActionRole);
    download_->setObjectName("tableDownload");
    download_->setProperty("primary", true);
    download_->setEnabled(false);
    auto* again = buttons->addButton(tr("&Refresh"), QDialogButtonBox::ActionRole);
    auto* share = buttons->addButton(tr("Share a &Table..."), QDialogButtonBox::HelpRole);
    auto* report = buttons->addButton(tr("Re&port..."), QDialogButtonBox::HelpRole);
    share->setToolTip(tr("Opens the list's page in your browser: how to add a table of your own."));
    report->setToolTip(tr("Opens the list's page in your browser to report a table that does harm or does not work."));
    layout->addWidget(buttons);

    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(download_, &QPushButton::clicked, this, &TableBrowserDialog::downloadSelected);
    connect(again, &QPushButton::clicked, this, &TableBrowserDialog::refresh);
    connect(share, &QPushButton::clicked, this, [this]() {
        if (ce::catalogRepositoryAllowed(source_.repository))
            QDesktopServices::openUrl(QUrl(QStringLiteral("https://github.com/%1#sharing-a-table").arg(QString::fromStdString(source_.repository))));
    });
    connect(report, &QPushButton::clicked, this, [this]() {
        if (ce::catalogRepositoryAllowed(source_.repository))
            QDesktopServices::openUrl(QUrl(QStringLiteral("https://github.com/%1/issues/new/choose").arg(QString::fromStdString(source_.repository))));
    });
    connect(search_, &QLineEdit::textChanged, this, [this]() { fill(); });
    connect(onlyGame_, &QCheckBox::toggled, this, [this]() { fill(); });
    connect(list_, &QTableWidget::itemSelectionChanged, this, [this]() { download_->setEnabled(!busy_ && list_->currentRow() >= 0); });
    connect(list_, &QTableWidget::itemDoubleClicked, this, [this]() { downloadSelected(); });
    resize(820, 520);
}

QString TableBrowserDialog::status() const { return status_->text(); }
int TableBrowserDialog::listed() const { return list_->rowCount(); }
void TableBrowserDialog::setStatus(const QString& text) { status_->setText(text); }

void TableBrowserDialog::fetch(const QUrl& url, qint64 most, Done done) {
    // Whoever fetches, only this list's own files are asked for.
    if (!ce::catalogUrlAllowed(source_, url.toString(QUrl::FullyEncoded).toStdString())) {
        done({}, tr("Not an address of the shared tables list."));
        return;
    }
    if (fetch_) fetch_(url, most, std::move(done));
    else fetchReal(url, most, std::move(done));
}

void TableBrowserDialog::fetchReal(const QUrl& url, qint64 most, Done done) {
    if (!network_) network_ = new QNetworkAccessManager(this);
    QNetworkRequest http(url);
    http.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("WolfCE/%1 (shared tables)").arg(CECORE_VERSION));
    // The list's files are served directly: a redirect is not followed.
    http.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    http.setTransferTimeout(30000);
    QNetworkReply* reply = network_->get(http);
    auto body = std::make_shared<QByteArray>();
    connect(reply, &QNetworkReply::readyRead, reply, [reply, body, most]() {
        body->append(reply->readAll());
        if (body->size() > most) reply->abort();
    });
    connect(reply, &QNetworkReply::finished, this, [this, reply, body, most, done]() {
        reply->deleteLater();
        body->append(reply->readAll());
        const int code = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (body->size() > most) { done({}, tr("The answer is larger than expected.")); return; }
        if (code == 404) { done({}, tr("It is not there (the list answered 404).")); return; }
        if (code >= 300) { done({}, tr("The list answered %1.").arg(code)); return; }
        if (reply->error() != QNetworkReply::NoError) { done({}, reply->errorString()); return; }
        done(*body, QString());
    });
}

void TableBrowserDialog::refreshOnOpen() {
    if (!fetch_ && QGuiApplication::platformName() == QLatin1String("offscreen")) {
        setEmptyHint(list_, tr("The list is fetched when the window opens."));
        setStatus(tr("Not fetched: this is a test run."));
        return;
    }
    refresh();
}

void TableBrowserDialog::refresh() {
    if (busy_) return;
    const std::string url = ce::catalogIndexUrl(source_);
    if (url.empty()) { setStatus(tr("The shared tables list has no valid address.")); return; }
    busy_ = true;
    download_->setEnabled(false);
    setStatus(tr("Fetching the list..."));
    fetch(QUrl(QString::fromStdString(url)), static_cast<qint64>(ce::kTableCatalogMaxBytes), [this](const QByteArray& body, const QString& error) {
        busy_ = false;
        if (!error.isEmpty()) {
            catalog_ = {};
            fill();
            setEmptyHint(list_, tr("The list could not be fetched."));
            setStatus(tr("The shared tables list could not be fetched: %1").arg(error));
            return;
        }
        auto catalog = ce::parseTableCatalog(std::string_view(body.constData(), static_cast<size_t>(body.size())));
        if (!catalog) {
            catalog_ = {};
            fill();
            setStatus(tr("The shared tables list could not be read: %1.").arg(QString::fromStdString(catalog.error())));
            return;
        }
        catalog_ = std::move(*catalog);
        fill();
    });
}

void TableBrowserDialog::fill() {
    const auto found = ce::searchTableCatalog(catalog_, search_->text().toStdString(), onlyGame_->isChecked() ? game_ : ce::RunningGame{});
    shown_.clear();
    for (const ce::CatalogEntry* entry : found) shown_.push_back(*entry);
    list_->setRowCount(0);
    list_->setRowCount(static_cast<int>(shown_.size()));
    for (int row = 0; row < static_cast<int>(shown_.size()); ++row) {
        const auto& e = shown_[static_cast<size_t>(row)];
        const QString game = QString::fromStdString(e.game) +
                             (e.gameVersion.empty() ? QString() : QStringLiteral(" (%1)").arg(QString::fromStdString(e.gameVersion)));
        const QStringList cells = {game, QString::fromStdString(e.title), QString::number(e.cheats), QString::fromStdString(e.author),
                                   QString::fromStdString(e.updated)};
        for (int column = 0; column < cells.size(); ++column) {
            auto* item = new QTableWidgetItem(cells[column]);
            item->setFlags(item->flags() & ~Qt::ItemIsEditable);
            if (column == 1) item->setToolTip(QString::fromStdString(e.file));
            list_->setItem(row, column, item);
        }
    }
    if (catalog_.entries.empty()) setEmptyHint(list_, tr("No tables are listed."));
    else if (shown_.empty() && onlyGame_->isChecked())
        setEmptyHint(list_, tr("No table is listed for %1. Untick \"Only for\" to search all games.").arg(process_));
    else setEmptyHint(list_, tr("No table matches the search."));
    if (!shown_.empty()) list_->selectRow(0);
    download_->setEnabled(!busy_ && !shown_.empty());
    setStatus(tr("%1 of %n table(s).", nullptr, static_cast<int>(catalog_.entries.size())).arg(shown_.size()));
}

void TableBrowserDialog::downloadSelected() {
    const int row = list_->currentRow();
    if (busy_ || row < 0 || row >= static_cast<int>(shown_.size())) return;
    const ce::CatalogEntry entry = shown_[static_cast<size_t>(row)];
    const std::string url = ce::catalogFileUrl(source_, entry);
    if (url.empty()) { setStatus(tr("This entry has no valid address.")); return; }
    busy_ = true;
    download_->setEnabled(false);
    setStatus(tr("Downloading %1...").arg(QString::fromStdString(entry.title.empty() ? entry.game : entry.title)));
    fetch(QUrl::fromEncoded(QByteArray::fromStdString(url)), static_cast<qint64>(entry.size) + 1,
          [this, entry](const QByteArray& body, const QString& error) {
        busy_ = false;
        download_->setEnabled(list_->currentRow() >= 0);
        if (!error.isEmpty()) { setStatus(tr("The download failed: %1").arg(error)); return; }
        const std::string_view bytes(body.constData(), static_cast<size_t>(body.size()));
        if (const auto ok = ce::checkDownloadedTable(entry, bytes); !ok) {
            setStatus(tr("The table was not kept: %1.").arg(QString::fromStdString(ok.error())));
            return;
        }
        // Into the tables folder, never over another file: the same bytes are
        // kept as they are, a different file of that name gets a number.
        QDir().mkpath(folder_);
        const QString name = QString::fromStdString(ce::catalogDownloadName(entry));
        const QFileInfo wanted(name);
        QString path;
        for (int n = 1; n < 1000; ++n) {
            const QString candidate = n == 1 ? name : QStringLiteral("%1 (%2).%3").arg(wanted.completeBaseName()).arg(n).arg(wanted.suffix());
            path = QDir(folder_).filePath(candidate);
            QFile existing(path);
            if (!existing.exists()) break;
            if (existing.open(QIODevice::ReadOnly) && existing.readAll() == body) break;
            path.clear();
        }
        if (path.isEmpty()) { setStatus(tr("The table was not saved: too many files of that name.")); return; }
        if (!QFile::exists(path)) {
            QFile out(path);
            if (!out.open(QIODevice::WriteOnly | QIODevice::NewOnly) || out.write(body) != body.size()) {
                setStatus(tr("The table could not be saved in %1.").arg(folder_));
                return;
            }
        }
        // What the review finds in it now, for the user to see before opening
        // (a listed table that is not clean was let in by a person).
        QString review;
        ce::CheatTable table;
        if (table.loadAuto(path.toStdString())) {
            const ce::TableReview result = ce::reviewSharedTable(table, bytes);
            for (const auto& finding : result.findings)
                review += QStringLiteral("%1: %2\n").arg(QString::fromStdString(finding.where), QString::fromStdString(finding.detail));
        } else {
            review = tr("It does not load as a table.") + QLatin1Char('\n');
        }
        setStatus(tr("Saved as %1.").arg(path));
        emit tableDownloaded(path, review);
    });
}

} // namespace ce::gui

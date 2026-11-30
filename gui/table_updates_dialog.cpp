#include "gui/table_updates_dialog.hpp"

#include "gui/app_paths.hpp"
#include "gui/theme.hpp"

#include <QCheckBox>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPointer>
#include <QPushButton>
#include <QSettings>
#include <QTableWidget>
#include <QUrl>
#include <QVBoxLayout>

#include <memory>

namespace ce::gui {

namespace {

constexpr qint64 kMaxPage = 4 << 20;          // a forum page is far smaller
constexpr qint64 kMaxTableRead = 16 << 20;    // for suggesting a source
const char* const kAtStartKey = "tables/checkSourcesAtStart";

enum Column { kTable, kSource, kChecked, kResult };

} // namespace

// ── Checker ──

TableUpdateChecker::TableUpdateChecker(QString statePath, QObject* parent)
    : QObject(parent), statePath_(statePath.isEmpty() ? defaultStatePath() : statePath) {
    reload();
}

QString TableUpdateChecker::defaultStatePath() { return wolfConfigFolder() + "/table-sources.json"; }
bool TableUpdateChecker::checkAtStart() { return QSettings().value(kAtStartKey, false).toBool(); }
void TableUpdateChecker::setCheckAtStart(bool on) { QSettings().setValue(kAtStartKey, on); }

void TableUpdateChecker::reload() { sources_ = loadTableSources(statePath_.toStdString()); }
void TableUpdateChecker::save() { saveTableSources(statePath_.toStdString(), sources_); }

void TableUpdateChecker::check(const QStringList& tables) {
    for (const QString& t : tables) {
        auto it = sources_.find(t.toStdString());
        if (it != sources_.end() && !it->second.url.empty() && !queue_.contains(t)) queue_ << t;
    }
    if (!running_) {
        checked_ = changed_ = 0;
        next();
    }
}

void TableUpdateChecker::next() {
    if (queue_.isEmpty()) {
        running_ = false;
        save();
        emit done(checked_, changed_);
        return;
    }
    running_ = true;
    const QString table = queue_.takeFirst();
    TableSource& source = sources_[table.toStdString()];
    const QString when = QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm");
    auto finish = [this, table](bool changed) {
        ++checked_;
        if (changed) ++changed_;
        emit checked(table, changed);
        next();
    };
    if (auto problem = tableSourceProblem(source.url)) {
        source.status = "not checked: " + *problem;
        source.checked = when.toStdString();
        finish(false);
        return;
    }
    if (!network_) network_ = new QNetworkAccessManager(this);
    QNetworkRequest request(QUrl(QString::fromStdString(source.url)));
    // A plain client name: no user details go with the request.
    request.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("WolfCE/%1 (table update check)").arg(CECORE_VERSION));
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::UserVerifiedRedirectPolicy);
    request.setTransferTimeout(20000);
    QNetworkReply* reply = network_->get(request);
    auto body = std::make_shared<QByteArray>();
    connect(reply, &QNetworkReply::redirected, reply, [reply](const QUrl& to) {
        // A redirect goes through the same rules as the page itself.
        if (!tableSourceProblem(to.toString().toStdString())) emit reply->redirectAllowed();
        else reply->abort();
    });
    connect(reply, &QNetworkReply::readyRead, reply, [reply, body]() {
        body->append(reply->readAll());
        if (body->size() > kMaxPage) reply->abort();
    });
    connect(reply, &QNetworkReply::finished, this, [this, reply, body, table, when, finish]() {
        reply->deleteLater();
        TableSource& s = sources_[table.toStdString()];
        body->append(reply->readAll());
        if (reply->error() != QNetworkReply::NoError || body->size() > kMaxPage) {
            s.status = body->size() > kMaxPage ? "not checked: the page is larger than 4 MB"
                                               : "could not fetch: " + reply->errorString().toStdString();
            s.checked = when.toStdString();
            finish(false);
            return;
        }
        const auto files = tableFilesOnPage(reply->url().toString().toStdString(), body->toStdString());
        const auto result = recordTableCheck(s, files, when.toStdString());
        finish(result.changed() && !result.added.empty());
    });
}

// ── Dialog ──

TableUpdatesDialog::TableUpdatesDialog(QString tablesFolder, QWidget* parent, QString statePath)
    : QDialog(parent), tablesFolder_(std::move(tablesFolder)) {
    setWindowTitle(tr("Check for Table Updates"));
    resize(900, 420);
    checker_ = new TableUpdateChecker(statePath, this);
    auto* v = new QVBoxLayout(this);
    auto* intro = new QLabel(tr("Each table's source is the page it came from, such as its forum thread. A check "
                                "fetches that page and compares the table files listed on it with the last check; a "
                                "new file there means a newer table. Nothing is downloaded. Links found in a table are "
                                "only suggested: confirm one, or type the page, before it is checked."));
    intro->setWordWrap(true);
    v->addWidget(intro);

    table_ = new QTableWidget(0, 4);
    table_->setHorizontalHeaderLabels({tr("Table"), tr("Source page"), tr("Last check"), tr("Result")});
    styleDataTable(table_, false);
    table_->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->horizontalHeader()->setSectionResizeMode(kSource, QHeaderView::Stretch);
    table_->horizontalHeader()->setSectionResizeMode(kResult, QHeaderView::Stretch);
    setEmptyHint(table_, tr("No tables in the tables folder yet."));
    v->addWidget(table_, 1);

    status_ = new QLabel;
    status_->setProperty("secondary", true);
    v->addWidget(status_);

    auto* row = new QHBoxLayout;
    atStart_ = new QCheckBox(tr("Check these pages when Wolf CE starts"));
    atStart_->setChecked(TableUpdateChecker::checkAtStart());
    connect(atStart_, &QCheckBox::toggled, this, [](bool on) { TableUpdateChecker::setCheckAtStart(on); });
    row->addWidget(atStart_);
    row->addStretch(1);
    auto* confirm = new QPushButton(tr("Use Suggested Page"));
    auto* open = new QPushButton(tr("Open Page"));
    auto* checkSelected = new QPushButton(tr("Check Selected"));
    auto* checkAll = new QPushButton(tr("Check All"));
    checkAll->setProperty("primary", true);
    auto* close = new QPushButton(tr("Close"));
    for (auto* b : {confirm, open, checkSelected, checkAll, close}) row->addWidget(b);
    v->addLayout(row);
    connect(confirm, &QPushButton::clicked, this, &TableUpdatesDialog::confirmSelected);
    connect(open, &QPushButton::clicked, this, &TableUpdatesDialog::openSelected);
    connect(checkSelected, &QPushButton::clicked, this, [this]() { checkRows(false); });
    connect(checkAll, &QPushButton::clicked, this, [this]() { checkRows(true); });
    connect(close, &QPushButton::clicked, this, &QDialog::accept);

    connect(table_, &QTableWidget::itemChanged, this, [this](QTableWidgetItem* item) {
        if (filling_ || item->column() != kSource) return;
        // Typing a page confirms it; clearing it removes the source.
        const std::string name = rowTable(item->row()).toStdString();
        const std::string url = item->text().trimmed().toStdString();
        auto& sources = checker_->sources();
        if (url.empty()) sources.erase(name);
        else if (sources[name].url != url) sources[name] = TableSource{url, {}, {}, {}, false};
        checker_->save();
        refreshRow(item->row());
    });
    connect(checker_, &TableUpdateChecker::checked, this, [this](const QString& name, bool) {
        for (int r = 0; r < table_->rowCount(); ++r)
            if (rowTable(r) == name) refreshRow(r);
    });
    connect(checker_, &TableUpdateChecker::done, this, [this](int checked, int changed) {
        status_->setText(changed ? tr("%n table(s) have a new file on their page.", nullptr, changed)
                                 : tr("Checked %n page(s): nothing new.", nullptr, checked));
    });
    fill();
}

QString TableUpdatesDialog::rowTable(int row) const {
    auto* item = table_->item(row, kTable);
    return item ? item->data(Qt::UserRole).toString() : QString();
}

void TableUpdatesDialog::fill() {
    filling_ = true;
    QDir dir(tablesFolder_);
    const QStringList names = dir.entryList({"*.wce", "*.WCE", "*.CT", "*.ct", "*.cetrainer", "*.CETRAINER", "*.pct"}, QDir::Files, QDir::Name);
    table_->setRowCount(names.size());
    for (int r = 0; r < names.size(); ++r) {
        auto* name = new QTableWidgetItem(QFileInfo(names[r]).completeBaseName());
        name->setData(Qt::UserRole, names[r]);
        name->setFlags(name->flags() & ~Qt::ItemIsEditable);
        table_->setItem(r, kTable, name);
        if (!checker_->sources().count(names[r].toStdString())) {
            QFile f(dir.filePath(names[r]));
            if (f.open(QIODevice::ReadOnly)) {
                const auto links = suggestTableSources(f.read(kMaxTableRead).toStdString());
                if (!links.empty()) suggested_[names[r]] = QString::fromStdString(links.front());
            }
        }
        for (int c : {kChecked, kResult}) {
            auto* item = new QTableWidgetItem;
            item->setFlags(item->flags() & ~Qt::ItemIsEditable);
            table_->setItem(r, c, item);
        }
        table_->setItem(r, kSource, new QTableWidgetItem);
        refreshRow(r);
    }
    filling_ = false;
}

void TableUpdatesDialog::refreshRow(int row) {
    const bool wasFilling = filling_;
    filling_ = true;
    const QString name = rowTable(row);
    auto& sources = checker_->sources();
    auto it = sources.find(name.toStdString());
    auto* source = table_->item(row, kSource);
    QFont font = source->font();
    if (it != sources.end()) {
        source->setText(QString::fromStdString(it->second.url));
        source->setToolTip(QString());
        font.setItalic(false);
        source->setForeground(palette().color(QPalette::Text));
        table_->item(row, kChecked)->setText(QString::fromStdString(it->second.checked));
        table_->item(row, kResult)->setText(QString::fromStdString(it->second.status));
    } else if (suggested_.count(name)) {
        source->setText(suggested_[name]);
        source->setToolTip(tr("Suggested from a link in the table. Not checked until you confirm it."));
        font.setItalic(true);
        source->setForeground(palette().color(QPalette::PlaceholderText));
        table_->item(row, kChecked)->setText(QString());
        table_->item(row, kResult)->setText(tr("suggested; press Use Suggested Page to confirm"));
    } else {
        source->setText(QString());
        table_->item(row, kChecked)->setText(QString());
        table_->item(row, kResult)->setText(tr("no source: double-click to type its page"));
    }
    source->setFont(font);
    filling_ = wasFilling;
}

void TableUpdatesDialog::confirmSelected() {
    auto& sources = checker_->sources();
    for (const auto& index : table_->selectionModel()->selectedRows()) {
        const QString name = rowTable(index.row());
        if (sources.count(name.toStdString()) || !suggested_.count(name)) continue;
        sources[name.toStdString()] = TableSource{suggested_[name].toStdString(), {}, {}, {}, false};
        refreshRow(index.row());
    }
    checker_->save();
}

void TableUpdatesDialog::checkRows(bool all) {
    QStringList names;
    for (int r = 0; r < table_->rowCount(); ++r)
        if (all || table_->selectionModel()->isRowSelected(r, QModelIndex())) names << rowTable(r);
    if (names.isEmpty()) return;
    status_->setText(tr("Checking..."));
    checker_->check(names);
    if (!checker_->busy()) status_->setText(tr("None of these tables has a confirmed source page."));
}

void TableUpdatesDialog::openSelected() {
    const auto rows = table_->selectionModel()->selectedRows();
    if (rows.isEmpty()) return;
    const QString url = table_->item(rows.first().row(), kSource)->text().trimmed();
    if (!url.isEmpty() && !tableSourceProblem(url.toStdString())) QDesktopServices::openUrl(QUrl(url));
}

} // namespace ce::gui

#pragma once
/// File > Browse Shared Tables...: tables other people shared, from the
/// catalog of a public repository (core/table_catalog.hpp does the thinking;
/// this fetches and shows).
///
/// Opening the window asks for one file, the catalog's index, over https
/// from raw.githubusercontent.com; nothing about the user or their games is
/// sent, and the search runs here. Download fetches the chosen table from
/// the same repository, keeps it only when its size and SHA-256 are the
/// ones the catalog lists and it is plain text, and saves it in the tables
/// folder. Nothing is run: a downloaded table is opened like any other, and
/// its scripts ask before they run.
#include "core/table_catalog.hpp"

#include <QByteArray>
#include <QDialog>
#include <QString>
#include <QUrl>

#include <functional>
#include <vector>

class QCheckBox;
class QLabel;
class QLineEdit;
class QNetworkAccessManager;
class QPushButton;
class QTableWidget;

namespace ce::gui {

class TableBrowserDialog : public QDialog {
    Q_OBJECT
public:
    /// `game`: the game that is open (nothing known when none is); `label`:
    /// its name as the window says it.
    TableBrowserDialog(const ce::RunningGame& game, const QString& label, QWidget* parent = nullptr);
    /// A game known by one process name alone.
    explicit TableBrowserDialog(const QString& process, QWidget* parent = nullptr);

    using Done = std::function<void(const QByteArray& body, const QString& error)>;
    using Fetch = std::function<void(const QUrl& url, qint64 most, Done done)>;
    /// Tests give their own fetch and folder, so nothing leaves the machine.
    void setFetch(Fetch fetch) { fetch_ = std::move(fetch); }
    void setFolder(const QString& folder) { folder_ = folder; }
    void setSource(const ce::CatalogSource& source) { source_ = source; }

    /// Fetch the index and list it.
    void refresh();
    /// refresh() when the window opens, except under a test's offscreen
    /// platform without a fetch of its own: tests do not use the network.
    void refreshOnOpen();
    /// Download the selected table; emits tableDownloaded when it was kept.
    void downloadSelected();
    QString status() const;
    int listed() const;

signals:
    /// A table was saved at `path`. `review` is what the review found in it
    /// (empty when clean), for the caller to show before it is opened.
    void tableDownloaded(const QString& path, const QString& review);

private:
    void fetchReal(const QUrl& url, qint64 most, Done done);
    void fetch(const QUrl& url, qint64 most, Done done);
    void fill();
    void setStatus(const QString& text);

    ce::CatalogSource source_;
    ce::TableCatalog catalog_;
    std::vector<ce::CatalogEntry> shown_;
    ce::RunningGame game_;
    QString process_, folder_;
    Fetch fetch_;
    QNetworkAccessManager* network_ = nullptr;
    QLineEdit* search_ = nullptr;
    QCheckBox* onlyGame_ = nullptr;
    QTableWidget* list_ = nullptr;
    QLabel* status_ = nullptr;
    QPushButton* download_ = nullptr;
    bool busy_ = false;
};

} // namespace ce::gui

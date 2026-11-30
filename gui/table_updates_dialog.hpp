#pragma once
// Table > Check for Table Updates...: each table in the tables folder with the
// page it came from, the last check and its result (core/table_updates.hpp).
// Pages are fetched only when the user confirmed them, and nothing is
// downloaded from them: a new table file there is reported, with the page to
// open in the browser.

#include "core/table_updates.hpp"

#include <QDialog>
#include <QObject>
#include <QString>
#include <QStringList>

#include <functional>
#include <map>
#include <string>

class QCheckBox;
class QLabel;
class QNetworkAccessManager;
class QPushButton;
class QTableWidget;

namespace ce::gui {

/// Fetches source pages one after another and records each check.
class TableUpdateChecker : public QObject {
    Q_OBJECT
public:
    TableUpdateChecker(QString statePath, QObject* parent = nullptr);
    /// Check the given tables (file names) that have a source. Finishes with done().
    void check(const QStringList& tables);
    bool busy() const { return !queue_.isEmpty() || running_; }
    std::map<std::string, TableSource>& sources() { return sources_; }
    void save();
    void reload();
    static QString defaultStatePath();
    /// Whether the setting asks for a check when Wolf CE starts (off by default).
    static bool checkAtStart();
    static void setCheckAtStart(bool on);
signals:
    void checked(const QString& table, bool changed);
    void done(int checkedCount, int changedCount);
private:
    void next();
    QString statePath_;
    std::map<std::string, TableSource> sources_;
    QStringList queue_;
    QNetworkAccessManager* network_ = nullptr;
    bool running_ = false;
    int checked_ = 0, changed_ = 0;
};

class TableUpdatesDialog : public QDialog {
    Q_OBJECT
public:
    TableUpdatesDialog(QString tablesFolder, QWidget* parent = nullptr, QString statePath = {});
    TableUpdateChecker* checker() const { return checker_; }
    QTableWidget* table() const { return table_; }
private:
    void fill();
    void refreshRow(int row);
    QString rowTable(int row) const;
    void confirmSelected();
    void checkRows(bool all);
    void openSelected();
    QString tablesFolder_;
    TableUpdateChecker* checker_ = nullptr;
    QTableWidget* table_ = nullptr;
    QLabel* status_ = nullptr;
    QCheckBox* atStart_ = nullptr;
    std::map<QString, QString> suggested_;   // table -> a source suggested from its links
    bool filling_ = false;
};

} // namespace ce::gui

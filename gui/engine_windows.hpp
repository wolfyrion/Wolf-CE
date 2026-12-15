#pragma once
/// Windows over the engine readers that started as CLI and Lua only:
/// - RpgMakerSaveWindow: an RPG Maker MV or MZ save, its values edited in
///   place and saved (core/rpgmaker_save), the original kept as .bak; with a
///   game open, its whole numbers in memory (core/v8_values).
/// - GameMakerDataWindow: a GameMaker data.win's names (core/gamemaker_data)
///   and, with a game open, its numbers in memory (core/gamemaker_values).
/// - RenpyBrowserWindow: a running Python 3 game's modules and variables
///   (analysis/python_reader), Ren'Py's store first.
/// - JavaClassesWindow: a running Java game's classes and their object
///   counts (platform/linux/jvm_attach), and through Wolf CE's helper in the
///   game a class's live objects with their values, edited in place.

#include "analysis/luajit_reader.hpp"
#include "analysis/python_reader.hpp"
#include "core/gamemaker_data.hpp"
#include "core/rpgmaker_save.hpp"
#include "core/v8_values.hpp"

#include <memory>
#include <QMainWindow>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

class QLabel;
class QLineEdit;
class QListWidget;
class QTreeWidget;
class QTreeWidgetItem;

namespace ce {
class ProcessHandle;
}

namespace ce::gui {

/// "Value in the game": a number field, First Scan and Next Scan, and the
/// places found, for an engine's own search (GameMaker numbers, RPG Maker's
/// JavaScript integers). The window supplies the search and the rows.
class ValueSearchPanel : public QWidget {
    Q_OBJECT
public:
    /// The search: a first scan (`next` false) or a next scan of `text`.
    /// The number of places, or -1 with `message` saying why not.
    using Search = std::function<int(const QString& text, bool next, QString* message)>;
    /// The places found now: their address and the value there, as text.
    using Rows = std::function<std::vector<std::pair<quint64, QString>>()>;
    ValueSearchPanel(const QString& emptyHint, Search search, Rows rows, QWidget* parent = nullptr);
    /// Runs the search and shows the places; the count, -1 when refused.
    int search(const QString& text, bool next);
    QTreeWidget* results() const { return results_; }
    /// Whether a first scan found something (Enter then runs a next scan).
    bool hasPlaces() const { return found_ > 0; }

signals:
    /// The outcome of a search, for the window's status line.
    void message(const QString& text);
    /// A place was double-clicked: its index in the rows and its address.
    void placeActivated(int index, quint64 address);

private:
    void showRows();
    Search search_;
    Rows rows_;
    int found_ = 0;
    QLineEdit* valueEdit_;
    QTreeWidget* results_;
};

class RpgMakerSaveWindow : public QMainWindow {
    Q_OBJECT
public:
    /// With `process` (an RPG Maker MV or MZ game), the Value in the game
    /// part searches its whole numbers as JavaScript keeps them (core/v8_values).
    explicit RpgMakerSaveWindow(ce::ProcessHandle* process = nullptr, QWidget* parent = nullptr);
    /// Reads a save; false (and the status says why) when it is not one.
    bool openFile(const QString& path);
    /// Writes the save back to where it came from (a .bak copy first, once).
    bool saveFile();
    bool saveFileAs(const QString& path);
    /// The value at a path, as edited (tests).
    QString valueText(const QString& path) const;
    /// Sets a path's value from its JSON text, as an edit in the list does.
    bool setValue(const QString& path, const QString& jsonText);
    QTreeWidget* tree() const { return tree_; }
    bool modified() const { return modified_; }
    /// The live value search (null without a process).
    ValueSearchPanel* valueSearch() const { return valueSearch_; }
    /// Writes `value` at place `index` of the last search, in its layout.
    bool setPlaceValue(int index, qint64 value);

signals:
    /// A place in the game: add it to the address list as an Int32 at
    /// `address` (`label` says when the game keeps the number doubled).
    void addValueRequested(quint64 address, const QString& label);

private:
    void openDialog();
    void fill();
    void edited(QTreeWidgetItem* item, int column);
    void setStatus(const QString& text, bool error = false);

    ce::ProcessHandle* process_ = nullptr;
    std::vector<ce::V8SmiPlace> places_;
    ValueSearchPanel* valueSearch_ = nullptr;
    std::optional<ce::RpgMakerSave> save_;
    std::optional<ce::RpgMakerNames> names_;   // the game's names beside the save
    QString path_;
    bool modified_ = false, backedUp_ = false, filling_ = false;
    QTreeWidget* tree_;
    QLineEdit* pathEdit_;
    QLineEdit* valueEdit_;
    QLabel* status_;
};

class GameMakerDataWindow : public QMainWindow {
    Q_OBJECT
public:
    /// With `process`, the Values in memory part searches the game's
    /// GameMaker numbers (a first scan, then next scans as the value changes).
    explicit GameMakerDataWindow(ce::ProcessHandle* process = nullptr, QWidget* parent = nullptr);
    bool openFile(const QString& path);
    QTreeWidget* tree() const { return tree_; }
    QTreeWidget* values() const { return valueSearch_ ? valueSearch_->results() : nullptr; }
    /// The value search: a first scan when `next` is false or nothing was
    /// found yet, else only the places found before that now hold `value`.
    /// The number of places found; -1 when the value is not a number.
    int searchValue(const QString& value, bool next);

signals:
    /// A number was double-clicked: add it to the address list as a Double.
    void addValueRequested(quint64 address, const QString& label);

private:
    void openDialog();
    void filter(const QString& text);

    ce::ProcessHandle* process_;
    std::optional<ce::GameMakerData> data_;
    std::vector<uintptr_t> found_;
    QTreeWidget* tree_;
    QLineEdit* filter_;
    ValueSearchPanel* valueSearch_ = nullptr;
    QLabel* status_;
};

class RenpyBrowserWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit RenpyBrowserWindow(ce::ProcessHandle* process, QWidget* parent = nullptr);
    /// Finds the interpreter and lists its modules; false when there is none.
    bool connectToGame();
    void showModule(const QString& name);
    QListWidget* modules() const { return modules_; }
    QTreeWidget* variables() const { return variables_; }

signals:
    /// A float variable for the address list: the address of its double.
    void addFieldRequested(quint64 address, const QString& label);

private:
    ce::ProcessHandle* process_;
    std::optional<ce::PythonRuntime> runtime_;
    std::vector<ce::PythonModule> moduleList_;
    QListWidget* modules_;
    QTreeWidget* variables_;
    QLineEdit* filter_;
    QLabel* status_;
    bool filling_ = false;   // rows being added: their edits are not the user's
};

/// A LuaJIT game's globals and tables (LÖVE, Defold; analysis/luajit_reader):
/// a table at a time, its numbers and booleans edited in place in the
/// Value column, a table opened by double-clicking it.
class LuaBrowserWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit LuaBrowserWindow(ce::ProcessHandle* process, QWidget* parent = nullptr);
    /// Finds the game's LuaJIT state and shows its globals; false when there is none.
    bool connectToGame();
    /// Shows the table at a dotted path ("" for the globals, "player"); false when there is none.
    bool showTable(const QString& path);
    /// Changes a number or boolean of the shown table; false (the status says why) when it cannot.
    bool setValue(const QString& name, const QString& value);
    QString path() const { return path_; }
    QTreeWidget* variables() const { return variables_; }

signals:
    /// A number for the address list: the address of its double.
    void addFieldRequested(quint64 address, const QString& label);

private:
    ce::ProcessHandle* process_;
    std::optional<ce::LuaJitState> state_;
    QString path_;
    QLineEdit* pathEdit_;
    QTreeWidget* variables_;
    QLineEdit* filter_;
    QLabel* status_;
    bool filling_ = false;
};

/// An RE Engine game's classes and what an object of each holds
/// (analysis/re_engine: the type database, format version 71), read from the
/// running game's memory or from a game's program file, so the game need
/// not run. Expanding a class lists its object fields by offset, the
/// inherited ones with their class, then its static fields.
class ReEngineClassesWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit ReEngineClassesWindow(ce::ProcessHandle* process, QWidget* parent = nullptr);
    ~ReEngineClassesWindow() override;
    /// Reads the database from the game's memory; false (the status says why) when there is none.
    bool readFromGame();
    /// Reads it from a program file (StreetFighter6.exe).
    bool readFromFile(const QString& path);
    /// Shows the classes whose name contains `text` (an exact name first), at most 300.
    void filter(const QString& text);
    QTreeWidget* classes() const { return classes_; }
    QString statusText() const;

private:
    void expand(QTreeWidgetItem* item);
    void loaded(const QString& from);
    struct Database;
    std::unique_ptr<Database> db_;
    ce::ProcessHandle* process_;
    QTreeWidget* classes_;
    QLineEdit* filter_;
    QLabel* status_;
};

/// A running Java game's classes with how many objects of each it holds
/// (platform/linux/jvm_attach: the JVM's own class histogram), filtered by
/// name: where to look for the player's class.
class JavaClassesWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit JavaClassesWindow(ce::ProcessHandle* process, QWidget* parent = nullptr);
    /// Asks the JVM again; false (the status says why) when it cannot.
    bool refresh();
    QTreeWidget* classes() const { return classes_; }
    /// The live objects of a class and their fields' values, through Wolf
    /// CE's helper in the game (without asking: tests, and after the user's
    /// Yes). False when the helper cannot answer.
    bool showObjects(const QString& className);
    QTreeWidget* objects() const { return objects_; }
    /// Shows only the classes most likely to hold the player's values, best
    /// first (analysis/unity_player, by name); the number shown.
    int findPlayer();
    /// Sets a field of object `tag` (0: a static field) to `value`, through
    /// the helper; the objects are read again after it.
    bool setField(const QString& className, long long tag, const QString& field, const QString& value);
    /// The table script that keeps `field` of every live object of the
    /// class (or the static field) at `value` while it is enabled.
    static QString freezeScript(const QString& className, bool isStatic, const QString& field, const QString& value);

signals:
    /// "Add to table, frozen": a script entry for the address list.
    void addScriptRequested(const QString& name, const QString& script);

private:
    void filter(const QString& text);
    void edited(QTreeWidgetItem* item, int column);
    void objectMenu(const QPoint& at);
    ce::ProcessHandle* process_;
    QTreeWidget* classes_;
    QTreeWidget* objects_;
    QLineEdit* filter_;
    QLabel* status_;
    QString shownClass_;
    bool helperAllowed_ = false, filling_ = false;
};

} // namespace ce::gui

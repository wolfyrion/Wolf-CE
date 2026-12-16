#pragma once
/// C++ class browser: the classes of a game's program by name, from the
/// type information (RTTI) the program keeps, and the live objects of a
/// class. For games whose engine has no reflection system (FromSoftware's
/// games, REDengine 3, Creation Engine, id Tech, Decima). Everything is read
/// from the game's memory; nothing runs in the game.

#include "analysis/redscripts.hpp"
#include "analysis/decima_types.hpp"
#include "analysis/idtech_types.hpp"
#include "analysis/rtti.hpp"
#include "platform/process_api.hpp"

#include <QHash>
#include <QMainWindow>
#include <QSet>
#include <QString>

#include <memory>
#include <vector>

class QLabel;
class QLineEdit;
class QPoint;
class QTreeWidget;
class QTreeWidgetItem;

namespace ce::gui {

class CppClassBrowserWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit CppClassBrowserWindow(ce::ProcessHandle* proc, QWidget* parent = nullptr);

    /// Read the classes of the game's program. True when it has any; the
    /// status line says what happened.
    bool readClasses();
    /// Show the classes whose name contains `text` (shortest names first),
    /// at most 500; without a text the first 500 by name.
    void filter(const QString& text);
    /// Fill a class item with its live objects (at most 200).
    void expandClass(QTreeWidgetItem* item);
    /// Look for a number the player sees (as an integer and as a float) in
    /// the class's live objects and the objects they point to; the places
    /// are listed under the class. Returns how many were found. A second
    /// search on the same class keeps only the places the search before
    /// found too (the value changed in the game, the place is the same);
    /// when none of them holds the new number, all places are shown again.
    int findValue(QTreeWidgetItem* classItem, const QString& number);

    /// Show the classes of a REDengine 4 script file (Cyberpunk 2077's
    /// r6/cache/final.redscripts) instead: names, base classes and fields
    /// with their types, no addresses. readClasses() does this by itself
    /// when the program has no class names and the game's folder has the
    /// file. False with the reason in the status line.
    bool readScriptClasses(const QString& file);

    QTreeWidget* tree() const { return tree_; }
    size_t classCount() const { return scripts_ ? scripts_->classes.size() : classes_.size(); }
    bool showsScriptClasses() const { return scripts_ != nullptr; }
    QString statusText() const;

signals:
    /// An object was double-clicked: show its memory.
    void objectActivated(quint64 address);
    /// "Dissect structure": open the Structure Dissector on an object.
    void dissectRequested(quint64 address);
    /// "Add to the address list": the object's address, labelled by its class.
    void addAddressRequested(quint64 address, const QString& label);
    /// "Add the game's pointer to it": `expression` is "game.exe+3D5DF38",
    /// the place in the program that holds the object's address.
    void addPointerRequested(const QString& expression, const QString& label);
    /// A pointer scan for an object the program does not point to directly.
    void pointerScanRequested(quint64 address);
    /// A place found by findValue was chosen: `expression` is its path
    /// ("[game.exe+20B7728]+E8") or its address, `valueType` a ce::ValueType.
    void addValueRequested(const QString& expression, int valueType, const QString& label);

private:
    void showContextMenu(const QPoint& position);
    void filterScriptClasses(const QString& text);
    void expandScriptClass(QTreeWidgetItem* item);

    ce::ProcessHandle* proc_;
    std::vector<ce::RttiClass> classes_;
    /// Set while the window shows a script file's classes.
    std::shared_ptr<const ce::RedscriptBundle> scripts_;
    /// A Decima game's type records, read from its program file: the
    /// fields of a class with their offsets.
    std::shared_ptr<const ce::DecimaTypes> decima_;
    /// The same for an id Tech 8 game's type information.
    std::shared_ptr<const ce::IdTechTypes> idtech_;
    void addEngineFields(QTreeWidgetItem* item, uintptr_t firstObject);
    /// The places the last value search found, by the class's vtable.
    QHash<quint64, QSet<quint64>> lastValuePlaces_;
    QHash<quint64, QString> lastValueText_;   // the number of the last value search, by class
    QTreeWidget* tree_;
    QLineEdit* search_;
    QLabel* status_;
};

} // namespace ce::gui

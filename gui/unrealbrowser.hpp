#pragma once
/// Unreal Engine browser: find an Unreal game's GNames and GObjects, search
/// its classes by name, show a class's properties (offset, type, what an
/// object or struct property holds) and its live objects, and send a property
/// to the address list. A class can get a table script that registers its
/// live object as a symbol ("player"), so the entries it adds
/// ("player.Health") keep working after the game restarts.

#include "analysis/unreal_finder.hpp"
#include "core/types.hpp"
#include "platform/process_api.hpp"

#include <QMainWindow>
#include <QString>

#include <optional>

class QLabel;
class QLineEdit;
class QTreeWidget;
class QTreeWidgetItem;
class QPoint;

namespace ce::gui {

class UnrealBrowserWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit UnrealBrowserWindow(ce::ProcessHandle* proc, QWidget* parent = nullptr);

    /// Find GNames and GObjects in the game module's code and data. When
    /// they are not there and `offerAllMemory` is set (the toolbar button),
    /// the user is asked whether to search all of the game's writable
    /// memory, which is slow and crashed one Proton game; it can be
    /// cancelled. True when found; the status line says what happened.
    bool connectToGame(bool offerAllMemory = false);
    /// Answers the all-memory question without a dialog (tests).
    void setAllMemoryAnswerForTest(int answer) { allMemoryAnswerForTest_ = answer; }
    /// Use these tables instead of searching (tests, or the user's own).
    void setGlobals(const ce::UnrealGlobals& globals);
    /// List the classes whose name contains `text`, the game's own first.
    void searchClasses(const QString& text);
    /// The local player's character, through its PlayerController: shown as
    /// its class with that object chosen, ready to add properties from.
    bool findPlayer();
    /// Fill a class item's properties and live objects.
    void expandClass(QTreeWidgetItem* classItem);
    /// A struct property's fields, under it.
    void expandStruct(QTreeWidgetItem* item);

    QTreeWidget* tree() const { return tree_; }
    QString statusText() const;

signals:
    /// A property was chosen for the address list. `expression` is the
    /// address ("player.Health", or "0x1234+0x2a0"), or empty when no live
    /// object or symbol is known (the main window then asks for a base).
    void addPropertyRequested(const QString& expression, quint32 offset, int valueType, const QString& label);
    /// "Register as symbol...": a table script that runs unrealRegister.
    void addScriptRequested(const QString& name, const QString& script);
    /// A live object was double-clicked.
    void objectActivated(quint64 address);

private:
    std::optional<ce::UnrealGlobals> searchAllMemory();
    void showContextMenu(const QPoint& position);
    void registerSymbol(QTreeWidgetItem* classItem);
    void addProperties(QTreeWidgetItem* parent, const ce::UnrealReader& reader, uintptr_t structAddress, quint32 base,
                       const QString& top, const QString& labelPrefix, int depth);

    ce::ProcessHandle* proc_;
    std::optional<ce::UnrealGlobals> globals_;
    QTreeWidget* tree_;
    QLineEdit* search_;
    QLabel* status_;
    int allMemoryAnswerForTest_ = -1;   // -1: ask; 0: no; 1: yes
};

/// The address list type for an Unreal property type and size.
ce::ValueType unrealTypeToValueType(const QString& type, int size);

} // namespace ce::gui

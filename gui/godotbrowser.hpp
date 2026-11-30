#pragma once
/// Godot browser (Godot 3 and 4 games): the game's nodes with their classes, each
/// node's GDScript variables with their values and addresses, and a
/// variable sent to the address list. A node can get a table script that
/// registers it as a symbol ("player"), so the entries it adds
/// ("player.health") keep working after the game restarts. Everything is
/// read from the game's memory; nothing runs in the game.

#include "analysis/godot_reader.hpp"
#include "platform/process_api.hpp"

#include <QMainWindow>
#include <QString>

#include <optional>
#include <vector>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPoint;
class QTreeWidget;
class QTreeWidgetItem;

namespace ce::gui {

class GodotBrowserWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit GodotBrowserWindow(ce::ProcessHandle* proc, QWidget* parent = nullptr);

    /// Find ObjectDB and read the objects. True when it is a Godot 3 or 4 game;
    /// the status line says what happened.
    bool connectToGame();
    /// Show the nodes (or, with "all objects", every object) whose class or
    /// name contains `text`, at most 500.
    void filter(const QString& text);
    /// Fill a node item's script variables.
    void expandObject(QTreeWidgetItem* item);

    QTreeWidget* tree() const { return tree_; }

signals:
    /// A variable was chosen for the address list: `expression` is
    /// "player.health" when the node has a symbol, else the address.
    void addFieldRequested(const QString& expression, int valueType, const QString& label);
    /// "Register as symbol...": a table script that runs godotRegister.
    void addScriptRequested(const QString& name, const QString& script);
    /// An object was double-clicked.
    void objectActivated(quint64 address);

private:
    void showContextMenu(const QPoint& position);
    void registerSymbol(QTreeWidgetItem* item);

    ce::ProcessHandle* proc_;
    std::optional<ce::GodotObjectDb> db_;
    ce::GodotLayout layout_;
    std::vector<ce::GodotObject> objects_;
    QTreeWidget* tree_;
    QLineEdit* search_;
    QCheckBox* all_;
    QLabel* status_;
};

} // namespace ce::gui

#pragma once
/// Unity browser: search the game's classes by name, show a class's fields
/// (offset, type, which class declares it, base classes included) and its
/// live objects, and send a field to the address list. A class can get a
/// table script that registers its live object as a symbol ("player"), so
/// the entries it adds ("player.health") keep working after the game
/// restarts.
///
/// IL2CPP games: the fields come from the game's files, the objects from its
/// memory; nothing runs in the game. Mono games (native or under Proton):
/// the class names come from Mono's metadata tables and the fields from Mono
/// itself, through the same helper in the game that tables' mono_* functions
/// use, so the user is asked first; static fields then have addresses. An
/// IL2CPP game whose files cannot be read (an encrypted global-metadata.dat)
/// is read the same way from its IL2CPP runtime, after asking. A .NET
/// (CoreCLR) game, such as Stardew Valley, is read through its runtime's own
/// library in wolfce-dotnet-helper (analysis/coreclr_dac.hpp).

#include "core/types.hpp"
#include "platform/process_api.hpp"

#include <QMainWindow>
#include <QString>

#include <memory>
#include <vector>

class QLabel;
class QLineEdit;
class QTreeWidget;
class QTreeWidgetItem;
class QPoint;

namespace ce {
class Il2CppBridge;
class CoreClrDac;
namespace os { class WineMono; }
}

namespace ce::gui {

class UnityBrowserWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit UnityBrowserWindow(ce::ProcessHandle* proc, QWidget* parent = nullptr);
    ~UnityBrowserWindow() override;

    /// Read the game's IL2CPP class layout, or for a Mono game (after asking)
    /// its Mono classes. True when one of them worked; the status line says
    /// what happened.
    bool connectToGame();
    /// The Mono part alone, without asking (tests, and after the user's Yes).
    bool connectToMono();
    /// An IL2CPP game's classes and fields from its runtime, through the
    /// helper in the game, when its files cannot be read (without asking).
    bool connectToIl2CppRuntime();
    /// A .NET (CoreCLR) game, such as Stardew Valley: its classes through
    /// the runtime's own library in wolfce-dotnet-helper (nothing runs in
    /// the game, so nothing is asked). connectToGame does this for them.
    bool connectToDotNet();
    /// List the classes whose full name contains `text`, at most 200.
    void searchClasses(const QString& text);
    /// List the classes most likely to hold the player's values (by name,
    /// analysis/unity_player), best first, and open the first one.
    void findPlayer();
    /// Fill a class item's fields and live objects.
    void expandClass(QTreeWidgetItem* classItem);

    QTreeWidget* tree() const { return tree_; }

signals:
    /// A field was chosen for the address list. `expression` is the address
    /// ("player.health", or "0x1234+0x2c"), or empty when no live object or
    /// symbol is known (the main window then asks for a base).
    void addFieldRequested(const QString& expression, quint32 offset, int valueType, const QString& label);
    /// "Register as symbol...": a table script that runs unityRegister.
    void addScriptRequested(const QString& name, const QString& script);
    /// A live object was double-clicked.
    void objectActivated(quint64 address);

private:
    void showContextMenu(const QPoint& position);
    void registerSymbol(QTreeWidgetItem* classItem);

    ce::ProcessHandle* proc_;
    std::shared_ptr<ce::Il2CppBridge> il2cpp_;
    std::shared_ptr<ce::os::WineMono> mono_;
    std::unique_ptr<ce::CoreClrDac> dac_;
    bool rowsMode() const { return mono_ || dac_; }   // classes listed in monoClasses_
    void expandDotNetClass(QTreeWidgetItem* classItem);
    struct MonoClassRow { quint64 image = 0; quint32 row = 0; QString ns, name, imageName; bool nested = false; };
    std::vector<MonoClassRow> monoClasses_;
    void expandMonoClass(QTreeWidgetItem* classItem);
    bool connectToRuntime(bool il2cpp);
    void searchMonoClasses(const QString& wanted);
    void showFound(const QString& wanted, int shown, int total);
    QTreeWidgetItem* addMonoClassItem(const MonoClassRow& row);
    QTreeWidgetItem* addIl2CppClassItem(size_t index);
    QTreeWidget* tree_;
    QLineEdit* search_;
    QLabel* status_;
};

} // namespace ce::gui

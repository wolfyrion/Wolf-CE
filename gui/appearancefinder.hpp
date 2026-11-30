#pragma once
/// Appearance Finder (Game Engines menu): the live fields that hold how a
/// character looks (hair, skin, eyes, face, body, outfit, colours) in a
/// Unity IL2CPP or Unreal Engine 4/5 game, found by name
/// (analysis/appearance), each editable in place and ready for the table.
/// The window only gathers input; the search, reads and writes are cecore's.

#include "analysis/appearance.hpp"
#include "analysis/look_changes.hpp"
#include "core/game_profile.hpp"
#include "analysis/godot_reader.hpp"
#include "analysis/luajit_reader.hpp"
#include "analysis/python_reader.hpp"
#include "platform/process_api.hpp"

#include <QMainWindow>

#include <memory>
#include <optional>
#include <vector>

class QComboBox;
class QLabel;
class QTableWidget;
class QTableWidgetItem;

namespace ce {
class Il2CppBridge;
class CoreClrDac;
namespace os { class WineMono; }
class UnrealReader;
}

namespace ce::gui {

class AppearanceFinderWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit AppearanceFinderWindow(ce::ProcessHandle* proc, QWidget* parent = nullptr);
    ~AppearanceFinderWindow() override;

    /// Find the game's engine (once) and search it. False when the game is
    /// not one the finder reads, or nothing was found; the status line says why.
    bool find();
    /// Search `source` instead of the game's engine (tests, other engines).
    bool findIn(ce::LookSource& source);
    /// Read every listed value again.
    void refresh();
    /// Writes `text` to the field in `row`, as an edit of its Value cell does.
    bool setValue(int row, const QString& text);

    /// Spot What Changed: one step of analysis/look_changes.
    enum class ChangeStep { Start, Nothing, Changed, Back };
    bool changeStep(ChangeStep step);
    bool setChangeValue(int row, const QString& text);
    QTableWidget* changeTable() const { return changeTable_; }
    QString changeStatusText() const;

    /// The game's profile: its anti-cheat warning and where to change the
    /// look are shown on top, and its looks are searched first.
    void setProfile(const ce::GameProfile& profile);
    const std::optional<ce::GameProfile>& profile() const { return profile_; }
    /// Where Save to Profile writes (defaultProfilesFolder() unless set).
    void setProfilesFolder(const QString& folder) { profilesFolder_ = folder; }
    /// Adds the selected fields (or every listed one) to the game's profile
    /// in the profiles folder, making one for this game when there is none.
    /// The file's path, or empty on failure (the status line says why).
    QString saveToProfile(bool selectedOnly = true);
    QString bannerText() const;
    /// The answer to "start the helper in the game?" without asking: 1 yes,
    /// 0 no, -1 ask (tests).
    void setHelperAnswerForTest(int answer) { helperAnswer_ = answer; }

    QTableWidget* table() const { return table_; }
    QString statusText() const;
    const std::vector<ce::LookField>& fields() const { return fields_; }

signals:
    /// One address list record: a number, or one component of a colour or vector.
    void addRecordRequested(quint64 address, int valueType, const QString& description);

private:
    std::unique_ptr<ce::LookSource> gameSource(QString& error);
    bool askForHelper(bool il2cpp);
    void showFields(const QString& engine);
    void applyFilter();
    void addSelected();
    QWidget* buildChangesPage();
    void showChanges();
    void addSelectedChanges();

    ce::ProcessHandle* proc_;
    std::shared_ptr<ce::Il2CppBridge> il2cpp_;
    std::unique_ptr<ce::UnrealReader> unreal_;
    std::shared_ptr<ce::os::WineMono> mono_;
    std::unique_ptr<ce::CoreClrDac> dac_;
    std::optional<ce::GodotObjectDb> godotDb_;
    std::optional<ce::PythonRuntime> python_;
    std::optional<ce::LuaJitState> luajit_;
    ce::GodotLayout godotLayout_;
    int helperAnswer_ = -1;
    std::vector<ce::LookField> fields_;
    QTableWidget* table_;
    QComboBox* part_;
    QLabel* status_;
    std::unique_ptr<ce::LookChangeFinder> changes_;
    std::vector<ce::LookChange> changeList_;
    QTableWidget* changeTable_ = nullptr;
    QLabel* changeStatus_ = nullptr;
    std::optional<ce::GameProfile> profile_;
    QString profilesFolder_;
    QLabel* banner_ = nullptr;
    bool filling_ = false;
};

} // namespace ce::gui

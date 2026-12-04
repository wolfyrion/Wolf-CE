#pragma once
#include <tuple>
#include <map>
#include <set>

#include "platform/linux/linux_process.hpp"
#include "platform/gdb_process.hpp"
#include "platform/linux/ptrace_wrapper.hpp"
#include "platform/linux/ceserver_client.hpp"
#include "platform/linux/ceserver_process.hpp"
#include "platform/linux/process_watcher.hpp"
#include "scanner/memory_scanner.hpp"
#include "scanner/snapshot.hpp"
#include "core/autoasm.hpp"
#include "core/value_codec.hpp"
#include "core/value_transform.hpp"
#include "core/address_list.hpp"
#include "core/ct_file.hpp"
#include "scripting/lua_engine.hpp"
#include "symbols/elf_symbols.hpp"
#include "debug/breakpoint_manager.hpp"
#include "debug/code_finder.hpp"

#include <QMainWindow>
#include <QPointer>
#include "gui/changedaddresses.hpp"
#include "gui/codefilter.hpp"
#include <QTableView>
#include <QLineEdit>
#include <QComboBox>
#include <QPushButton>
#include <QLabel>
#include <QCheckBox>
#include <QMessageBox>
#include <QSplitter>
#include <QGroupBox>
#include <QProgressBar>
#include <QSlider>
#include <QShortcut>
#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QPersistentModelIndex>
#include <functional>
#include "gui/globalhotkeys.hpp"
#include "gui/foundlistprefs.hpp"
#include <unordered_map>
#include <vector>
#include <cstdint>
#include <optional>

class QDockWidget;
class QSystemTrayIcon;
class QProcessEnvironment;
class QMenu;
class QVBoxLayout;
class QBoxLayout;
class QLineEdit;
class QComboBox;
class QAbstractButton;
class QGridLayout;
class QToolButton;
class QStackedWidget;
class QToolBar;
class QMenu;
namespace ce { class ExpressionParser; struct WceExtras; struct WcePreset; struct TableRepair; struct GameProfile; }

namespace ce::gui {

class ScanResultsModel;
class AddressListModel;
class OverlayWindow;
class MemoryBrowser;
class AdvancedOptionsWindow;
class DebuggerWindow;
class StructureDissector;
class AgentPanel;
class ChangeAddressDialog;
class ScriptEditor;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    /// SIGTERM, SIGINT or SIGHUP (logout, shutdown, kill): quit as File >
    /// Quit does, so settings are written and cheats are switched off.
    void quitFromSignal();
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;
    void loadTableFromPath(const QString& path);  // load .ct/.json without a dialog
    bool saveTableToPath(const QString& path);   // same save path used by File > Save
    /// File > Convert to Wolf CE Table (.wce)...: writes the open .CT as a .wce
    /// beside it (presets and favorites inside) and makes that the open table.
    bool convertTableToWce(QString* written = nullptr, QString* why = nullptr);
    static QString wceConversionExplanation();
    /// Push `path` to the front of the persisted recent-tables list and rebuild
    /// the File > Load Recent submenu.
    void addRecentTable(const QString& path);
    void rebuildRecentMenu();
    /// Open the Memory Viewer, optionally at `addr` (0 = default / selected result).
    /// Returns the window, or null if no process is attached.
    MemoryBrowser* openMemoryView(uintptr_t addr = 0);

    /// Open the Settings dialog (non-modal) and return it. Used by the Edit menu
    /// and the `--settings` launch flag.
    QDialog* openSettingsDialog(const QString& page = QString());

    /// Show the AI Assistant dock (created on first use) and return its panel.
    AgentPanel* showAgentPanel();
    /// View > Value Graph: graph an address list entry's value live.
    void showValueGraph(int entryId);
    /// Named window layouts (docks, geometry, panel sizes) under View > Workspaces.
    /// The command bar (Ctrl+K): every menu action by its menu path.
    void showCommandPalette();
    QList<QPair<QString, QAction*>> commandList() const;
    /// Tools > Lua Engine, docked at the bottom beside the Value Graph.
    void showLuaDock();
    /// The page-based window: "start", "game", "hunt", "pointers", "inspect",
    /// "lua" or "classic" (the original layout).
    void showPage(const QString& id);
    QString currentPageId() const;
    /// Hunt a value: a first scan for the typed value (or an unknown one), then
    /// next scans by how it changed (Classic scan type indices).
    /// Starts a hunt for the typed value, or for every value (`unknown`, a bar).
    void huntFirst(bool unknown = false);
    void huntNext(int scanType);
    void pinValue(int entryId) { pinned_.insert(entryId); updatePinned(); }
    /// Automation: the tables folder, importing a table into it, trusting a
    /// table (its scripts may run and its cheats come back by themselves), the
    /// tray, starting at login, and starting a game as Wolf CE's child.
    static QString tablesFolder();
    static QString importTable(const QString& source);
    bool tableTrusted(const QString& path) const;
    void setTableTrusted(const QString& path, bool trusted);
    void restoreCheats();
    /// Favorite cheats of a table (record IDs): they turn on when the game
    /// starts; choosing them counts as trusting the table.
    QStringList favoriteCheats(const QString& path) const;
    void setFavoriteCheat(const QString& path, int id, bool on);
    /// A table in the tables folder or the recent list that names this
    /// process as its target ("bb-probe.exe"), or empty.
    static QString tableNamingProcess(const QString& processName);
    static QStringList withoutDuplicateTables(const QStringList& paths);
    /// When a table was last opened (seconds since the epoch), 0 if never.
    static qint64 tableLastUsed(const QString& path);
    static void noteTableUsed(const QString& path);
    void notify(const QString& title, const QString& text);
    /// Gamepad control (Settings > Gamepad): a combination from a controller.
    /// Back + A, B, X, Y, Up, Right, Down, Left, LB or RB toggles cheat 1 to 10
    /// (the table's favorites, else its first cheats); Back+Start turns them
    /// off. Without Back, and with Wolf CE in front, buttons move around it.
    void handleGamepadCombo(const QString& combo);
    void toggleOverlayHidden();
    /// The records Back + button toggles, in slot order (record ids).
    std::vector<int> gamepadCheatIds() const;
    void applyGamepadSettings();
    /// The in-game overlay (Settings > Display): the text file the Vulkan layer
    /// draws, kept current while it is on, and the layer added to games Wolf
    /// CE starts.
    static bool inGameOverlayEnabled();
    static void setInGameOverlayEnabled(bool on);
    static QString overlayLayerLibrary();
    static QString overlayLayerLibrary32();
    void applyOverlaySettings();
    void updateGameOverlay();
    // What both overlays show now: the game, the cheats on, pinned values,
    // hotkeys of cheats that are off and the last change.
    QString overlayTextNow() const;
    // The window drawn over the game (any game, no special start); closed
    // when the Vulkan layer is in the attached game and draws the same.
    void showWindowOverlay(bool on);
    bool overlayLayerInGame() const;
    void showOverlayMessage(const QString& message);
    void addOverlayEnvironment(QProcessEnvironment& env) const;
    class GamepadControl* gamepadControl() const { return gamepad_; }
    void askForMemoryAccess();
    void allowMemoryAccess();   // Process > Allow memory access...
    /// Loads a shared library into the open process (dlopen on one of its
    /// threads, as Lua injectLibrary does). False with `error` saying why.
    bool injectLibraryFile(const QString& path, QString* error = nullptr);
    /// Runs the game's function at `address` (no arguments): on one of its
    /// own threads that runs user code (a native program, static ones too),
    /// or on a new thread through a ceserver's createThread. `outcome` says
    /// what came back, or why it could not run. Memory Viewer > Tools > Call
    /// Function Here... asks first, then calls this.
    bool callFunctionAt(uintptr_t address, QString* outcome = nullptr);
    void injectLibraryDialog();   // Process > Inject Library...
    void setTrayEnabled(bool on);
    bool startsAtLogin() const;
    void setStartAtLogin(bool on);
    /// Start a game as Wolf CE's child. Without `onEnded` Wolf CE closes with
    /// the game (Steam waits for the launch command). With it (a launch handed
    /// over by a second start), `onEnded` runs when the game ends and Wolf CE stays.
    void launchGame(const QStringList& command, std::function<void()> onEnded = {});
    /// A second start of Wolf CE handed over to this one (gui/single_instance):
    /// its arguments. Brings the window forward (not for --tray), opens a table
    /// file, attaches with --pid, or starts the game of --launch; `onGameEnded`
    /// then runs when that game ends.
    void handleSecondStart(const QStringList& args, std::function<void()> onGameEnded);
    /// .wce tables: their favorites and source page applied to the table at
    /// `path`, and gathered for saving one.
    /// Records (with everything under them) whose scripts or address need a
    /// program the attached game does not have: cheats for another game or
    /// version in the same table (Remnant 2's in Remnant 1). `missing` gets
    /// those programs. Empty without a game.
    std::set<int> cheatsForOtherGames(QStringList* missing = nullptr) const;
    /// The table checked against the running game version (core/game_build):
    /// in the background when this build was not checked yet (or `force`),
    /// otherwise the kept result. The Game page shows it.
    void checkTableForGameBuild(bool force = false);
    /// A repaired copy of the table for the running game version (core/table_repair.hpp), after review.
    void repairTableForGame();
    void showTableRepair(const ce::TableRepair& repair);
    QString repairedCopySuffix();
    /// An update-proof copy of the table (core/update_proof.hpp), after review.
    void makeUpdateProofCopy();
    void rememberBaseSignaturesCopy();
    /// The review dialog of a changed copy of the table, and saving it under another name.
    // A record hotkey's ActivateSound/DeactivateSound when it switched the record (core/sound).
    void playHotkeySound(const ce::CheatHotkey& hotkey, bool nowActive);
    void reviewTableCopy(const QString& title, const ce::CheatTable& copy, bool changed, const std::string& reportText,
                         const QString& noteText, const QString& saveText, const QString& nameSuffix,
                         const ce::CheatTable* withEarlier = nullptr, const QString& earlierText = {});
    void applyScriptVersions(const QList<std::tuple<int, QString, QString, QString>>& taken, const std::string& sections);
    void offerTableRepair(int repairable, int broken);
    QPointer<QMessageBox> repairOffer_;
    /// A copy of the table to give to others (core/table_share.hpp), after review.
    void onShareTable();
    void onBrowseSharedTables();
    void onConvertToWce();
    /// The picked cheats as a trainer: a .wce for Wolf CE (core/trainer_export.hpp)
    /// or a program built on the official runner (core/trainer_pack.hpp), signed if asked.
    void onExportTrainer();
    /// What a trainer file is and does, before it is used.
    void onCheckTrainer();
    QString checkTrainerReport(const QString& path);
    /// A .wce made as a trainer (it opens in trainer mode).
    static bool isTrainerFile(const QString& path);
    /// Trainer mode (`wolfce --trainer file.wce`): only the Game page with the
    /// trainer's cheats, attached to its game whenever that runs.
    void startTrainer(const QString& path);
    void leaveTrainerMode();
    bool inTrainerMode() const { return trainer_.active; }
    /// Cheat presets of a table (gui/mainwindow_presets.cpp): named sets of
    /// cheats to have on and values to hold.
    std::vector<ce::WcePreset> tablePresets(const QString& path) const;
    void setTablePresets(const QString& path, const std::vector<ce::WcePreset>& presets);
    bool saveCurrentAsPreset(const QString& name);
    bool deletePreset(const QString& name);
    bool applyPreset(const QString& name);
    bool applyNextPreset(int step);   // the next (1) or previous (-1) preset
    QString lastPreset_;
    struct BuildCheck {
        QString table, program, buildId, checkedAt;
        QString label, before;     // "version 2.7.2.0, built 2024-06-20" of this build and of the one checked last
        int patterns = 0;          // patterns checked (not another game's)
        QStringList broken;        // cheats whose code was not found
        QStringList wrongRestore;  // cheats that would write back other bytes when switched off
        bool running = false, updated = false;
        int repairable = -1;       // of the broken cheats, how many Repair a Copy would fix; -1: not known
    };
    struct TrainerMode {
        bool active = false;
        QString title, path;
        QStringList programs;
        QString signer;   // who signed it, as shown on the Game page
        bool warn = false;   // not signed, or signed with a new key for a known name
    };
    TrainerMode trainer_;
    void watchForTrainerGame();
    BuildCheck buildCheck_;
    const BuildCheck& buildCheckForTest() const { return buildCheck_; }
    ce::CheatTable tableForTest() const { return buildCheatTable(); }
    void offerTableRepairForTest(int repairable, int broken) { offerTableRepair(repairable, broken); }
    bool showOtherGameCheats_ = false;   // the Game page shows them anyway
    /// Pointer records whose path does not resolve now (their value reads
    /// "??"), leaving out cheats for another game: after a game update their
    /// paths may need finding again; some only resolve once a script is on.
    QStringList unresolvedPointerRecords() const;
    void applyWceExtras(const QString& path, const ce::WceExtras& extras);
    ce::WceExtras wceExtrasFor(const QString& path) const;
    QString currentTablePathForTest() const { return currentTablePath_; }
    QString tableForGameForTest(const QString& key, const QString& name) { return tableForGame(key, name); }
    void moveCheatKeysToSchemeForTest() { moveCheatKeysToScheme(); }
    void saveActiveCheatsForTest() { saveActiveCheats(); }
    void refreshStartPageForTest() { refreshStartPage(); }
    /// The attached game's name for a table search (Steam title, else the
    /// table's or the program's name), and the menu of searches for it.
    QString tableSearchGameName() const;
    void showTableSearchMenu(QWidget* anchor);
    void rebuildGamePageForTest() { rebuildGamePage(); }
    /// Steam Deck view: the Game page's cheats as big tiles in two columns,
    /// for a gamepad and a small screen. On by itself under Steam's Game Mode
    /// (SteamDeck=1, or gamescope); View > Steam Deck View turns it on or off.
    bool deckView() const;
    void setDeckView(bool on);
    void openTablePickerForTest() { openTablePicker(); }
    void saveWorkspace(const QString& name);
    bool loadWorkspace(const QString& name);
    QStringList workspaceNames() const;
    class ValueGraph* valueGraphForTest() const { return valueGraph_; }
    /// Append table entries (the assistant's results) to the address list.
    void addTableEntries(const std::vector<ce::CheatEntry>& entries);

    /// Dev/screenshot hook: trigger the first menu action whose text contains
    /// `name` (reusing its normal open code) and return the window it spawned, so
    /// `--panel <name>` can open any panel for a screenshot. Null if none matched.
    QWidget* openPanelByName(const QString& name);
    /// Attach to a running process by pid (no dialog). `name` is display-only.
    /// Used by the process picker and by `--pid <N>` on the command line.
    void attachToPid(pid_t pid, const QString& name);
    void autoAttach(pid_t pid, const QString& name, quint64 watch);   // "Wait for process" hit
    // Ends a pending "Wait for process": hits it already queued are dropped.
    void stopProcessWatch();
    quint64 processWatch_ = 0;   // the current watch; a hit from an older one is stale
    ce::LuaEngine& luaEngineForTest() { return luaEngine_; }
    pid_t currentPidForTest() const { return currentPid_; }
    bool loadTableForTest(const ce::CheatTable& table) { return loadCheatTableModel(table); }
    /// Table > Check Table Compatibility: the report for a table file, and its window.
    QString tableCheckReport(const QString& path);
    int lastTableCheckProblems() const { return lastTableCheckProblems_; }
    void showTableCheckReport(const QString& text, const QString& title = QString());
    // Table > Make a Proton Copy...: checks the loaded table's aobscan patterns
    // in the game and writes "<Name> (Proton).CT" with the Proton forms.
    void makeProtonCopy();
    void resetGuestScanSetup();   // undo a GDB guest's scan range and type
    bool guestScanSetup_ = false;
    bool attachToGdb(std::unique_ptr<ce::GdbProcessHandle> process,const QString& endpoint);
    /// Open `pid` on a ceserver at host:port (the Connect to Wolf CE Server dialog's
    /// work). On failure, `error` receives the message for the user.
    bool attachToCeserver(const QString& host, uint16_t port, pid_t pid, QString* error = nullptr);
    struct CeserverConnection {
        std::unique_ptr<ce::os::CEServerClient> client;
        std::unique_ptr<ce::os::RemoteProcessHandle> handle;
        QString version, error;
    };
    static CeserverConnection connectCeserver(const QString& host, uint16_t port, pid_t pid);
    bool adoptCeserver(CeserverConnection connection, const QString& host, uint16_t port, pid_t pid, QString* error);

    /// Test hook: drive "find what writes" from the command line (`--find-writes`)
    /// so the exact GUI code path can be exercised headlessly against a repro
    /// (suppresses the Wine confirmation dialog, which would block offscreen).
    void startFindWritesForTest(uintptr_t addr) {
        codeFinderNoPrompt_ = true;
        startCodeFinderForAddress(addr, /*writesOnly=*/true);
        codeFinderNoPrompt_ = false;
    }

private slots:
    void onOpenProcess();
    void onConnectCeserver();
    void onConnectGdb();
    void onDisconnectProcess();
    void onFirstScan();
    void onNextScan();
    void onUndoScan();
    void onSaveScan();
    void onResultDoubleClicked(const QModelIndex& index);
    void onMemoryView();
    void onDeleteAddresses();
    void onCopyAddresses();
    void onPasteAddresses();
    void onSaveTable();     // to the table's current file, or ask like Save As
    void onSaveTableAs();
    void onLoadTable();
    void onSaveScanResults();   // export the current found-address list to txt/csv
    void onCreateTrainer();
    void onFreezeTimer();
    /// Settings accepted a restart after an interface-language change: close the
    /// window (save prompt, release target users), then start the new instance.
    void restartAfterLanguageChange();

protected:
    // Keeps the empty-results hint sized to the results viewport.
    bool eventFilter(QObject* obj, QEvent* ev) override;
    // Persist window size/position (and the main splitter) across runs.
    void closeEvent(QCloseEvent* ev) override;

private:
    void setupUi();
    bool releaseTargetUsers(bool force = false);
    bool releaseTargetUsersOnce(bool force);
    bool scanInProgress_ = false;   // a scan worker is using process_
    QAction* pauseAction_ = nullptr;   // Process > Pause the process
    QPointer<ce::gui::ChangeAddressDialog> openAddressDialog_;   // reads process_ while open
    void trackTargetWindow(QWidget* window) { targetWindows_.push_back(window); }
    std::vector<QPointer<ScriptEditor>> unboundEditors_;   // opened before any target
    std::vector<QPointer<QWidget>> targetWindows_;
    /// Move the cheat-table entry at `row` up (-1) or down (+1) and keep it selected.
    void moveSelectedEntry(int row, int delta);
    void setupMenus();
    // setupMenus's parts (see MenuBarMenus in mainwindow_menus.cpp).
    struct MenuBarMenus;
    void buildTableMenus(const MenuBarMenus& menus);
    void buildProcessMenu(const MenuBarMenus& menus);
    void buildMemoryToolMenus(const MenuBarMenus& menus);
    void buildAnalysisToolMenus(const MenuBarMenus& menus);
    void buildSnapshotMenu(const MenuBarMenus& menus);
    void buildHelpMenu();
    bool loadAddressEntries(const QJsonArray& entries);
    // Build the address list + table comment/annotations/Lua from a parsed table
    // (shared by the CE XML .CT and protected .CETRAINER load paths).
    bool loadCheatTableModel(const ce::CheatTable& table,const QJsonArray* originalJson=nullptr);
    void updateScanButtons();
    void applyScanDataFormat(ce::ScanConfig& config) const;
    void startCodeFinder(int row, bool writesOnly);
    // watchSize 1/2/4/8 sizes the hardware watchpoint (e.g. a Byte record watches 1
    // byte, a Qword 8). 0 (or an invalid value) falls back to the configured default.
    void startCodeFinderForAddress(uintptr_t addr, bool writesOnly, int watchSize = 0);
    void showInstructionAccesses(uintptr_t instructionAddr);   // CE "what addresses this instr accesses"
    /// Run every .lua in the user's autorun/ config dir at startup (CE autorun/), in
    /// the shared, sandboxed Lua engine. Returns how many ran; the dir is opt-in.
    int runAutorunScripts();
    // Stop active code finders so their ptrace attachment is released (a target
    // can have only one tracer; code injection needs to attach).
    void stopCodeFindersForInjection();
    /// Stop every tool that holds the target traced (find what accesses/writes,
    /// Changed Addresses, Code Filter): a process takes one tracer at a time.
    void releaseTraceHolders();
    /// Construct a Debugger appropriate for the currently attached process —
    /// LinuxDebugger for local pids, RemoteDebugger for ceserver-backed.
    std::unique_ptr<ce::Debugger> createDebuggerForCurrentProcess();
    /// Show the shared Debugger window, creating it on first use and just raising
    /// it thereafter (a second one could not ptrace-attach anyway).
    void showDebugger();
    /// Register an open Structure Dissector so it is frozen on target exit/re-attach
    /// (drops stale closed entries first).
    void trackStructDissector(StructureDissector* sd);
    void openMonoDissector();   // Mono/.Net class browser (Tools and the .Net menu)
    void openUnrealBrowser();   // Unreal Engine classes, properties and live objects (Tools)
    void openAppearanceFinder(const ce::GameProfile* profile = nullptr);
    void openGameProfiles();
    void openModdingGuide(const QString& section = QString());        // what Wolf CE knows about modding a game's look   // look fields (hair, skin, colours...) of Unity IL2CPP and Unreal games
    void openCppClassBrowser();   // classes and live objects from RTTI (games without a reflection system)
    void openGodotBrowser();    // Godot 4 nodes and GDScript variables (Tools menu)
    void openUnityBrowser();    // IL2CPP classes, fields and live objects (.Net menu)
    void openFindValue();       // Tools > Find a Value: the Hunt a value page
    void reapplyGroupCollapse();  // hide rows under collapsed group headers (CE tree)
    void rebuildDebuggerComments();  // push resolved address->comment map to the debugger
    /// Resolve a scan-range field: hex, symbol, or module+offset expression.
    std::optional<uintptr_t> parseAddressExpr(const QString& text);
    void rebuildValueHotkeys();
    // setupUi's parts, in order (see UiParts in mainwindow.cpp).
    struct UiParts;
    void buildProcessBar(UiParts& parts);
    void buildResultsPane(UiParts& parts);
    void buildScanControls(UiParts& parts);
    void buildScanOptions(UiParts& parts);
    void buildAddressList();
    void arrangeScanPanel(UiParts& parts);
    void showResultsMenu(const QPoint& pos);      // right-click in the scan results
    void showAddressListMenu(const QPoint& pos);  // right-click in the cheat table
    // The cheat-table menu's parts for the selected records: edit and arrange;
    // value, freeze, display and type (returns the Display submenu, which the
    // tools part adds to); and the tools (browse, find what accesses, ...).
    void addRecordEditActions(QMenu& menu, const QList<QPersistentModelIndex>& selected);
    QMenu* addRecordValueActions(QMenu& menu, const QList<QPersistentModelIndex>& selected);
    void addRecordToolActions(QMenu& menu, const QList<QPersistentModelIndex>& selected, QMenu* encodingMenu);
    // Row inserts and removals come in bursts (adding many results, deleting a
    // selection): rebuild the hotkeys and the collapsed rows once afterwards.
    void scheduleAddressListRefresh();
    bool addressListRefreshQueued_ = false;
    // Last applied "hides its children" flag per row (collapsed groups, and CE
    // moHideChildren entries while inactive), so activation re-hides only on change.
    std::vector<bool> appliedChildHiding_;
    std::vector<bool> childHidingFlags() const;
    // Run a scan on a worker thread while driving progressBar_ from
    // scanner_.progress(), keeping the UI responsive. Rethrows the scan's
    // exception on the caller thread; returns the result on success.
    std::unique_ptr<ce::ScanResult> runScanWithProgress(
        const std::function<ce::ScanResult()>& scanFn);
    // Run a snapshot capture, diff or restore on a worker thread the same way,
    // with a busy progress bar. Rethrows the task's exception on the caller.
    void runSnapshotTask(const std::function<void()>& task);
    ce::CheatTable buildCheatTable() const;
    // Install the persistent disassembler-comment store (module-relative, saved
    // with the table) into a freshly-created memory browser.
    void wireBrowserAnnotations(MemoryBrowser* browser);
    // Open the auto-assembler editor loaded with an existing script entry's
    // script; saving updates that same entry in place (found by stable id).
    void editScriptEntry(int row);
    void showOverlayDialog();
    void updateOverlayStatus();
    // Table "Comments" window (CE CommentsUnit): a free-text memo saved with the
    // cheat table (persisted in CheatTable.comment via build/loadTable).
    void showComments();
    void showTableLuaScript();   // Table > Show Cheat Table Lua Script (Ctrl+Alt+L)
    void showLuaStudio();        // Table > Lua Studio...: the script editor with a debugger
    void openRpgMakerSaveEditor();   // Game Engines > RPG Maker save editor...
    void openGameMakerData();        // Game Engines > GameMaker data...
    void openRenpyBrowser();         // Game Engines > Ren'Py / Python browser...
    void openLuaBrowser();           // Game Engines > LÖVE / Lua browser...
    void openJavaClasses();          // Game Engines > Java classes...
    void openReEngineClasses();      // Game Engines > RE Engine classes...
    // Open a shipped doc (e.g. docs/SCRIPTING.md) in a rendered viewer, falling
    // back to the GitHub copy at `url` if the file is not found locally.
    void openHelpDoc(const QString& relPath, const QString& title, const QString& url);
    QString tableComment_;
    QString tableLuaScript_;     // table-level Lua (runs on load, saved with the table)
    std::vector<QPointer<QWidget>> tableTextWindows_;   // Comments / Lua Script editors
    QPointer<QDialog> settingsDialog_;   // one at a time (see openSettingsDialog)
    QPointer<QWidget> luaStudio_;        // one, kept: closing it hides it
    QPointer<QWidget> luaConsole_;       // one at a time: the engine has one output callback
    QByteArray savedTableFingerprint_;   // content of the last loaded/saved table
    QByteArray tableFingerprint() const;
    void markTableSaved();
    bool maybeSaveTable();
    ce::CheatTable tableMetadata_; // Imported author/version/structures/forms survive re-save.
    // Populate a Memory Viewer's View/Tools/Debug menus with the tools that need
    // MainWindow's context (CE keeps these in the Memory Viewer, not the main menu).
    void populateBrowserMenus(MemoryBrowser* b);
    /// Add the analysis-tool actions (Auto Assemble, Pointer scan, Dissect, Mono
    /// dissector, Find statics, Lua Engine, ELF inspector) to `menu`. Shared by the
    /// main window's Tools menu and the Memory Viewer's, so they're findable in both.
    void addAnalysisToolsMenu(QMenu* menu);
    void addEngineMenu(QMenu* menu);
    void addEmulatorMenu(QMenu* menu);
    // A table whose records use CONSOLE_RAM (made in Find Console RAM...):
    // with an emulator attached, find its console RAM again so they resolve.
    void ensureConsoleRam();
    // Advanced Options — the CE "Code list" (created once, kept so entries persist).
    void showAdvancedOptions();
    ce::gui::AdvancedOptionsWindow* advancedOptions_ = nullptr;

    // Process — local (LinuxProcessHandle) or remote (RemoteProcessHandle).
    std::unique_ptr<ce::os::CEServerClient> ceserverClient_;  // Outlives the remote handle.
    std::unique_ptr<ce::ProcessHandle> process_;
    // Captured baseline for diff/restore; shared so a worker reading it keeps it alive.
    std::shared_ptr<ce::Snapshot> snapshot_;
    std::vector<QPair<qulonglong, qulonglong>> allocations_;  // (address,size) blocks we allocated.
    std::unique_ptr<ce::os::ProcessWatcher> processWatcher_;
    pid_t currentPid_ = 0;
    int moduleCacheTick_ = 0;   // throttles the address-list module cache refresh
    bool pauseWhileScanning_ = false;   // SIGSTOP the target during each scan

    // Scanner + AutoAssembler + Lua + Debug
    // Rebuilt when Settings changes the worker thread count (scan/threads).
    std::unique_ptr<MemoryScanner> scanner_;
    QDockWidget* graphDock_ = nullptr;
    class ValueGraph* valueGraph_ = nullptr;
    QMenu* workspaceMenu_ = nullptr;
    QByteArray defaultLayout_;   // the dock layout as first built, for View > Reset Layout
    void buildViewMenu();
    // Wolf CE shell (gui/wolf_shell.cpp): header, sidebar, command bar.
    QWidget* buildWolfHeader(QPushButton* openBtn);
    QWidget* wrapAddressList();
    void buildSidebar();
    void updateWolfHeader();
    void updateActiveCount();
    QLabel* statusDot_ = nullptr;
    QLabel* gameChip_ = nullptr;
    QLabel* tableNameLabel_ = nullptr;
    QLabel* tableBadge_ = nullptr;
    QLabel* activeCountLabel_ = nullptr;
    QLabel* workspaceLabel_ = nullptr;
    QToolBar* sidebar_ = nullptr;
    QDockWidget* luaDock_ = nullptr;
    QString currentWorkspace_;
    // Page-based window (gui/wolf_pages.cpp).
    QWidget* buildPagedShell(QWidget* header, QWidget* classic);
    QWidget* buildStartPage();
    QWidget* buildGamePage();
    QWidget* buildHuntPage();
    QWidget* buildToolPage(const QString& kind);
    void refreshStartPage();
    void refreshRecentTables();
    void refreshYourTables();
    void checkNextTable();
    QString tableCheckText(const QString& path, bool compute);
    void rebuildGamePage();
    int gameCardColumns(int width) const;
    void refreshHuntResults();
    void hostLuaConsole();
    void updatePinned();
    /// A line icon (the sidebar's style) on a button or a menu item; drawn
    /// again by refreshLineIcons() when the theme changes.
    static void setLineIcon(QObject* target, const char* kind);
    void refreshLineIcons();
    void applyMenuIcons();
    static QString steamCoverPath(const QString& appId);
    /// A remembered game's picture: Steam's for a Steam game, else the one
    /// the owner chose, else one found among the game's own files.
    static QString gameCoverPath(const QString& key);
    void chooseGameCover(const QString& key, const QString& title);
    QStackedWidget* pages_ = nullptr;
    std::map<QString, QToolButton*> navButtons_;
    QGridLayout* runningGrid_ = nullptr;
    QGridLayout* gamesGrid_ = nullptr;       // Home: games used before that are not running
    QWidget* gamesSection_ = nullptr;
    QString gamesSignature_;
    QLineEdit* gamesSearch_ = nullptr;       // Home > Your games: shown once there are more than six
    QPushButton* gamesMore_ = nullptr;
    bool showAllGames_ = false;
    QString wantedGameKey_;                  // a game started from Home: attach when it appears
    qint64 wantedGameSince_ = 0;
    void refreshYourGames(const QStringList& runningKeys);
    void playGame(const QString& key);
    // Simple mode: the pages and menus a beginner needs, the rest hidden.
    QAction* simpleModeAction_ = nullptr;
    QAbstractButton* advancedSwitch_ = nullptr;
    QWidget* simpleOffer_ = nullptr;         // Home: the one-time offer of simple mode
    void setSimpleMode(bool on);
    void applySimpleMode();
    void setGameCommand(const QString& key, const QString& title);
    QVBoxLayout* recentBox_ = nullptr;
    // Start page "Your tables": every table in the tables folder.
    QLabel* pinnedTitle_ = nullptr;
    QWidget* brand_ = nullptr;   // logo and name, top of the sidebar
    QBoxLayout* yourTablesBox_ = nullptr;      // the "Recently used" row
    QPushButton* tablePicker_ = nullptr;
    QStringList tablePaths_;                    // your tables, last used first
    void openTablePicker();
    void removeSelectedTable();
    QLabel* yourTablesCount_ = nullptr;
    QLabel* automationSummary_ = nullptr;
    void updateAutomationSummary();
    void importTablesInteractive();
    QString yourTablesSignature_;
    struct TableRow { QString path; QPointer<QWidget> row; QPointer<QLabel> meta; QPointer<QLabel> icon; };
    std::vector<TableRow> yourTableRows_;
    QTimer* tableCheckTimer_ = nullptr;
    QString runningSignature_, recentSignature_;
    std::map<QString, std::pair<int, int>> tableCheckCache_;   // path@mtime -> problems, records
    QLabel* gameCover_ = nullptr;
    QLabel* gameTitle_ = nullptr;
    QLabel* gameMeta_ = nullptr;
    QVBoxLayout* gameBody_ = nullptr;
    bool gameRebuildQueued_ = false;
    QString gameScrollKey_;             // the table and game the Game page's scroll position belongs to
    int gameColumns_ = 0;              // card columns of the last Game page build
    QWidget* gameHost_ = nullptr;       // the Game page's centred column, whose width sets the columns
    std::vector<bool> gameHiding_;
    std::map<int, QPointer<QAbstractButton>> cardSwitches_;
    std::map<int, QPointer<QPushButton>> cardValues_;
    QPointer<QLabel> gameCountLabel_;   // "8 of 120 cheats on" on the Game page
    void updateGameCheatCount();
    void pickCheatHotkey(int id);   // Game page: the key that switches this cheat
    void moveCheatKeysToScheme();   // given keys of another scheme, to the chosen one
    QString freeCheatHotkey(const QStringList& alsoTaken = {}) const;   // Ctrl+Shift+F1..F12 no cheat uses
    void giveFavoritesHotkeys();
    // Hotkeys given on the Game page are kept in the settings by table, as
    // the favourites are: they are there after the next load without saving
    // the table (a record's own hotkey from the table file wins).
    void rememberCheatHotkey(int id, const QString& keys);
    void applyRememberedHotkeys(const QString& path);
    // Once per table: favourites with a Ctrl+Shift+F key (the first suggestion)
    // move to Ctrl+Shift+1, 2, 3... in table order.
    void renumberFavoriteHotkeys(const QString& path);
    std::map<int, bool> overlaySeenActive_;   // per cheat id: on or off when the overlay last said so
    void showTableMessage(const QString& text);   // showMessage of the table's Lua
    QPointer<QMessageBox> tableMessageBox_;
    // Whether the game has a save loaded, from the table's values: 0 unknown
    // (too few values to tell), 1 in the menu (most cannot be read), 2 in game.
    int gameState_ = 0;
    int gameStateNow() const;
    void updateGameState();
    bool cheatRunsOnce(const QString& script, int id) const;
    std::set<QString> ranOnce_;   // table path and id: switches seen to turn themselves off with nothing to undo
    QLineEdit* huntValue_ = nullptr;
    QComboBox* huntType_ = nullptr;
    QLabel* huntSteps_ = nullptr;
    std::vector<QPushButton*> huntNextButtons_;
    QPushButton* huntUndo_ = nullptr;
    bool huntUnknown_ = false;           // the hunt started from "I can't see a number"
    bool huntUnknownFallback_ = false;   // ... with Any number, so as whole numbers
    QGridLayout* huntResults_ = nullptr;
    bool huntStarted_ = false;
    QVBoxLayout* luaHost_ = nullptr;
    QVBoxLayout* pinnedBox_ = nullptr;
    QLabel* pinnedHint_ = nullptr;
    std::set<int> pinned_;
    std::vector<std::pair<int, QPointer<QLabel>>> pinnedRows_;
    pid_t headerPid_ = 0;
    // Automation (gui/wolf_auto.cpp).
    QString gameKeyFor(pid_t pid, const QString& processName) const;
    QString tableForGame(const QString& key, const QString& processName);
    QString tableForGameByName(const QString& key, const QString& processName);
    bool gameAutoLoad(const QString& key) const;
    void setGameAutoLoad(const QString& key, bool on);
    void onGameAttached();
    void rememberGameTable(bool confirmed = false);
    bool tableMentionsProcess(const QString& path, const QString& processName) const;
    /// Whether the table at `path` is paired with another game than `key` and
    /// not with this one (it was used there, and this game has no table of its own).
    bool tableIsForAnotherGame(const QString& path, const QString& key) const;
public:
    /// Closes the open table, after offering to save changes; its cheats are
    /// switched off as when another table loads. False when the user cancels.
    bool closeTable();
private:
    void saveActiveCheats();
    // Cheats left in a game: "pid:start time" of the game while a script of
    // this Wolf CE is on in it, kept in the settings. A clean exit switches
    // the scripts off and removes it; found again at an attach, the scripts
    // of a Wolf CE that did not exit cleanly are still in that game.
    static QString gameRunMarker(qint64 pid);
    void switchCheatsOffForExit();
    bool cheatsLeftInGame_ = false;   // this attach found such a marker
    QStringList savedActiveCheats(const QString& path) const;
    void watchGames();
    QString launcherPath() const;
    static QString autostartFile();
    void fillTrayMenu(QMenu* menu);
    void showFromTray();
    bool hideToTray();
    void quitApp();
    void startAutomation();
    QString currentGameKey_;
    bool autoTrustedLoad_ = false;
    bool quietAttach_ = false;
    bool needsAccess_ = false;   // attached automatically, memory not readable yet   // attach without dialogs (watcher, --launch)
    bool restoringCheats_ = false;
    bool quitting_ = false;
    bool trayHintShown_ = false;
    bool saveQueued_ = false;
    int restoreAttempts_ = 0;
    QStringList restoreErrors_;
    pid_t launchedRoot_ = 0;
    pid_t watchCandidate_ = 0;
    /// A game the watcher left alone because another trainer is active in
    /// it: said once per game, not at every look.
    pid_t watchSkippedTrainerPid_ = 0;
    /// Says so when another trainer is active in the attached game (once per
    /// game process); `later` looks again after its module had time to load.
    void warnOtherTrainer(pid_t pid, bool later = false);
    pid_t otherTrainerWarnedPid_ = 0;
    QHash<int, QString> watchChecked_;   // pid -> "name|table" already looked at
    QSystemTrayIcon* tray_ = nullptr;
    void rebuildWorkspaceMenu();
    void showShortcutList();
    int lastTableCheckProblems_ = 0;   // issues the check found in the last loaded table
    QString currentTablePath_;   // file the open table was loaded from or saved to
    QString currentProcessName_; // the attached process's display name
    AgentPanel* agentPanel_ = nullptr;
    class AppUpdater* updater_ = nullptr;        // a newer Wolf CE (gui/app_updater.hpp)
    QAction* updateAction_ = nullptr;            // Help > Check for Updates..., or the version found
    QDockWidget* agentDock_ = nullptr;
    void updateWindowTitle();
    void syncAgentTarget();   // the AI Assistant follows the open process
    int scannerThreads_ = 0;
    AutoAssembler autoAsm_;
    LuaEngine luaEngine_;
    ce::SymbolResolver luaResolver_;   // symbols for Lua name/expression resolution
    BreakpointManager bpManager_;
    std::vector<std::unique_ptr<CodeFinder>> codeFinders_;
    std::vector<QPointer<ChangedAddressesWindow>> accessMonitors_;
    std::vector<QPointer<CodeFilterWindow>> codeFilters_;
    std::vector<std::unique_ptr<ce::Debugger>> codeFinderDebuggers_;
    bool codeFinderNoPrompt_ = false;   // test hook: skip the Wine confirm dialog
    std::unique_ptr<ScanResult> lastResult_;
    std::unique_ptr<ScanResult> undoResult_;
    ce::ValueType lastResultType_ = ce::ValueType::Int32;
    ce::ValueType undoResultType_ = ce::ValueType::Int32;
    size_t lastResultValueSize_ = 0;
    size_t undoResultValueSize_ = 0;
    // Save Scan: a copy of the results a later Next Scan can compare against
    // (CE's "compare to saved scan"); cleared by New Scan.
    std::unique_ptr<ScanResult> savedResult_;
    ce::ValueType savedResultType_ = ce::ValueType::Int32;
    size_t savedResultValueSize_ = 0;
    QPushButton* saveScanBtn_ = nullptr;
    QCheckBox* compareSavedCheck_ = nullptr;

    QMenu* recentMenu_ = nullptr;   // File > Load Recent, rebuilt from QSettings
    // A single shared Debugger window: it attaches via ptrace on construction, and
    // only one tracer per target is allowed, so opening a second would just fail
    // to attach. QPointer auto-nulls when the user closes it (WA_DeleteOnClose).
    QPointer<DebuggerWindow> debuggerWindow_;
    // Open Memory Viewers, so we can freeze them when the target exits (their raw
    // process pointer would otherwise dangle). QPointer entries auto-null on close.
    std::vector<QPointer<MemoryBrowser>> memoryViewers_;
    // Open Structure Dissectors: same story (they poll proc_ on a refresh timer).
    std::vector<QPointer<StructureDissector>> structDissectors_;

    // Top panel — process & scan
    QLabel* processLabel_;
    QLabel* processDetail_ = nullptr;   // dim line beside the name: PID and kind of target
    QLineEdit* scanValueEdit_;
    QLineEdit* scanValue2Edit_;   // upper bound for "Value between..."
    QLabel* betweenAndLabel_;
    QComboBox* scanTypeCombo_;
    QComboBox* valueTypeCombo_ = nullptr;
    QComboBox* floatRoundingCombo_;
    QPushButton* firstScanBtn_;
    QPushButton* nextScanBtn_;
    QPushButton* undoScanBtn_;
    QLabel* foundLabel_;
    QProgressBar* progressBar_;
    QLabel* resultsEmptyHint_ = nullptr;   // centered hint over an empty result list
    QLabel* tableEmptyHint_ = nullptr;     // centered hint over an empty cheat table

    // Scan options
    QLineEdit* fromAddressEdit_;
    QLineEdit* toAddressEdit_;
    QCheckBox* writableCheck_;
    QCheckBox* executableCheck_;
    QCheckBox* fastScanCheck_;
    QCheckBox* percentCheck_;
    QCheckBox* hexCheck_ = nullptr;   // parse integer scan values as hex
    QCheckBox* caseSensitiveCheck_ = nullptr;  // string scans: case sensitivity
    // CE "Memory Scan Options" region-type filters (MEM_PRIVATE/IMAGE/MAPPED).
    QCheckBox* memPrivateCheck_ = nullptr;
    QCheckBox* memImageCheck_ = nullptr;
    QCheckBox* memMappedCheck_ = nullptr;
    QLineEdit* alignEdit_;
    QLineEdit* percentValueEdit_;
    QLineEdit* percentValue2Edit_;
    QLineEdit* floatToleranceEdit_;
    QComboBox* stringEncodingCombo_;
    QComboBox* scanByteOrderCombo_ = nullptr;
    QComboBox* scanPointerWidthCombo_ = nullptr;

    // Results
    QTableView* resultsView_;
    ScanResultsModel* resultsModel_;

    // Bottom panel — address list
    QTableView* addressListView_;
    AddressListModel* addressListModel_;
    std::vector<QShortcut*> valueHotkeyShortcuts_;
    GlobalHotkeyManager* globalHotkeys_ = nullptr;     // system-wide (X11) hotkeys
    struct HotkeyAction { std::function<void()> run; bool repeats = false; };
    /// Whether a hotkey may run now (getHotkeyHandlerThread().state in Lua).
    bool hotkeyAllowed(bool memoryRecord);
    QHash<int, HotkeyAction> hotkeyActions_;  // hotkey id -> action
    /// Every hotkey's action by its keys ("Ctrl+Alt+Shift+1"), also the ones
    /// the desktop could not take: "wolfce --press <keys>" runs one, so a
    /// desktop without a way to give keys to a program (Sway, labwc, niri)
    /// can bind them itself.
    QHash<QString, std::function<void()>> pressActions_;
    bool hotkeysBuilt_ = false;   // rebuildValueHotkeys ran at least once (it runs at start when no table did it)
public:
    /// Run the action of a hotkey by its keys; false when no hotkey has them.
    bool pressHotkey(const QString& keys);
private:
    bool luaHotkeysQueued_ = false;
    QString lastScriptError_;
    qint64 lastScriptErrorMs_ = 0;
    OverlayWindow* overlayWindow_ = nullptr;
    class GamepadControl* gamepad_ = nullptr;
    QTimer* gameOverlayTimer_ = nullptr;
    QString overlayMessage_, overlayTextWritten_;
    qint64 overlayMessageAt_ = 0, overlayTextWrittenAt_ = 0;
    QTimer* valueRefreshTimer_ = nullptr;   // address-list/results live refresh
    // Persistent disassembler comments (module-relative address expressions),
    // synced to/from open memory browsers and saved with the cheat table.
    std::vector<ce::DisassemblerComment> disasmAnnotations_;
};

// ── Models ──

class ScanResultsModel : public QAbstractTableModel {
    Q_OBJECT
public:
    explicit ScanResultsModel(QObject* parent = nullptr);
    void setResult(ScanResult* result, ce::ValueType vt, size_t valueSize = 0,
                   const std::string& stringEncoding = "UTF-8");
    const std::string& stringEncoding() const { return stringEncoding_; }
    void clear();

    int rowCount(const QModelIndex& = {}) const override;
    int columnCount(const QModelIndex& = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation, int role) const override;

    uintptr_t addressAt(int row) const;
    size_t resultCount() const { return result_ ? result_->count() : 0; }
    QString displayValueAt(size_t row, int column) const;
    bool canFetchMore(const QModelIndex& parent = {}) const override;
    void fetchMore(const QModelIndex& parent = {}) override;

    // Live-value support: re-read the current value of the visible rows from the
    // target so the Value column tracks the process in real time (CE does the
    // same — only the on-screen rows are refreshed, since results can be huge).
    void setProcess(ce::ProcessHandle* proc) { proc_ = proc; }
    void refreshRange(int firstRow, int lastRow);
    void setDisplayHex(bool h) {
        displayHex_ = h;
        if (rowCount() > 0) emit dataChanged(index(0, 1), index(rowCount() - 1, 1), {Qt::DisplayRole});
    }

    /// Re-read the Foundlist Customizer's colours, font and notation.
    void reloadPreferences();
private:
    size_t valueSizeBytes() const;

    bool displayHex_ = false;
    ScanResult* result_ = nullptr;
    ce::ValueType valueType_ = ce::ValueType::Int32;
    size_t valueSize_ = 0;
    int shownRows_ = 0;
    std::string stringEncoding_ = "UTF-8";   // decode String results from this code page
    ce::ProcessHandle* proc_ = nullptr;
    FoundListOptions options_ = FoundListOptions::load();
    std::vector<ce::ModuleInfo> modules_;                      // cached for static-address (green) coloring
    std::unordered_map<int, std::vector<uint8_t>> liveValues_; // row -> current bytes (empty = unreadable)
    std::unordered_map<int, bool> changed_;                    // row -> value changed on last refresh
};

struct AddressEntry {
    int id = 0;               // Stable identifier for Lua references (survives row reorder)
    bool active = false;
    QString description;
    uintptr_t address = 0;
    ce::ValueType type = ce::ValueType::Int32;
    size_t byteCount = 0;     // element length for ByteArray/String/Unicode (0=unknown)
    QString currentValue;
    QString frozenValue;      // Value to continuously write when active
    ce::FreezeMode freezeMode = ce::FreezeMode::Normal;
    QString autoAsmScript;    // Auto-assembler script to run on enable/disable
    ce::DisableInfo autoAsmDisableInfo;
    uint64_t autoAsmOrder = 0;
    QString color;            // Hex color for display
    QString dropdownList;     // "value:label" choices, one per line
    QString hotkeyKeys;       // Portable key sequence string
    QString increaseHotkeyKeys;
    QString decreaseHotkeyKeys;
    QString setValueHotkeyKeys;   // hotkey that sets the value to setValueHotkeyValue
    QString setValueHotkeyValue;  // target value written by the set-value hotkey
    QString hotkeyStep = "1";
    int indent = 0;           // Nesting level (0 = root, 1 = child, etc.)
    bool isGroup = false;     // Group header (no address, just a label)
    bool collapsed = false;   // Group header whose children are hidden (CE tree collapse)
    bool activateChildren = true;    // CE moActivateChildrenAsWell: toggling on cascades
    bool deactivateChildren = true;  // CE moDeactivateChildrenAsWell: toggling off cascades
    QString optionsXml;       // raw CE <Options .../> element, preserved verbatim on save
    QString luaScript;        // the record's own <LuaScript>, kept for the save
    // Cheat table fields the list does not use (CustomType, Async, unknown
    // elements, extra hotkeys, ...), under their table JSON names, kept for the save.
    QJsonObject tableFields;
    bool showAsHex = false;   // Display/edit the value in hexadecimal
    bool dontSave = false;    // CE DontSave: made by a script, left out of a saved table
    bool showAsSigned = true; // CE ShowAsSigned: integer values display signed vs unsigned
    // A Binary record's bits (CE BitStart, BitLength, ShowAsBinary).
    int bitStart = 0;
    int bitLength = 1;
    bool showAsBinary = true;
    QString addressExpr;      // If set, re-evaluated each refresh (pointer records)
    ce::ValueCodec codec;     // Obfuscation codec: value is stored encode(logical) in
                              // memory; display decodes, edit/freeze encode (default none)
    bool bigEndian = false;   // Value bytes are big-endian (emulated PS3/Wii/GameCube);
                              // display byte-swaps to host order, edit swaps back
    ce::ByteOrder dataByteOrder = ce::ByteOrder::Unknown;
    uint8_t pointerWidth = 0;
};

class AddressListModel : public QAbstractTableModel, public ce::IAddressList {
    Q_OBJECT
public:
    explicit AddressListModel(QObject* parent = nullptr);
    // Current row of the entry with stable id `id`, or -1 if gone. Public so callers
    // (e.g. value hotkeys) can hold an id across reorders and resolve the row live.
    int rowOfId(int id) const;
    // Returns the new entry's stable id (so the caller can set flags on it).
    int addEntry(uintptr_t addr, ce::ValueType type, const QString& desc = "No description",
                 const QString& addressExpr = {}, size_t byteCount = 0);
    // Add a cheat-table entry whose checkbox runs an auto-assembler script's
    // [ENABLE]/[DISABLE] (an "(Auto Assembler script)" row, like CE).
    void addScriptEntry(const QString& desc, const QString& script);
    void addGroup(const QString& desc = "New group");
    // Replace the auto-assembler script (and optionally description) of an
    // existing script entry, found by its stable id so it survives row reorder.
    bool updateScriptEntryById(int id, const QString& desc, const QString& script);
    bool isScriptEntry(int row) const;
    // Edit individual fields of an entry (address/description) with proper
    // dataChanged notification, for inline editing and the copy/edit menu.
    void setEntryAddress(int row, uintptr_t addr, const QString& expr = {});
    void setEntryDescription(int row, const QString& desc);
    bool removeEntry(int row);
    bool removeEntries(const QList<int>& rows);
    /// Swap the entry at `row` with its neighbour `delta` rows away (-1 up, +1
    /// down). Returns the entry's new row, or `row` if it couldn't move.
    int moveEntry(int row, int delta);
    void indentRows(QList<int> rows);
    void shiftIndentRows(QList<int> rows, int delta);
    void outdentRows(QList<int> rows);
    /// CE "add the selected records to a new group": wrap `rows` under a new group
    /// header inserted at the earliest selected row (via ce::groupSelection).
    void groupSelectedRows(const QList<int>& rows, const QString& desc = "New group");
    void setFreezeMode(int row, ce::FreezeMode mode);
    // Obfuscation codec for an entry: value is stored as encode(logical) in memory.
    void setEntryCodec(int row, ce::ValueCodec codec);
    std::string entryCodecSpec(int row) const;   // "none" or e.g. "xor:0x1234"
    void setEntryBigEndian(int row, bool bigEndian);   // emulated big-endian value bytes
    // The value a record freezes when switched on (an emulator cheat code's
    // value), instead of the value it holds at that moment. Empty: as before.
    void setEntryActivateValue(int row, const QString& value);
    bool entryBigEndian(int row) const;
    void setEntryDataFormat(int row, ce::ByteOrder order, uint8_t pointerWidth = 0);
    void setAllActive(bool active);
    void setShowAsHex(int row, bool hex);
    void setEntryType(int row, ce::ValueType t);
    void setHotkeyKeys(int row, const QString& keys);
    /// Every hotkey of a record (its four slots and the kept extra ones), and
    /// replacing them all (the Set/Change hotkeys window).
    std::vector<ce::CheatHotkey> hotkeysOf(int row) const;
    void setHotkeys(int row, const std::vector<ce::CheatHotkey>& hotkeys);
    void setValueHotkeys(int row, const QString& increaseKeys, const QString& decreaseKeys,
                         const QString& step, const QString& setKeys, const QString& setValue);
    bool adjustEntryValue(int row, double delta);
    const std::vector<AddressEntry>& entries() const { return entries_; }
    void toggleActive(int row);   // flip active state like the check box (hotkey target)
    bool toggleGroupCollapse(int row);  // flip a group header's collapsed flag; true if it was a group
    void setEntryValueTo(int row, const QString& value);  // set-value hotkey target
    bool setProcess(ce::ProcessHandle* proc);
    // Run before retiring the borrowed process/assembler. Failure keeps rows and
    // remaining undo available for retry against their original address space.
    bool deactivateAll();
    /// Shared symbol resolver used to resolve record address expressions, so a
    /// user-defined label set in the Memory Viewer works as a record address too
    /// (CE's userdefined symbols are global). Null keeps the previous behaviour.
    void setSymbolResolver(ce::SymbolResolver* r) { symbolResolver_ = r; }
    /// Refresh the cached module list used to display addresses as module+offset.
    /// Cheap enough to call from the periodic value refresh so it tracks modules
    /// that load after attach.
    void refreshModuleCache();
    void setAutoAssembler(ce::AutoAssembler* autoAsm) { autoAsm_ = autoAsm; }
    // Called just before a script entry's [ENABLE]/[DISABLE] runs, so the owner
    // can release any debugger traces that would block the injection's attach.
    void setBeforeAaExecute(std::function<void()> fn) { beforeAaExecute_ = std::move(fn); }
    /// ID of the record whose auto-assembler script is running (0 when none):
    /// its {$lua} blocks see it as `memrec`, as in CE.
    int scriptRecordId() const { return scriptRecordId_; }
    void setActivationErrorCallback(std::function<void(const QString&, const QString&)> cb) {
        activationErrorCb_ = std::move(cb);
    }
    // Resolves an address expression (hex, symbol, module+offset, [pointer]+off)
    // typed into the Address column, so inline edits accept the same syntax as
    // "Add Address Manually". Set by MainWindow, which owns the symbol resolver.
    void setAddressResolver(std::function<std::optional<uintptr_t>(const QString&)> fn) {
        addressResolver_ = std::move(fn);
    }
    void updateValues(ce::ProcessHandle* proc);
    void freezeWrite(ce::ProcessHandle* proc);
    QJsonArray toJson() const;
    // Parse before replacement and deactivate previous owners before reset.
    // Paste can retain matching existing records' undo and freeze anchors.
    bool fromJson(const QJsonArray& arr, bool preserveExisting = false);

    int rowCount(const QModelIndex& = {}) const override;
    int columnCount(const QModelIndex& = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation, int role) const override;
    Qt::ItemFlags flags(const QModelIndex& index) const override;
    bool setData(const QModelIndex& index, const QVariant& value, int role) override;

    // Drag-and-drop reordering (CE lets you drag entries to reorder; a group header
    // carries its children). All handled in dropMimeData so Qt's default row removal
    // never fires (it would corrupt the list).
    Qt::DropActions supportedDropActions() const override { return Qt::MoveAction; }
    Qt::DropActions supportedDragActions() const override { return Qt::MoveAction; }
    QStringList mimeTypes() const override;
    QMimeData* mimeData(const QModelIndexList& indexes) const override;
    bool dropMimeData(const QMimeData* data, Qt::DropAction action, int row, int column,
                      const QModelIndex& parent) override;
    /// Reorder: move the block starting at `srcRow` (a group carries its descendants)
    /// so it lands before `destRow`. When `newRootIndent >= 0`, the block is re-indented
    /// to that depth (its subtree shifts by the same delta) so dropping onto a group
    /// nests the entry into it (CE). -1 keeps the current indents (a flat move).
    void moveEntryBlock(int srcRow, int destRow, int newRootIndent = -1);

    // ── ce::IAddressList ──
    int count() const override;
    std::optional<ce::AddressEntrySnapshot> at(int index) const override;
    std::optional<ce::AddressEntrySnapshot> byId(int id) const override;
    int findIdByDescription(const std::string& desc) const override;
    std::vector<int> ids() const override;
    std::uint64_t replaceGeneration() const override { return replaceGeneration_; }
    int createEntry(uintptr_t addr, ce::ValueType type, const std::string& description) override;
    int createGroup(const std::string& description) override;
    bool deleteById(int id) override;
    bool disableAllWithoutExecute() override;
    bool setDescription(int id, const std::string& desc) override;
    bool setAddress(int id, uintptr_t addr) override;
    bool setAddressExpression(int id, const std::string& expr) override;
    bool setType(int id, ce::ValueType t) override;
    bool setValue(int id, const std::string& valStr) override;
    bool setActive(int id, bool active) override;
    bool setColor(int id, const std::string& color) override;
    bool setDropdownList(int id, const QString& list);
    QString dropdownList(int row) const;
    bool setScript(int id, const std::string& script) override;
    bool setFreezeMode(int id, int mode) override;
    bool setHexView(int id, bool hex) override;
    bool setDontSave(int id, bool dontSave) override;
    bool moveUnder(int id, int parentId) override;
    bool setByteCount(int id, std::size_t count) override;
    bool setSigned(int id, bool isSigned) override;
    bool setDataFormat(int id, ce::ByteOrder order, uint8_t pointerWidth) override {
        const int row = rowOfId(id);
        if (row < 0) return false;
        setEntryDataFormat(row, order, pointerWidth);
        return true;
    }
    bool setIndent(int id, int indent) override;
    std::string liveValue(int id) override;
    void setActivationCallback(ce::IAddressList::ActivationCallback cb) override {
        activationCb_ = std::move(cb);
    }

signals:
    // Emitted when a value the user just typed (not frozen) snaps back shortly after,
    // i.e. the game or an integrity check overwrote it. MainWindow surfaces this as a
    // hint to use "Find what writes".
    void valueReverted(uintptr_t addr, const QString& wrote, const QString& now);

private:
    bool setEntryActive(int row, bool active);
    void reportActivationError(const QString& title, const QString& message);
    // After a manual (non-frozen) value edit, re-read shortly after and emit
    // valueReverted() if the value did not stick (a protected/reverted value).
    void scheduleEditVerify(uintptr_t addr, ce::ValueType type, const QString& wroteStr,
                            const ce::ValueCodec& codec = {}, bool bigEndian = false,
                            bool isSigned = true, ce::ByteOrder order = ce::ByteOrder::Unknown,
                            uint8_t pointerWidth = 0);
    // Re-resolve a pointer/expression record's target from its address expression so a
    // read/write acts on the current target, not the cached (up to ~500ms stale) address.
    // A pass over many records shares one parser, so the module list is read once.
    /// Why entry `e`'s pointer path does not resolve now: the first step
    /// that fails, for the message when a value cannot be written.
    QString unresolvedReason(const AddressEntry& e) const;
    bool reresolveAddress(AddressEntry& e, const ce::ExpressionParser* parser = nullptr);   // false: the pointer path does not resolve
    // Ends a value freeze before the record's value format changes; false if it
    // cannot. `row` follows the record.
    bool endFreezeForFormatChange(int& row);
    int allocId();
    std::vector<int> cleanupOrder() const;

    std::vector<AddressEntry> entries_;
    std::vector<ce::ModuleInfo> moduleCache_;   // for module+offset address display
    ce::ProcessHandle* proc_ = nullptr;
    ce::SymbolResolver* symbolResolver_ = nullptr;   // shared user/module symbols (may be null)
    ce::AutoAssembler* autoAsm_ = nullptr;
    std::function<void()> beforeAaExecute_;
    std::function<void(const QString&, const QString&)> activationErrorCb_;
    std::function<std::optional<uintptr_t>(const QString&)> addressResolver_;
    ce::IAddressList::ActivationCallback activationCb_;
    int nextId_ = 1;
    bool idWrapped_ = false;
    bool scriptBusy_ = false;
    int scriptRecordId_ = 0;
    bool mutationBusy_ = false;
    uint64_t targetRevision_ = 0;
    uint64_t replaceGeneration_ = 0;   // see IAddressList::replaceGeneration
};

} // namespace ce::gui

#pragma once
/// Lua Studio: a script editor with a debugger for the engine that runs the
/// table's Lua (scripting/lua_debugger). Breakpoints in the editor's gutter,
/// Run / Continue, Step Into, Step Over, Step Out and Stop, the call stack,
/// each frame's locals and upvalues, and expressions evaluated in a stopped
/// frame. A stopped script waits in a nested event loop, so the rest of the
/// window (and Wolf CE) keeps working.

#include "scripting/lua_debugger.hpp"
#include "scripting/lua_engine.hpp"

#include <QMainWindow>
#include <QPointer>
#include <map>
#include <memory>
#include <set>
#include <string>

class QAction;
class QComboBox;
class QEventLoop;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QTreeWidget;

namespace ce::gui {

class CodeEditor;

class LuaStudio : public QMainWindow {
    Q_OBJECT
public:
    explicit LuaStudio(ce::LuaEngine* engine, QWidget* parent = nullptr);
    ~LuaStudio() override;

    static constexpr const char* kChunkName = "=Lua Studio";

    // Offscreen tests.
    void setScriptForTest(const QString& code);
    void toggleBreakpointForTest(int line);
    void runForTest() { run(); }
    void actForTest(ce::LuaDebugAction action) { resume(action); }
    bool stoppedForTest() const { return pauseLoop_ != nullptr; }
    int executionLineForTest() const;
    QString stackTextForTest() const;
    QString localsTextForTest() const;
    QString outputTextForTest() const;
    void evaluateForTest(const QString& expression);
    /// Shows one of the engine's named chunks ("=Table Lua Script") or, with
    /// an empty name, the scratch script that Run runs.
    void showScriptForTest(const std::string& chunk) { showScript(chunk); }
    std::string shownScriptForTest() const { return shown_; }
    void profileForTest(bool on);
    QString profileTextForTest() const;
    void setConditionForTest(int line, const QString& condition) { setCondition(line, condition); }
    void addWatchForTest(const QString& expression) { addWatch(expression); }
    QString watchTextForTest() const;
    bool editableForTest() const;
    void saveToTableForTest() { saveToTable(); }
    /// Check: the shown script's syntax error and the functions this build
    /// lacks, by line, in the output; the number of findings.
    int checkScript();

signals:
    /// The table's Lua script, edited in Lua Studio and saved (Save to Table).
    void tableScriptEdited(const QString& script);

protected:
    void closeEvent(QCloseEvent* event) override;
    void showEvent(QShowEvent* event) override;
    bool eventFilter(QObject* watched, QEvent* event) override;   // Delete removes a watch

private:
    void run();                                 // Run, or Continue while stopped
    void stepInto();
    void resume(ce::LuaDebugAction action);
    ce::LuaDebugAction stopped(const ce::LuaDebugStop& stop);
    void showFrame(int level);
    void evaluate();
    void updateActions();
    void appendOutput(const QString& text, bool error = false);
    void refreshScripts();                      // the picker: scratch, then the engine's named chunks
    void showScript(const std::string& chunk);  // "" is the scratch script
    void armBreakpoints();                      // the debugger gets every script's breakpoints
    void setProfiling(bool on);                 // Profile: on counts and times calls, off shows them
    void setCondition(int line, const QString& condition);   // a breakpoint's condition in the shown script
    void addWatch(const QString& expression);
    void refreshWatches();                      // each watch read in the selected frame
    void saveToTable();                         // the table's Lua script, as edited here

    ce::LuaEngine* engine_;
    std::unique_ptr<ce::LuaDebugger> debugger_;
    CodeEditor* editor_;
    QPlainTextEdit* output_;
    QTreeWidget* stack_;
    QTreeWidget* locals_;
    QLineEdit* watch_;
    QLabel* status_;
    QComboBox* scripts_;
    std::string shown_;                                // the script in the editor; "" is the scratch one
    QString scratch_;                                  // the scratch script while another is shown
    std::map<std::string, std::set<int>> breakpoints_; // chunk name ("=Lua Studio" for scratch) -> lines
    std::map<std::string, std::map<int, QString>> conditions_;   // chunk -> line -> condition
    QTreeWidget* watches_;
    QAction* saveTable_;
    QAction *run_, *stepInto_, *stepOver_, *stepOut_, *stop_, *profile_, *condition_;
    QTreeWidget* profileView_;
    QEventLoop* pauseLoop_ = nullptr;
    ce::LuaDebugAction pending_ = ce::LuaDebugAction::Continue;
    ce::LuaDebugStop lastStop_;
    bool running_ = false;
};

} // namespace ce::gui

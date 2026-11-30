#include "gui/lua_studio.hpp"
#include "scripting/table_check.hpp"

#include "gui/code_editor.hpp"
#include "gui/theme.hpp"

#include <QAction>
#include <QCloseEvent>
#include <QComboBox>
#include <QDockWidget>
#include <QEventLoop>
#include <QHeaderView>
#include <QInputDialog>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QSplitter>
#include <QStatusBar>
#include <QTextCharFormat>
#include <QTextCursor>
#include <QToolBar>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <cmath>

namespace ce::gui {

namespace {
// "=Lua Studio" -> "Lua Studio", as the debugger compares sources.
QString shortSource(const std::string& source) {
    QString s = QString::fromStdString(source);
    if (s.startsWith('=') || s.startsWith('@')) s.remove(0, 1);
    if (s.size() > 60) s = QStringLiteral("...") + s.right(57);
    return s;
}
}  // namespace

LuaStudio::LuaStudio(ce::LuaEngine* engine, QWidget* parent)
    : QMainWindow(parent), engine_(engine), debugger_(std::make_unique<ce::LuaDebugger>(engine->state())) {
    setWindowTitle(tr("Lua Studio"));
    resize(980, 640);

    editor_ = new CodeEditor;
    editor_->setPlaceholderText(tr("-- Lua to run and debug. Click a line number to set a breakpoint."));
    editor_->setBreakpointsEnabled(true, [this](int, bool) {
        // Kept per script; a table's scripts stay armed so a cheat that runs
        // them stops here, and a running scratch script gets them at once.
        breakpoints_[shown_.empty() ? std::string(kChunkName) : shown_] = editor_->breakpointLines();
        armBreakpoints();
    });
    output_ = new QPlainTextEdit;
    output_->setReadOnly(true);
    output_->setFont(monospaceFont());
    output_->setMaximumBlockCount(5000);
    auto* splitter = new QSplitter(Qt::Vertical);
    splitter->addWidget(editor_);
    splitter->addWidget(output_);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 1);
    setCentralWidget(splitter);

    // The stack and the selected frame's variables, beside the editor.
    stack_ = new QTreeWidget;
    stack_->setHeaderLabels({tr("Function"), tr("Where")});
    stack_->setRootIsDecorated(false);
    stack_->setProperty("monospace", true);
    setEmptyHint(stack_, tr("The call stack shows here when a script stops."));
    connect(stack_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* item) {
        if (item) { showFrame(stack_->indexOfTopLevelItem(item)); refreshWatches(); }
    });
    locals_ = new QTreeWidget;
    locals_->setHeaderLabels({tr("Name"), tr("Value")});
    locals_->setProperty("monospace", true);
    locals_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    setEmptyHint(locals_, tr("Locals and upvalues of the selected frame."));
    watches_ = new QTreeWidget;
    watches_->setHeaderLabels({tr("Watch"), tr("Value")});
    watches_->setRootIsDecorated(false);
    watches_->setProperty("monospace", true);
    watches_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    watches_->setToolTip(tr("Read again at every stop in the selected frame. Delete removes one."));
    setEmptyHint(watches_, tr("Expressions to watch: type one below and press Enter."));
    watches_->installEventFilter(this);
    watch_ = new QLineEdit;
    watch_->setPlaceholderText(tr("Expression to evaluate and watch, then Enter"));
    watch_->setFont(monospaceFont());
    connect(watch_, &QLineEdit::returnPressed, this, [this] {
        evaluate();
        addWatch(watch_->text().trimmed());
    });
    auto* side = new QWidget;
    auto* sideLayout = new QVBoxLayout(side);
    sideLayout->setContentsMargins(0, 0, 0, 0);
    auto* sideSplit = new QSplitter(Qt::Vertical);
    sideSplit->addWidget(stack_);
    sideSplit->addWidget(locals_);
    sideSplit->addWidget(watches_);
    sideLayout->addWidget(sideSplit, 1);
    sideLayout->addWidget(watch_);
    auto* dock = new QDockWidget(tr("Debugger"), this);
    dock->setObjectName("luaStudioDebugger");
    dock->setWidget(side);
    dock->setFeatures(QDockWidget::DockWidgetMovable | QDockWidget::DockWidgetFloatable);
    addDockWidget(Qt::RightDockWidgetArea, dock);

    auto* bar = addToolBar(tr("Debug"));
    bar->setObjectName("luaStudioToolbar");
    scripts_ = new QComboBox;
    scripts_->setToolTip(tr("The script in the editor: your own (Run runs it), or one the table has run "
                            "(its Lua script, a record's Lua), to set breakpoints in"));
    scripts_->setSizeAdjustPolicy(QComboBox::AdjustToContents);
    connect(scripts_, &QComboBox::activated, this, [this](int index) {
        showScript(scripts_->itemData(index).toString().toStdString());
    });
    bar->addWidget(scripts_);
    bar->addSeparator();
    run_ = bar->addAction(tr("Run"), this, &LuaStudio::run);
    run_->setShortcut(QKeySequence(Qt::Key_F5));
    run_->setToolTip(tr("Run the script (F5); while it is stopped, continue"));
    stepInto_ = bar->addAction(tr("Step Into"), this, &LuaStudio::stepInto);
    stepInto_->setShortcut(QKeySequence(Qt::Key_F11));
    stepInto_->setToolTip(tr("Run to the next line, into a function it calls (F11); before a run, stop at the first line"));
    stepOver_ = bar->addAction(tr("Step Over"), this, [this] { resume(ce::LuaDebugAction::StepOver); });
    stepOver_->setShortcut(QKeySequence(Qt::Key_F10));
    stepOver_->setToolTip(tr("Run to the next line of this function (F10)"));
    stepOut_ = bar->addAction(tr("Step Out"), this, [this] { resume(ce::LuaDebugAction::StepOut); });
    stepOut_->setShortcut(QKeySequence(Qt::SHIFT | Qt::Key_F11));
    stepOut_->setToolTip(tr("Run until this function returns (Shift+F11)"));
    stop_ = bar->addAction(tr("Stop"), this, [this] { resume(ce::LuaDebugAction::Stop); });
    stop_->setShortcut(QKeySequence(Qt::SHIFT | Qt::Key_F5));
    stop_->setToolTip(tr("End the stopped script (Shift+F5)"));
    if (auto* runButton = bar->widgetForAction(run_)) runButton->setProperty("primary", true);
    condition_ = bar->addAction(tr("Condition..."), this, [this] {
        const int line = editor_->textCursor().blockNumber() + 1;
        const std::string chunk = shown_.empty() ? std::string(kChunkName) : shown_;
        bool ok = false;
        const QString text = QInputDialog::getText(this, tr("Breakpoint condition"),
            tr("Stop at line %1 only when this Lua expression is true (empty: always):").arg(line), QLineEdit::Normal,
            conditions_[chunk].count(line) ? conditions_[chunk][line] : QString(), &ok);
        if (ok) setCondition(line, text.trimmed());
    });
    condition_->setToolTip(tr("A condition for a breakpoint on the cursor's line, such as hp < 10; it sets the breakpoint too"));
    auto* check = bar->addAction(tr("Check"), this, [this] { checkScript(); });
    check->setToolTip(tr("Find a syntax error and the functions this build does not have, by line, without running anything"));
    saveTable_ = bar->addAction(tr("Save to Table"), this, &LuaStudio::saveToTable);
    saveTable_->setToolTip(tr("Keep the table's Lua script as edited here (saved with the table)"));
    bar->addSeparator();
    profile_ = bar->addAction(tr("Profile"));
    profile_->setCheckable(true);
    profile_->setToolTip(tr("Count and time every Lua call of Wolf CE's engine (your scripts and the table's) "
                            "until you press it again, then list the functions by their own time"));
    connect(profile_, &QAction::toggled, this, &LuaStudio::setProfiling);

    profileView_ = new QTreeWidget;
    profileView_->setHeaderLabels({tr("Function"), tr("Where"), tr("Calls"), tr("Total ms"), tr("Self ms")});
    profileView_->setRootIsDecorated(false);
    profileView_->setProperty("monospace", true);
    profileView_->setSortingEnabled(true);
    setEmptyHint(profileView_, tr("Press Profile, let the scripts run, then press it again."));
    auto* profileDock = new QDockWidget(tr("Profile"), this);
    profileDock->setObjectName("luaStudioProfile");
    profileDock->setWidget(profileView_);
    profileDock->setFeatures(QDockWidget::DockWidgetMovable | QDockWidget::DockWidgetFloatable);
    addDockWidget(Qt::BottomDockWidgetArea, profileDock);

    status_ = new QLabel(tr("Ready."));
    statusBar()->addWidget(status_, 1);

    debugger_->setHandler([this](const ce::LuaDebugStop& stop) { return stopped(stop); });
    refreshScripts();
    updateActions();
}

void LuaStudio::showEvent(QShowEvent* event) {
    refreshScripts();
    QMainWindow::showEvent(event);
}

void LuaStudio::refreshScripts() {
    scripts_->blockSignals(true);
    scripts_->clear();
    scripts_->addItem(tr("My script (Run)"), QString());
    for (const auto& name : engine_->chunkNames())
        scripts_->addItem(shortSource(name), QString::fromStdString(name));
    const int at = scripts_->findData(QString::fromStdString(shown_));
    scripts_->setCurrentIndex(at < 0 ? 0 : at);
    scripts_->blockSignals(false);
}

void LuaStudio::showScript(const std::string& chunk) {
    if (chunk == shown_) return;
    if (shown_.empty()) scratch_ = editor_->toPlainText();
    shown_ = chunk;
    editor_->setExecutionLine(0);
    if (chunk.empty()) {
        editor_->setPlainText(scratch_);
        editor_->setBreakpointLines(breakpoints_[kChunkName]);
    } else {
        editor_->setPlainText(QString::fromStdString(engine_->chunkText(chunk).value_or("")));
        editor_->setBreakpointLines(breakpoints_[chunk]);
    }
    if (scripts_->findData(QString::fromStdString(chunk)) < 0) refreshScripts();
    const int at = scripts_->findData(QString::fromStdString(chunk));
    if (at >= 0) scripts_->setCurrentIndex(at);
    updateActions();
}

void LuaStudio::armBreakpoints() {
    debugger_->clearBreakpoints();
    for (const auto& [chunk, lines] : breakpoints_) {
        // The scratch script's only while it runs: no hook between runs.
        if (chunk == kChunkName && !running_) continue;
        for (int line : lines) {
            debugger_->setBreakpoint(chunk, line);
            if (auto c = conditions_.find(chunk); c != conditions_.end())
                if (auto it = c->second.find(line); it != c->second.end())
                    debugger_->setBreakpointCondition(chunk, line, it->second.toStdString());
        }
    }
}

void LuaStudio::setCondition(int line, const QString& condition) {
    const std::string chunk = shown_.empty() ? std::string(kChunkName) : shown_;
    if (condition.isEmpty()) conditions_[chunk].erase(line);
    else conditions_[chunk][line] = condition;
    if (!condition.isEmpty() && !editor_->breakpointLines().count(line)) editor_->toggleBreakpoint(line);   // arms too
    else armBreakpoints();
    status_->setText(condition.isEmpty() ? tr("Line %1 stops every time.").arg(line)
                                         : tr("Line %1 stops when %2.").arg(line).arg(condition));
}

void LuaStudio::addWatch(const QString& expression) {
    if (expression.isEmpty()) return;
    for (int i = 0; i < watches_->topLevelItemCount(); ++i)
        if (watches_->topLevelItem(i)->text(0) == expression) return;
    new QTreeWidgetItem(watches_, {expression, QString()});
    refreshWatches();
}

void LuaStudio::refreshWatches() {
    const int level = stack_->currentItem() ? std::max(0, stack_->indexOfTopLevelItem(stack_->currentItem())) : 0;
    for (int i = 0; i < watches_->topLevelItemCount(); ++i) {
        auto* item = watches_->topLevelItem(i);
        if (!pauseLoop_) { item->setText(1, tr("(not stopped)")); continue; }
        const auto [ok, text] = debugger_->evaluate(item->text(0).toStdString(), level);
        item->setText(1, QString::fromStdString(text));
        item->setForeground(1, ok ? palette().color(QPalette::Text) : editorPalette().error);
    }
}

void LuaStudio::saveToTable() {
    if (shown_ != "=Table Lua Script") return;
    const QString script = editor_->toPlainText();
    engine_->setChunkText(shown_, script.toStdString());
    emit tableScriptEdited(script);
    status_->setText(tr("The table's Lua script is saved with the table. It runs as edited the next time the table "
                        "loads (Execute script in its window runs it now)."));
}

bool LuaStudio::eventFilter(QObject* watched, QEvent* event) {
    if (watched == watches_ && event->type() == QEvent::KeyPress &&
        static_cast<QKeyEvent*>(event)->key() == Qt::Key_Delete && watches_->currentItem()) {
        delete watches_->currentItem();
        return true;
    }
    return QMainWindow::eventFilter(watched, event);
}

bool LuaStudio::editableForTest() const { return !editor_->isReadOnly(); }

QString LuaStudio::watchTextForTest() const {
    QStringList lines;
    for (int i = 0; i < watches_->topLevelItemCount(); ++i)
        lines << watches_->topLevelItem(i)->text(0) + "=" + watches_->topLevelItem(i)->text(1);
    return lines.join(' ');
}

LuaStudio::~LuaStudio() {
    if (pauseLoop_) {
        // Going while a script is stopped (Wolf CE closing): the script is
        // still inside the debugger's hook, which returns into the debugger
        // and then ends the script; so the debugger stays (a small leak at
        // exit), and stopped() returns Stop without touching this window.
        pauseLoop_->quit();
        debugger_->clearBreakpoints();   // nothing stops again after this script ends
        (void)debugger_.release();
        return;
    }
    debugger_->setHandler({});
}

void LuaStudio::closeEvent(QCloseEvent* event) {
    if (pauseLoop_) resume(ce::LuaDebugAction::Stop);
    QMainWindow::closeEvent(event);
}

void LuaStudio::updateActions() {
    const bool stopped = pauseLoop_ != nullptr;
    run_->setText(stopped ? tr("Continue") : tr("Run"));
    run_->setEnabled(stopped || (!running_ && shown_.empty()));
    stepInto_->setEnabled(stopped || (!running_ && shown_.empty()));
    stepOver_->setEnabled(stopped);
    stepOut_->setEnabled(stopped);
    stop_->setEnabled(stopped);
    watch_->setEnabled(stopped);
    // The table's Lua script can be edited here (Save to Table); a record's
    // {$lua} block lives in its Auto Assembler script and is edited there.
    const bool tableScript = shown_ == "=Table Lua Script";
    editor_->setReadOnly(running_ || (!shown_.empty() && !tableScript));
    saveTable_->setEnabled(tableScript && !running_);
}

int LuaStudio::checkScript() {
    if (!engine_ || !engine_->state()) return 0;
    const auto findings = ce::checkLuaScript(editor_->toPlainText().toStdString(), engine_->state());
    if (findings.empty()) {
        appendOutput(tr("Check: no syntax error, and every function it calls is in this build."));
        return 0;
    }
    for (const auto& f : findings) {
        const QString where = f.line > 0 ? tr("line %1: ").arg(f.line) : QString();
        appendOutput(f.kind == "syntax" ? tr("Check: %1%2").arg(where, QString::fromStdString(f.detail))
                                        : tr("Check: %1%2 is not a function in this build").arg(where, QString::fromStdString(f.detail)),
                     true);
    }
    // The first finding's line, for the eye.
    if (findings.front().line > 0) {
        QTextCursor cursor(editor_->document()->findBlockByLineNumber(findings.front().line - 1));
        editor_->setTextCursor(cursor);
        editor_->centerCursor();
    }
    return static_cast<int>(findings.size());
}

void LuaStudio::appendOutput(const QString& text, bool error) {
    const auto pal = editorPalette();
    QTextCharFormat format;
    format.setForeground(error ? pal.error : pal.text);
    QTextCursor cursor(output_->document());
    cursor.movePosition(QTextCursor::End);
    if (!output_->document()->isEmpty()) cursor.insertBlock();
    cursor.insertText(text, format);
    output_->ensureCursorVisible();
}

void LuaStudio::run() {
    if (pauseLoop_) { resume(ce::LuaDebugAction::Continue); return; }
    if (running_ || !shown_.empty()) return;
    breakpoints_[kChunkName] = editor_->breakpointLines();
    running_ = true;
    armBreakpoints();
    status_->setText(tr("Running..."));
    updateActions();
    // print() goes to this window while the script runs.
    auto previous = engine_->outputCallback();
    QPointer<LuaStudio> self(this);
    engine_->setOutputCallback([self](const std::string& text) { if (self) self->appendOutput(QString::fromStdString(text)); });
    const std::string error = engine_->execute(editor_->toPlainText().toStdString(), kChunkName);
    engine_->setOutputCallback(previous);
    if (!self) return;
    running_ = false;
    armBreakpoints();   // the table's scripts stay armed; the scratch one goes
    editor_->setExecutionLine(0);
    stack_->clear();
    locals_->clear();
    if (error.empty()) {
        status_->setText(tr("The script finished."));
    } else {
        appendOutput(QString::fromStdString(error), true);
        status_->setText(error.find("stopped in the Lua debugger") != std::string::npos ? tr("Stopped.") : tr("The script failed."));
    }
    updateActions();
}

void LuaStudio::stepInto() {
    if (pauseLoop_) { resume(ce::LuaDebugAction::StepInto); return; }
    if (running_ || !shown_.empty()) return;
    debugger_->pauseAtNextLine();
    run();
}

void LuaStudio::resume(ce::LuaDebugAction action) {
    if (!pauseLoop_) return;
    pending_ = action;
    pauseLoop_->quit();
}

ce::LuaDebugAction LuaStudio::stopped(const ce::LuaDebugStop& stop) {
    lastStop_ = stop;
    stack_->clear();
    for (const auto& frame : stop.frames) {
        auto* item = new QTreeWidgetItem(stack_);
        item->setText(0, frame.function.empty() ? (frame.what == "main" ? tr("(main chunk)") : tr("(function)"))
                                                : QString::fromStdString(frame.function));
        item->setText(1, frame.line > 0 ? QString("%1:%2").arg(shortSource(frame.source)).arg(frame.line)
                                        : shortSource(frame.source));
    }
    if (stack_->topLevelItemCount()) stack_->setCurrentItem(stack_->topLevelItem(0));
    showFrame(0);
    if (!stop.conditionError.empty())
        appendOutput(tr("Breakpoint condition failed: %1").arg(QString::fromStdString(stop.conditionError)), true);
    // Show the script it stopped in: the scratch one, or one of the table's.
    if (!stop.frames.empty()) {
        const std::string& source = stop.frames[0].source;
        showScript(source == kChunkName ? std::string() : (engine_->chunkText(source) ? source : shown_));
        const bool here = (shown_.empty() && source == kChunkName) || source == shown_;
        editor_->setExecutionLine(here ? stop.frames[0].line : 0);
    }
    if (!isVisible()) show();
    status_->setText(stop.reason == ce::LuaDebugStop::Reason::Breakpoint ? tr("Stopped at a breakpoint.") : tr("Stopped."));
    QEventLoop loop;
    pauseLoop_ = &loop;
    pending_ = ce::LuaDebugAction::Continue;
    updateActions();
    refreshWatches();
    raise();
    QPointer<LuaStudio> self(this);
    loop.exec();
    if (!self) return ce::LuaDebugAction::Stop;   // the window went while stopped
    pauseLoop_ = nullptr;
    editor_->setExecutionLine(0);
    status_->setText(tr("Running..."));
    updateActions();
    return pending_;
}

void LuaStudio::showFrame(int level) {
    locals_->clear();
    if (level < 0 || level >= static_cast<int>(lastStop_.frames.size())) return;
    const auto& frame = lastStop_.frames[static_cast<size_t>(level)];
    auto group = [&](const QString& title, const auto& values) {
        if (values.empty()) return;
        auto* parent = new QTreeWidgetItem(locals_, {title});
        for (const auto& [name, value] : values)
            new QTreeWidgetItem(parent, {QString::fromStdString(name), QString::fromStdString(value)});
        parent->setExpanded(true);
    };
    group(tr("Locals"), frame.locals);
    group(tr("Upvalues"), frame.upvalues);
}

void LuaStudio::evaluate() {
    const QString expression = watch_->text().trimmed();
    if (expression.isEmpty() || !pauseLoop_) return;
    const int level = stack_->currentItem() ? stack_->indexOfTopLevelItem(stack_->currentItem()) : 0;
    const auto [ok, text] = debugger_->evaluate(expression.toStdString(), std::max(level, 0));
    appendOutput(QString("%1 = %2").arg(expression, QString::fromStdString(text)), !ok);
}

void LuaStudio::setProfiling(bool on) {
    if (on) {
        debugger_->startProfiling();
        status_->setText(tr("Profiling: every Lua call is counted and timed."));
        return;
    }
    if (!debugger_->profiling()) return;
    const auto entries = debugger_->stopProfiling();
    profileView_->setSortingEnabled(false);
    profileView_->clear();
    for (const auto& e : entries) {
        auto* item = new QTreeWidgetItem(profileView_);
        item->setText(0, QString::fromStdString(e.function));
        item->setText(1, e.line > 0 ? QString("%1:%2").arg(shortSource(e.source)).arg(e.line) : shortSource(e.source));
        item->setData(2, Qt::DisplayRole, static_cast<qulonglong>(e.calls));
        item->setData(3, Qt::DisplayRole, std::round(e.totalMs * 100) / 100);
        item->setData(4, Qt::DisplayRole, std::round(e.selfMs * 100) / 100);
    }
    profileView_->setSortingEnabled(true);
    profileView_->sortByColumn(4, Qt::DescendingOrder);
    status_->setText(tr("Profile: %n function(s).", nullptr, static_cast<int>(entries.size())));
}

void LuaStudio::profileForTest(bool on) { profile_->setChecked(on); }

QString LuaStudio::profileTextForTest() const {
    QStringList lines;
    for (int i = 0; i < profileView_->topLevelItemCount(); ++i) {
        auto* item = profileView_->topLevelItem(i);
        lines << item->text(0) + " " + item->text(2);
    }
    return lines.join('\n');
}

void LuaStudio::setScriptForTest(const QString& code) { editor_->setPlainText(code); }
void LuaStudio::toggleBreakpointForTest(int line) { editor_->toggleBreakpoint(line); }
int LuaStudio::executionLineForTest() const { return editor_->executionLine(); }
void LuaStudio::evaluateForTest(const QString& expression) { watch_->setText(expression); evaluate(); }
QString LuaStudio::outputTextForTest() const { return output_->toPlainText(); }

QString LuaStudio::stackTextForTest() const {
    QStringList lines;
    for (int i = 0; i < stack_->topLevelItemCount(); ++i)
        lines << stack_->topLevelItem(i)->text(0) + " " + stack_->topLevelItem(i)->text(1);
    return lines.join('\n');
}

QString LuaStudio::localsTextForTest() const {
    QStringList lines;
    for (int i = 0; i < locals_->topLevelItemCount(); ++i) {
        auto* group = locals_->topLevelItem(i);
        for (int j = 0; j < group->childCount(); ++j) lines << group->child(j)->text(0) + "=" + group->child(j)->text(1);
    }
    return lines.join(' ');
}

} // namespace ce::gui

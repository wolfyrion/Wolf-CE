// Headless (offscreen Qt) smoke test for the Lua Console's command history (Up/Down
// recall, like any REPL and CE's console). Runs a few lines, then walks history with
// the arrow-key recall hooks and checks the input field. Exit 0 on success.

#include <unistd.h>
#include "platform/linux/linux_process.hpp"
#include "gui/luaconsole.hpp"
#include "gui/lua_studio.hpp"
#include "scripting/lua_engine.hpp"
#include "scripting/gui_lua_globals.hpp"
#include "scripting/lua_gui.hpp"
#include "scripting/lua_picture.hpp"
#include "core/table_files.hpp"
#include "core/table_forms.hpp"

#include <QTimer>
#include <QPointer>
#include <functional>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QApplication>
#include <QThread>
#include <QAbstractScrollArea>
#include <QMouseEvent>
#include <QWheelEvent>
#include <QKeyEvent>
#include <QLineEdit>
#include <QLayout>
#include <QFrame>
#include <QPushButton>
#include <QFile>
#include <QDir>
#include <QMainWindow>
#include <QMenuBar>
#include <QMenu>
#include <QShortcut>
#include <QAction>
#include <QImage>
#include <cstdio>

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);

    ce::LuaEngine engine;
    ce::gui::LuaConsole console(&engine);
    console.show();
    app.processEvents();

    console.runForTest("print(1)");
    console.runForTest("print(2)");
    console.runForTest("print(3)");
    console.runForTest("print(3)");   // an immediate repeat is not stored twice

    // Up recalls newest-first and clamps at the oldest.
    console.recallForTest(true);  bool up1 = console.inputTextForTest() == "print(3)";
    console.recallForTest(true);  bool up2 = console.inputTextForTest() == "print(2)";
    console.recallForTest(true);  bool up3 = console.inputTextForTest() == "print(1)";
    console.recallForTest(true);  bool upClamp = console.inputTextForTest() == "print(1)";

    // Down walks forward and ends on an empty new line (dedup means only 3 entries, so
    // from the oldest: 1 -> 2 -> 3 -> empty).
    console.recallForTest(false); bool down1 = console.inputTextForTest() == "print(2)";
    console.recallForTest(false); bool down2 = console.inputTextForTest() == "print(3)";
    console.recallForTest(false); bool downEmpty = console.inputTextForTest().isEmpty();

    // Escape abandons the current line: recall something, then clear it.
    console.recallForTest(true);   // input now holds a recalled command
    console.abandonLineForTest();
    bool escapeClears = console.inputTextForTest().isEmpty();

    // addMainMenuItem: a Lua script (e.g. an autorun extension) adds a tool to the main
    // form's "Scripts" menu; triggering it runs the Lua callback.
    QMainWindow mainForm;
    mainForm.menuBar();                       // ensure the menu bar exists
    ce::setLuaMainForm(&mainForm);
    console.runForTest("_G.menuClicked = false");
    console.runForTest("addMainMenuItem('MyTool', function() _G.menuClicked = true end)");
    QAction* found = nullptr;
    for (QAction* topAct : mainForm.menuBar()->actions())
        if (topAct->menu() && topAct->text() == "Scripts")
            for (QAction* a : topAct->menu()->actions())
                if (a->text() == "MyTool") found = a;
    bool menuAdded = (found != nullptr);
    if (found) found->trigger();
    app.processEvents();
    bool menuClicked = engine.execute("assert(menuClicked, 'callback not called')").empty();
    bool menuItemOk = menuAdded && menuClicked;
    // AddressList answers a control's members from the main form's cheat
    // table view ("addressList"): PopupMenu takes items, Canvas measures text.
    {
        auto* table = new QWidget(&mainForm);
        table->setObjectName("addressList");
        auto* tableMenu = new QMenu(table);
        table->setProperty("cePopupMenu", QVariant::fromValue(tableMenu));
        const std::string error = engine.execute(
            "local pm=AddressList.PopupMenu assert(pm, 'AddressList.PopupMenu') "
            "local mi=createMenuItem(pm) mi.Caption='Wolf item' pm.Items.add(mi) "
            "assert(AddressList.Canvas.getTextWidth('Wolf') > 0 and AddressList.Canvas:getTextHeight('W') > 0, 'AddressList.Canvas') "
            "local f=createForm(false) local w=f.Canvas.getTextWidth('Hello') "
            "assert(w > 0 and f.Canvas.GetTextWidth('Hello')==w and f.Canvas:getTextWidth('Hello')==w, 'form Canvas') "
            "assert(f.Canvas.Font and f.Canvas.Brush and f.Canvas.Pen, 'Canvas Font, Brush, Pen') f.Canvas.textOut(0, 0, 'x') "
            // A form's own canvas draws: a filled rectangle is there to read back, and OnPaint is called.
            "local c=f.Canvas c.Brush.Color=0x0000FF c.fillRect(0,0,10,10) c.setPenPosition(1,2) "
            "local px,py=c.getPenPosition() local clip=c.getClipRect() "
            "assert(c.getPixel(3,3)==0x0000FF and c.getPixel(20,20)~=0x0000FF and px==1 and py==2, 'a form canvas draws') "
            "assert(clip.Left==0 and clip.Right==f.Width and clip.Bottom==f.Height, 'a form canvas has the form size') "
            "assert(f.ComponentCount==0, 'the canvas is not one of the form components') "
            "f.OnPaint=function(sender) sender.Canvas.rectangle(0,0,5,5) end assert(type(f.OnPaint)=='function', 'form OnPaint') "
            "local p=createPanel(f) p.Canvas.Brush.Color=0x00FF00 p.Canvas.fillRect(0,0,4,4) assert(p.Canvas.getPixel(1,1)==0x00FF00, 'a panel canvas draws') "
            // Another control's canvas measures text, and every drawing method answers (nothing is drawn there).
            "local b=createButton(f).Canvas b.rectangle(0,0,5,5) b.roundRect(0,0,5,5,2,2) b.drawFocusRect({Left=0,Top=0,Right=5,Bottom=5}) "
            "b.setPenPosition(1,2) b:drawLine(0,0,1,1) b:drawText(0,0,'x') local bx,by=b.getPenPosition() "
            "assert(b.getPixel(0,0)==0 and bx==0 and by==0 and b.getClipRect().Left==0 and b.getTextWidth('Wolf')>0, 'button Canvas methods') "
            "f.destroy()");
        bool added = false;
        for (QAction* a : tableMenu->actions()) added = added || a->text() == "Wolf item";
        if (!error.empty() || !added) { std::printf("  AddressList members: FAILED %s\n", error.c_str()); menuItemOk = false; }
        else std::printf("  AddressList.PopupMenu and Control.Canvas: OK\n");
        delete table;
    }
    // Batch 2: ListView Columns.delete and getItemAt, a form's DefaultControl
    // and CancelControl (Enter and Escape press them), MemScan.FoundList and
    // a file dialog's Options.
    {
        const std::string error = engine.execute(
            "local f=createForm(false) f.Name='ceBatch2Form' local lv=createListView(f) "
            "lv.Columns.add().Caption='A' lv.Columns.add().Caption='B' lv.Columns.add().Caption='C' "
            "local it=lv.Items.add() it.Caption='one' it.SubItems.add('b1') it.SubItems.add('c1') "
            "lv.Columns.delete(1) assert(lv.Columns.Count==2 and lv.Columns[1].Caption=='C' and it.SubItems[0]=='c1', 'Columns.delete') "
            "assert(not pcall(lv.Columns.delete, 5), 'Columns.delete range') assert(type(lv.getItemAt)=='function', 'getItemAt') "
            "local ok=createButton(f) local cancel=createButton(f) _G.b2pressed='' "
            "ok.OnClick=function() _G.b2pressed=_G.b2pressed..'ok' end cancel.OnClick=function() _G.b2pressed=_G.b2pressed..'cancel' end "
            "f.DefaultControl=ok f.CancelControl=cancel assert(f.DefaultControl==ok and f.CancelControl==cancel, 'Default/CancelControl') "
            "local ms=createMemScan() local fl=ms.FoundList assert(fl and ms.FoundList==fl and ms.getAttachedFoundlist()==fl, 'MemScan.FoundList') "
            "local od=createOpenDialog() assert(od.Options=='[ofEnableSizing,ofViewDetail]', 'Options default') "
            "od.Options='[ofAllowMultiSelect]' assert(od.Options=='[ofAllowMultiSelect]', 'Options set') f.show()");
        QWidget* form = nullptr;
        for (QWidget* w : QApplication::topLevelWidgets()) if (w->objectName() == "ceBatch2Form") form = w;
        bool keys = false;
        if (form && error.empty()) {
            for (QShortcut* shortcut : form->findChildren<QShortcut*>()) emit shortcut->activated();
            app.processEvents();
            keys = engine.execute("assert(_G.b2pressed:find('ok') and _G.b2pressed:find('cancel'), 'pressed '.._G.b2pressed)").empty();
        }
        if (!error.empty() || !keys) { std::printf("  Lua batch 2 members: FAILED %s\n", error.c_str()); menuItemOk = false; }
        else std::printf("  Columns.delete, getItemAt, DefaultControl, CancelControl, FoundList, Options: OK\n");
        if (form) form->close();
    }
    // Batch 3: ComponentByName[name], a ListColumns collection's getCount and
    // Columns, a column's DisplayName and ID, FoundList getCount and getValue,
    // getCanvas.
    {
        const std::string error = engine.execute(
            "local f=createForm(false) local b=createButton(f) b.Name='okButton' "
            "assert(f.ComponentByName['okButton']==b and f.ComponentByName.nothing==nil, 'ComponentByName') "
            "local lv=createListView(f) local c=lv.Columns.add() c.Caption='Name' lv.Columns.add() "
            "assert(lv.Columns.getCount()==2 and lv.Columns:getCount()==2 and lv.Columns.Columns.Count==2, 'Collection getCount') "
            "assert(c.DisplayName=='Name' and c.ID==0 and lv.Columns[1].ID==1, 'DisplayName, ID') "
            "local fl=createMemScan().FoundList assert(fl.getCount()==0 and fl:getCount()==0 and type(fl.getValue)=='function', 'FoundList') "
            "assert(f.getCanvas().getTextWidth('ab') > 0, 'getCanvas') f.destroy()");
        if (!error.empty()) { std::printf("  Lua batch 3 members: FAILED %s\n", error.c_str()); menuItemOk = false; }
        else std::printf("  ComponentByName, Collection getCount, DisplayName, ID, FoundList getValue, getCanvas: OK\n");
    }
    // Batch 4: HorzScrollBar and VertScrollBar, Thread Priority and Result,
    // createFormFromStream.
    {
        const std::string error = engine.execute(
            "local f=createForm(false) local m=createMemo(f) m.setSize(200, 60) for i=1,200 do m.Lines.add('line '..i) end "
            "local v=m.VertScrollBar v.Position=5 assert(v.Position==5 and v.Range > 0, 'memo VertScrollBar') "
            "local h=f.HorzScrollBar h.Position=12 h.Visible=true assert(h.Position==12 and h.Visible and h.Increment==8, 'form HorzScrollBar') "
            "local t=createThread(function(th) return 42 end) t.Priority='tpLower' t.waitfor() "
            "assert(t.Priority=='tpLower' and t.Result=='42', 'Thread Priority/Result '..tostring(t.Result)) "
            "assert(not pcall(function() t.Priority='tpFast' end), 'Priority checked') "
            "local s=createMemoryStream() s.writeString(\"object Form1: TForm1\\n  Caption = 'From a stream'\\n  object Button1: TButton\\n    Caption = 'OK'\\n  end\\nend\\n\") "
            "local g=createFormFromStream(s) assert(g.Caption=='From a stream' and g.Button1.Caption=='OK', 'createFormFromStream') "
            "assert(not pcall(createFormFromStream, createMemoryStream()), 'empty stream') g.destroy() f.destroy()");
        if (!error.empty()) { std::printf("  Lua batch 4 members: FAILED %s\n", error.c_str()); menuItemOk = false; }
        else std::printf("  scroll bars, Thread Priority and Result, createFormFromStream: OK\n");
    }
    ce::setLuaMainForm(nullptr);         // don't leave a dangling main form

    // A form that paints itself, as a trainer does: the drawing shows under its controls.
    // CE_FORM_CANVAS_SHOT=<file.png> also saves a picture of it for a look by eye.
    bool formPaints = false;
    {
        const std::string error = engine.execute(
            "wolfPaintForm=createForm(false) local f=wolfPaintForm f.Caption='Wolf paint form' f.Width=320 f.Height=200 "
            "local b=createButton(f) b.Caption='A button' b.Left=110 b.Top=80 b.Width=100 "
            "f.OnPaint=function(s) local c=s.Canvas c.Brush.Color=0x0000C0 c.fillRect(0,0,320,40) c.Pen.Color=0x00A000 "
            "c.Pen.Width=3 c.line(0,60,320,180) c.textOut(10,150,'Drawn by OnPaint') wolfPainted=(wolfPainted or 0)+1 end f.show()");
        for (int i = 0; i < 20; ++i) app.processEvents();
        QWidget* form = nullptr;
        for (auto* w : QApplication::topLevelWidgets()) if (w->windowTitle() == "Wolf paint form") form = w;
        QImage shot;
        if (form) shot = form->grab().toImage();
        // The band is drawn (red in CE's BGR is 0x0000C0), and the button is still on top of the line.
        const bool band = !shot.isNull() && shot.pixelColor(5, 5) == QColor(0xC0, 0, 0);
        const bool painted = engine.execute("assert((wolfPainted or 0) >= 1, 'OnPaint was not called')").empty();
        auto* button = form ? form->findChild<QPushButton*>() : nullptr;
        const bool onTop = button && form->childAt(button->geometry().center()) == button;
        formPaints = error.empty() && band && painted && onTop;
        if (!formPaints) std::printf("form paints: %s band=%d painted=%d onTop=%d\n", error.c_str(), band, painted, onTop);
        if (const char* path = std::getenv("CE_FORM_CANVAS_SHOT"); path && *path && !shot.isNull()) shot.save(QString::fromLocal8Bit(path));
        engine.execute("wolfPaintForm.destroy() wolfPaintForm=nil");
    }
    std::printf("A Lua form paints itself under its controls: %s\n", formPaints ? "OK" : "FAILED");
    // A whole painted trainer (examples/painted_trainer.lua): borderless, a
    // gradient, a header, painted switches that clicks flip, a bar a timer
    // moves, dragged by its header. CE_PAINTED_TRAINER_SHOT=<file.png> saves a picture.
    bool trainerPaints = false;
    {
        const std::string error = engine.executeFile(WOLFCE_SOURCE_DIR "/examples/painted_trainer.lua");
        for (int i = 0; i < 20; ++i) app.processEvents();
        QWidget* form = nullptr;
        for (auto* w : QApplication::topLevelWidgets()) if (w->windowTitle() == "Painted trainer" && w->isVisible()) form = w;
        QImage shot;
        if (form) shot = form->grab().toImage();
        // The header is its red, the background below it is the dark gradient, the
        // second cheat's switch is green (on) and the first one's is not.
        auto near = [&](int x, int y, QColor want) {
            if (shot.isNull() || x >= shot.width() || y >= shot.height()) return false;
            const QColor got = shot.pixelColor(x, y);
            return std::abs(got.red() - want.red()) < 12 && std::abs(got.green() - want.green()) < 12 && std::abs(got.blue() - want.blue()) < 12;
        };
        const bool sized = form && form->width() == 360 && form->height() == 260 && (form->windowFlags() & Qt::FramelessWindowHint);
        const bool header = near(150, 38, QColor(160, 24, 32)), second = near(360 - 70, 64 + 36 + 16, QColor(40, 150, 70)),
                   first = near(360 - 40, 64 + 16, QColor(60, 64, 78)), frame = near(1, 130, QColor(160, 24, 32));
        auto mouse = [&](QEvent::Type type, QPoint at) {
            const Qt::MouseButtons held = type == QEvent::MouseButtonRelease ? Qt::NoButton : Qt::LeftButton;
            QMouseEvent event(type, QPointF(at), QPointF(form->mapToGlobal(at)), type == QEvent::MouseMove ? Qt::NoButton : Qt::LeftButton,
                              held, Qt::NoModifier);
            QApplication::sendEvent(form, &event);
        };
        // A click on the first switch flips it, and the next paint shows it green.
        if (form) {
            mouse(QEvent::MouseButtonPress, QPoint(360 - 50, 64 + 16));
            mouse(QEvent::MouseButtonRelease, QPoint(360 - 50, 64 + 16));
            for (int i = 0; i < 10; ++i) app.processEvents();
        }
        const bool flipped = engine.execute("assert(paintedTrainerCheats[1].on == true, 'the click did not flip the first cheat')").empty();
        const QImage after = form ? form->grab().toImage() : QImage();
        shot = after;
        const bool green = near(360 - 70, 64 + 16, QColor(40, 150, 70));
        // The header drags the window.
        const QPoint was = form ? form->pos() : QPoint();
        if (form) {
            mouse(QEvent::MouseButtonPress, QPoint(100, 20));
            mouse(QEvent::MouseMove, QPoint(130, 45));
            for (int i = 0; i < 5; ++i) app.processEvents();
            mouse(QEvent::MouseButtonRelease, QPoint(130, 45));
        }
        const bool dragged = form && form->pos() != was;
        // The timer repaints: more paints after a short wait.
        const bool counted = engine.execute("wolfBefore = paintedTrainerPaints").empty();
        for (int i = 0; i < 40; ++i) { app.processEvents(); QThread::msleep(10); }
        const bool animated = counted && engine.execute("assert(paintedTrainerPaints > wolfBefore, 'the timer did not repaint the form')").empty();
        trainerPaints = error.empty() && sized && header && second && first && frame && flipped && green && dragged && animated;
        if (!trainerPaints)
            std::printf("painted trainer: %s sized=%d header=%d second=%d first=%d frame=%d flipped=%d green=%d dragged=%d animated=%d\n", error.c_str(),
                        sized, header, second, first, frame, flipped, green, dragged, animated);
        if (const char* path = std::getenv("CE_PAINTED_TRAINER_SHOT"); path && *path && !after.isNull()) after.save(QString::fromLocal8Bit(path));
        engine.execute("if paintedTrainerForm then paintedTrainerForm.destroy() paintedTrainerForm=nil end");
    }
    std::printf("A painted trainer: gradient, header, switches that clicks flip, a moving bar, dragging: %s\n", trainerPaints ? "OK" : "FAILED");
    // The window's own events and Cheat Engine's named numbers: OnShow, OnResize and OnHide are
    // called; a right click says mbRight; a system color is a color of this desktop.
    {
        const std::string error = engine.execute(
            "wolfEvents='' local f=createForm(false) wolfEventForm=f f.Caption='Wolf event form' "
            "f.OnShow=function() wolfEvents=wolfEvents..'show ' end f.OnResize=function() wolfEvents=wolfEvents..'resize ' end "
            "f.OnHide=function() wolfEvents=wolfEvents..'hide ' end "
            "f.OnMouseDown=function(s,button,x,y) wolfEvents=wolfEvents..'down'..button..' '..x..','..y..' ' end "
            "f.OnMouseWheel=function(s,delta,x,y) wolfEvents=wolfEvents..'wheel'..delta..' ' end "
            "assert(type(f.OnShow)=='function' and type(f.OnMouseWheel)=='function', 'events read back') "
            "assert(mbLeft==0 and mbRight==1 and mbMiddle==2 and bsNone==0 and bsSizeable==2 and poScreenCenter==4 and caFree==2, 'form numbers') "
            "assert(clRed==0x0000FF and clBlue==0xFF0000 and clWhite==0xFFFFFF and clBtnFace==0x8000000F and crHandPoint==-21, 'colors and cursors') "
            "f.Color=clBtnFace f.Canvas.Brush.Color=clWindowText f.Canvas.Pen.Color=clNone f.Cursor=crHandPoint "
            "f.show() f.Width=f.Width+40");
        for (int i = 0; i < 10; ++i) app.processEvents();
        QWidget* form = nullptr;
        for (auto* w : QApplication::topLevelWidgets()) if (w->windowTitle() == "Wolf event form") form = w;
        if (form) {
            QMouseEvent press(QEvent::MouseButtonPress, QPointF(7, 9), QPointF(form->mapToGlobal(QPoint(7, 9))), Qt::RightButton, Qt::RightButton, Qt::NoModifier);
            QApplication::sendEvent(form, &press);
            QWheelEvent wheel(QPointF(7, 9), QPointF(form->mapToGlobal(QPoint(7, 9))), QPoint(), QPoint(0, 120), Qt::NoButton, Qt::NoModifier, Qt::NoScrollPhase, false);
            QApplication::sendEvent(form, &wheel);
            form->hide();
        }
        for (int i = 0; i < 5; ++i) app.processEvents();
        const bool seen = engine.execute("for _,want in ipairs({'show ','resize ','down1 7,9 ','wheel120 ','hide '}) do "
                                         "assert(wolfEvents:find(want,1,true), 'no '..want..'in: '..wolfEvents) end").empty();
        const bool eventsOk = error.empty() && form && seen;
        if (!eventsOk) std::printf("form events: %s seen=%d\n", error.c_str(), seen);
        std::printf("Form events (show, resize, hide, mouse, wheel) and Cheat Engine's named numbers: %s\n", eventsOk ? "OK" : "FAILED");
        trainerPaints = trainerPaints && eventsOk;
        engine.execute("if wolfEventForm then wolfEventForm.destroy() wolfEventForm=nil end");
    }
    // The hook for a newly opened process: the global onOpenProcess(pid). (MainForm.OnProcessOpened needs the
    // main window: gui_lifecycle_smoke checks it.)
    {
        ce::os::LinuxProcessHandle opened(getpid());
        ce::ProcessHandle* before = engine.process();
        const std::string error = engine.execute("wolfOpened='' function onOpenProcess(pid) wolfOpened=wolfOpened..'global'..pid..' ' end");
        engine.setProcess(&opened);
        engine.notifyProcessOpened("game");
        const bool called = engine.evalToString("return wolfOpened").value_or("") == "global" + std::to_string(getpid()) + " ";
        // A hook that opens a process itself is not called again from inside; a cleared hook is not called.
        engine.execute("wolfOpened='' function onOpenProcess(pid) wolfOpened=wolfOpened..'x' openProcess(tostring(pid)) end");
        engine.notifyProcessOpened("game");
        const bool once = engine.evalToString("return wolfOpened").value_or("") == "x";
        engine.execute("onOpenProcess=nil wolfOpened=''");
        engine.notifyProcessOpened("y");
        const bool cleared = engine.evalToString("return wolfOpened").value_or("x").empty();
        engine.setProcess(before);
        const bool hooksOk = error.empty() && called && once && cleared;
        if (!hooksOk) std::printf("process hooks: %s called=%d once=%d cleared=%d\n", error.c_str(), called, once, cleared);
        std::printf("onOpenProcess is called when a process is opened, once: %s\n", hooksOk ? "OK" : "FAILED");
        trainerPaints = trainerPaints && hooksOk;
    }
    // OnPopup: called just before a popup menu shows (Cheat Engine's scripts tick and enable their items there).
    {
        const std::string error = engine.execute(
            "wolfPopups=0 local f=createForm(false) wolfPopupForm=f local pm=createPopupMenu(f) wolfPopupMenu=pm "
            "local item=createMenuItem(pm) item.Caption='Wolf popup item' pm.Items.add(item) wolfPopupItem=item "
            "pm.OnPopup=function(sender) wolfPopups=wolfPopups+1 wolfPopupItem.Enabled=false end "
            "assert(type(pm.OnPopup)=='function', 'reads back') f.PopupMenu=pm");
        QMenu* menu = nullptr;
        for (auto* w : QApplication::topLevelWidgets())
            for (auto* candidate : w->findChildren<QMenu*>())
                for (auto* action : candidate->actions()) if (action->text() == "Wolf popup item") menu = candidate;
        if (menu) {
            QTimer::singleShot(50, menu, [menu] { menu->close(); });
            menu->popup(QPoint(10, 10));
            for (int i = 0; i < 20; ++i) { app.processEvents(); QThread::msleep(10); }
        }
        const bool shown = engine.execute("assert(wolfPopups == 1 and wolfPopupItem.Enabled == false, 'OnPopup calls: '..wolfPopups)").empty();
        const bool cleared = engine.execute("wolfPopupMenu.OnPopup=nil assert(wolfPopupMenu.OnPopup==nil)").empty() &&
                             // A list box's OnSelectionChange (Cheat Engine's .NET info window uses it).
                             engine.execute("local lb=createListBox(wolfPopupForm) lb.Items.add('a') lb.Items.add('b') local n=0 "
                                            "lb.OnSelectionChange=function(s) n=n+1 end lb.ItemIndex=1 "
                                            "assert(n==1 and type(lb.OnSelectionChange)=='function', 'OnSelectionChange '..n)").empty();
        const bool popupOk = error.empty() && menu && shown && cleared;
        if (!popupOk) std::printf("popup: %s menu=%d shown=%d cleared=%d\n", error.c_str(), menu != nullptr, shown, cleared);
        std::printf("OnPopup is called before a popup menu shows: %s\n", popupOk ? "OK" : "FAILED");
        trainerPaints = trainerPaints && popupOk;
        engine.execute("if wolfPopupForm then wolfPopupForm.destroy() wolfPopupForm=nil end");
    }
    // OnDblClick on any control (Cheat Engine's own scripts set it on list boxes, list views, trees, labels):
    // a double click calls it.
    {
        const std::string error = engine.execute(
            "wolfDbl='' local f=createForm(false) wolfDblForm=f f.Caption='Wolf dbl form' f.Width=400 f.Height=300 "
            "local function watch(name, c, top) c.Name=name c.Left=10 c.Top=top c.Width=200 c.Height=40 "
            "  c.OnDblClick=function(s) wolfDbl=wolfDbl..name..' ' end assert(type(c.OnDblClick)=='function', name..' reads back') end "
            "watch('wolfDblLabel', createLabel(f), 0) watch('wolfDblPanel', createPanel(f), 45) "
            "local lb=createListBox(f) lb.Items.add('one') lb.Items.add('two') watch('wolfDblList', lb, 90) "
            "local e=createEdit(f) watch('wolfDblEdit', e, 135) "
            "f.OnDblClick=function() wolfDbl=wolfDbl..'form ' end f.show()");
        for (int i = 0; i < 10; ++i) app.processEvents();
        QWidget* form = nullptr;
        for (auto* w : QApplication::topLevelWidgets()) if (w->windowTitle() == "Wolf dbl form") form = w;
        auto doubleClick = [&](QWidget* target, QPoint at) {
            // Item views take the mouse on their viewport.
            if (auto* area = qobject_cast<QAbstractScrollArea*>(target)) target = area->viewport();
            QMouseEvent press(QEvent::MouseButtonPress, QPointF(at), QPointF(target->mapToGlobal(at)), Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
            QMouseEvent twice(QEvent::MouseButtonDblClick, QPointF(at), QPointF(target->mapToGlobal(at)), Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
            QMouseEvent release(QEvent::MouseButtonRelease, QPointF(at), QPointF(target->mapToGlobal(at)), Qt::LeftButton, Qt::NoButton, Qt::NoModifier);
            QApplication::sendEvent(target, &press);
            QApplication::sendEvent(target, &release);
            QApplication::sendEvent(target, &twice);
            QApplication::sendEvent(target, &release);
        };
        if (form) {
            for (const char* name : {"wolfDblLabel", "wolfDblPanel", "wolfDblList", "wolfDblEdit"})
                if (auto* w = form->findChild<QWidget*>(name)) doubleClick(w, QPoint(8, 8));
            doubleClick(form, QPoint(350, 280));
        }
        for (int i = 0; i < 5; ++i) app.processEvents();
        const bool seen = engine.execute("for _,want in ipairs({'wolfDblLabel ','wolfDblPanel ','wolfDblList ','wolfDblEdit ','form '}) do "
                                         "assert(wolfDbl:find(want,1,true), 'no '..want..'in: '..wolfDbl) end").empty();
        const bool dblOk = error.empty() && form && seen;
        if (!dblOk) { std::string got; engine.execute("wolfDblSeen = wolfDbl"); std::printf("double click: %s (%s)\n", error.c_str(), engine.evalToString("return wolfDbl").value_or("?").c_str()); }
        std::printf("OnDblClick on a label, a panel, a list box, an edit and the form: %s\n", dblOk ? "OK" : "FAILED");
        trainerPaints = trainerPaints && dblOk;
        engine.execute("if wolfDblForm then wolfDblForm.destroy() wolfDblForm=nil end");
    }
    bool bitmapGc = engine.execute("local b=createBitmap(); local gc=getmetatable(b).__gc; gc(b); gc(b); assert(not pcall(function() return b.Width end))").empty();
    bool widgetGc = engine.execute("local w=createForm(); local gc=getmetatable(w).__gc; gc(w); gc(w); assert(not pcall(function() return w.Caption end))").empty();
    bool fontGc = engine.execute("local w=createForm(); local f=w.Font; local gc=getmetatable(f).__gc; gc(f); gc(f); assert(not pcall(function() return f.Size end)); w:close()").empty();
    bool canvasGc = engine.execute("local c=createCanvas(); local gc=getmetatable(c).__gc; gc(c); gc(c); assert(not pcall(function() c:clear() end))").empty();
    printf("GUI userdata collection: bitmap=%d widget=%d font=%d canvas=%d\n", bitmapGc, widgetGc, fontGc, canvasGc);
    // CE's trainer controls: a track bar (with OnChange), a progress bar and
    // a toggle box, with Position, Min, Max and Checked.
    const std::string controlsError = engine.execute(
        "local f=createForm(false) "
        "local t=createTrackBar(f) t.Max=50 t.Position=20 assert(t.Position==20 and t.Max==50 and t.Min==0) "
        "local fired=false t.OnChange=function() fired=true end t.Position=30 assert(fired, 'OnChange') "
        "local p=createProgressBar(f) p.Position=40 assert(p.Position==40 and p.Max==100) "
        "local b=createToggleBox(f) b.Checked=true assert(b.Checked) f.destroy()");
    const bool controls = controlsError.empty();
    printf("trainer controls (track bar, progress bar, toggle box): %s %s\n", controls ? "ok" : "FAILED", controlsError.c_str());
    // A radio group (Items, ItemIndex, OnClick), a tree view (nodes added,
    // walked, edited and deleted; a deleted node errors, it does not crash)
    // and a splitter; executeMethod is executeCodeEx with the instance first.
    const std::string moreError = engine.execute(
        "local f=createForm(false) "
        "local r=createRadioGroup(f) r.Caption='Speed' r.Items.add('x1') r.Items.add('x2') r.Items.add('x4') "
        "assert(r.Items.Count==3 and r.ItemIndex==-1) r.ItemIndex=2 assert(r.ItemIndex==2 and r.Items[2]=='x4') "
        "r.ItemIndex=-1 assert(r.ItemIndex==-1) "
        "local tv=createTreeView(f) local a=tv.Items.add('Player') local h=tv.Items.addChild(a,'Health') "
        "local m=tv.Items.addChild(a,'Mana') tv.Items.add('World') "
        "assert(tv.Items.Count==4 and a.Count==2 and a[1].Text=='Mana' and a.Items[0]==h) "
        "assert(h.Parent==a and h.Level==1 and m.Index==1 and tv.Items[3].Text=='World') "
        "h.Data=1234 assert(h.Data==1234) h.Text='HP' assert(a:getFirstChild().Text=='HP' and h:getNextSibling()==m) "
        "local seen=false tv.OnSelectionChanged=function() seen=true end tv.Selected=m assert(seen and tv.Selected==m) "
        "tv.setSelected(h) assert(tv.getSelected()==h and tv:getSelected()==h, 'getSelected/setSelected') "
        "local od=createOpenDialog(f) od.Filter='Tables|*.CT|All|*' od.FilterIndex=2 assert(od.FilterIndex==2, 'FilterIndex') "
        "assert(od.Files.Count==0, 'Files') "
        "local ms=createMemoryStream() local ok,why=ms.loadFromFileNoError('/nonexistent/wolf') assert(ok==false, 'NoError') "
        "local il=createImageList() assert(il.DrawingStyle=='dsNormal' and il.Masked==false and il.Scaled==false, 'image list props') "
        "local changes=0 il.OnChange=function() changes=changes+1 end il.add(createBitmap(4,4)) il:Add(createBitmap(4,4)) "
        "assert(il.Count==2 and changes==2, 'image list OnChange') local target=createBitmap(8,8) il.draw(target.Canvas,1,1,0) "
        "il.Delete(0) assert(il.Count==1 and changes==3) "
        "local mm=createMainMenu(f) assert(mm.getItems()==mm.Items or mm.getItems().Count==mm.Items.Count, 'menu getItems') "
        "a.expand(true) assert(a.Expanded) m.delete() assert(a.Count==1) "
        "assert(not pcall(function() return m.Text end), 'deleted node') "
        "tv.Items.clear() assert(tv.Items.Count==0) "
        "local s=createSplitter(f) assert(s) assert(type(executeMethod)=='function') "
        "local pc=createPageControl(f) local p1=pc.addTab() p1.Caption='Attributes' local p2=pc.addTab() p2.Caption='Skills' "
        "assert(pc.PageCount==2 and p2.Caption=='Skills' and p1.PageIndex==0) pc.ActivePageIndex=1 assert(pc.ActivePage==p2 or pc.ActivePageIndex==1) "
        "local l=createLabel(p1) l.Caption='on a page' assert(l.Caption=='on a page') "
        "local ran=false local th=createThreadSuspended(function() ran=true end) assert(not ran) th.resume() "
        "f.destroy()");
    // Dragging a splitter between two placed controls resizes them.
    std::string splitError = engine.execute(
        "splitForm=createForm(false) splitForm.Width=420 splitForm.Height=240 splitHost=createPanel(splitForm) "
        "splitHost.Name='splitHost' splitA=createPanel(splitHost) splitS=createSplitter(splitHost) splitB=createPanel(splitHost) "
        "splitForm.show() assert(splitForm.splitHost and splitHost.Name=='splitHost', 'Name')");
    // Placed by position, as in a form loaded from a table (.LFM): no layout.
    QWidget* splitHost = nullptr;
    for (auto* top : QApplication::topLevelWidgets())
        if (auto* host = top->findChild<QWidget*>("splitHost")) splitHost = host;
    if (splitHost && splitHost->layout()) splitHost->layout()->setEnabled(false);
    if (splitError.empty())
        splitError = engine.execute(
            "splitA.Left=0 splitA.Top=0 splitA.Width=100 splitA.Height=200 "
            "splitS.Left=100 splitS.Top=0 splitS.Width=5 splitS.Height=200 "
            "splitB.Left=105 splitB.Top=0 splitB.Width=295 splitB.Height=200");
    if (splitError.empty()) {
        QFrame* bar = nullptr;
        if (splitHost)
            for (auto* f : splitHost->findChildren<QFrame*>(QString(), Qt::FindDirectChildrenOnly))
                if (f->width() == 5) bar = f;
        if (!bar) splitError = "no splitter bar";
        else {
            const QPointF at(2, 50);
            QMouseEvent press(QEvent::MouseButtonPress, at, bar->mapToGlobal(at), Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
            QApplication::sendEvent(bar, &press);
            const QPointF to(42, 50);
            QMouseEvent move(QEvent::MouseMove, to, bar->mapToGlobal(at) + QPointF(40, 0), Qt::NoButton, Qt::LeftButton, Qt::NoModifier);
            QApplication::sendEvent(bar, &move);
            splitError = engine.execute(
                "assert(splitA.Width==140 and splitS.Left==140 and splitB.Left==145 and splitB.Width==255, "
                "splitA.Width..' '..splitS.Left..' '..splitB.Left..' '..splitB.Width) splitForm.destroy()");
        }
    }
    // CE places controls by position and Align, not in a layout: a button
    // keeps Left/Top/Width, a label sizes itself to its text, alTop and
    // alClient share a panel, and Parent moves a control into a page.
    const std::string placeError = engine.execute(
        "local f=createForm(false) f.Width=400 f.Height=300 "
        "local b=createButton(f) assert(b.Width==75 and b.Height==25 and b.Left==0, 'default size') "
        "b.Left=20 b.Top=30 b.Width=120 assert(b.Left==20 and b.Top==30 and b.Width==120, 'position') "
        "local l=createLabel(f) l.Caption='a much longer caption' local w1=l.Width l.Caption='x' assert(l.Width<w1, 'autosize') "
        "local p=createPanel(f) p.Left=0 p.Top=100 p.Width=300 p.Height=150 "
        "local top=createPanel(p) top.Height=40 top.Align=alTop local rest=createMemo(p) rest.Align=alClient "
        "assert(top.Top<=2 and top.Width==p.ClientWidth and top.Height==40, 'alTop '..top.Top..' '..top.Width..'/'..p.ClientWidth..' '..top.Height) "
        "assert(rest.Top==top.Top+top.Height and rest.Height==p.ClientHeight-top.Height and rest.Width==p.ClientWidth, "
        "'alClient '..rest.Top..' '..rest.Height..' '..rest.Width) "
        "local pc=createPageControl(f) local page=pc.addTab() local e=createEdit(nil) e.Parent=page e.Left=5 "
        "assert(e.Parent==page or e.Left==5, 'Parent') f.destroy()");
    if (!placeError.empty()) printf("CE control placement: FAILED %s\n", placeError.c_str());
    const bool moreControls = moreError.empty() && splitError.empty() && placeError.empty();
    if (!splitError.empty()) printf("splitter drag: FAILED %s\n", splitError.c_str());
    printf("radio group, tree view, splitter, page control, executeMethod: %s %s\n", moreControls ? "ok" : "FAILED", moreError.c_str());
    // CE binds methods to their object: tables call t.destroy() as well as
    // t:destroy() (the Bloodborne bbport table: BB.watchT.destroy()).
    bool dotCalls = engine.execute(
        "local t=createTimer(nil) t.destroy() "
        "local u=createTimer(nil) u:destroy() "
        "local f=createForm(false) f.show() f.hide() f.destroy() "
        "local o={} o.timer=createTimer(nil) o.timer.destroy()").empty();
    bool pumps = engine.execute("processMessages() processMessagesPaintOnly()").empty();
    bool tier1Gui = engine.execute("writeToClipboard('wolf-gui') assert(readFromClipboard() == 'wolf-gui') "
                                   "assert(getScreenDPI() > 0) assert(type(darkMode()) == 'boolean') "
                                   "assert(getAutorunPath():find('autorun'))").empty();
    printf("GUI Lua tier 1 (clipboard, DPI, dark mode): %s\n", tier1Gui ? "OK" : "FAILED");

    // The last Cheat Engine functions: a diagram of blocks and lines, and a
    // virtual string tree whose text comes from OnGetText.
    const std::string diagramFile = QDir::temp().filePath("wolf_diagram_test.lua").toStdString();
    const std::string diagramError = engine.execute(
        "local f = createForm(false) "
        "local d = createDiagram(f) d.Width = 300 d.Height = 200 d.LineColor = 0xFF "
        "local a = d.createBlock() a.Caption = 'player' a.Strings = {'health'} "
        "local b = d:createBlock() b.Caption = 'inventory' b.X = 180 "
        "local l = d.addConnection(a, b) "
        "assert(d.BlockCount == 2 and d.LinkCount == 1 and d.Block[0] == a and d.Link[0] == l and d.LineColor == 0xFF) "
        "assert(d.Width == 300) d.repaint() processMessages() "
        // Writing files is held back for a table's Lua: then false and why.
        "local saved, why = d.saveToFile('" + diagramFile + "') "
        "if saved then "
        "  local e = createDiagram(f) assert(e.loadFromFile('" + diagramFile + "')) "
        "  assert(e.BlockCount == 2 and e.LinkCount == 1 and e.Block[1].Caption == 'inventory' and e.Block[0].Strings[1] == 'health') "
        "else assert(saved == false and tostring(why):find('blocked')) end "
        // The same through a stream, and the block under a point.
        "local st = createMemoryStream() assert(d.saveToStream(st)) st.Position = 0 "
        "local g = createDiagram(f) assert(g.loadFromStream(st)) "
        "assert(g.BlockCount == 2 and g.LinkCount == 1 and g.Block[1].Caption == 'inventory', 'stream') "
        "assert(d.getObjectAt({a.X + 1, a.Y + 1}) == a and d:getObjectAt(b.X + 2, b.Y + 2) == b, 'getObjectAt') "
        "assert(d.getObjectAt({-50, -50}) == nil, 'nothing there') "
        "a.destroy() assert(d.BlockCount == 1 and d.LinkCount == 0) "
        "local v = createVirtualStringTree(f) "
        "v.OnGetText = function(sender, index, column, node, kind) return 'row ' .. index end "
        "local inits = 0 v.OnInitNode = function() inits = inits + 1 end "
        "local root = v.addChild(nil) local child = v.addChild(root) "
        "assert(root.Text == 'row 0' and child.Text == 'row 0' and inits == 2) "
        "assert(v.NodeChildCount[root] == 1 and v.NodeParent[child] == root and v.NodeIndex[child] == 0) "
        "v.Expanded[root] = true assert(v.Expanded[root]) "
        "v.Selected[child] = true assert(v.Selected[child] and v.FocusedNode == child) "
        "v.RootNodeCount = 3 assert(v.RootNodeCount == 3) "
        "f.destroy()");
    std::remove(diagramFile.c_str());
    printf("GUI Lua: createDiagram (blocks, links, save and load) and createVirtualStringTree (OnGetText, nodes): %s\n",
           diagramError.empty() ? "OK" : "FAILED");
    if (!diagramError.empty()) printf("    %s\n", diagramError.c_str());

    // Lua tier 2: menus, lists, combo boxes, dialogs, form notifications and
    // .LFM forms, used the way CE's scripts and extensions use them.
    const QString lfmPath = QDir::temp().filePath("wolf_tier2_test.lfm");
    {
        QFile lfm(lfmPath);
        lfm.open(QIODevice::WriteOnly);
        lfm.write("object WolfForm: TCEForm\n"
                  "  Left = 10\n  Top = 20\n  Caption = 'Wolf ' + 'form'#33\n  ClientHeight = 200\n  ClientWidth = 300\n"
                  "  object Button1: TCEButton\n    Left = 8\n    Top = 8\n    Width = 90\n    Height = 25\n"
                  "    Caption = 'Go'\n    OnClick = WolfButtonClick\n  end\n"
                  "  object Edit1: TCEEdit\n    Left = 8\n    Top = 40\n    Text = 'it''s'\n  end\n"
                  "  object List1: TCEListBox\n    Items.Strings = (\n      'one'\n      'two'\n    )\n  end\n"
                  "  object Combo1: TCEComboBox\n    Items.Strings = (\n      'a'\n      'b'\n    )\n    ItemIndex = 1\n  end\n"
                  "  object Timer1: TCETimer\n    Enabled = False\n    Interval = 250\n  end\n"
                  "  object Panel1: TCEPanel\n    object Inner: TCELabel\n      Caption = 'deep'\n    end\n  end\n"
                  "end\n");
    }
    const std::string tier2Script =
        "local f = createForm(false) f.Caption = 'host' "
        "local mm = createMainMenu(f) local top = createMenuItem(mm) top.Caption = 'Tools' mm.Items.add(top) "
        "local sub = createMenuItem(top) sub.Caption = 'Run' sub.OnClick = function(s) _G.menuRan = s.Caption end top.add(sub) "
        "assert(mm.Items.Count == 1 and top.Count == 1 and mm.Items[0].Caption == 'Tools', 'check 1') sub.click() "
        "assert(menuRan == 'Run', 'menu OnClick') assert(f.Menu ~= nil and f.Menu.Items.Count == 1, 'check 2') "
        "local pm = createPopupMenu(f) local pi = createMenuItem(pm) pi.Caption = 'Copy' pm.Items.add(pi) f.PopupMenu = pm "
        "assert(pm.Items.Count == 1, 'check 3') "
        "local lb = createListBox(f) lb.Items.add('x') lb.Items.add('y') assert(lb.Items.Count == 2 and lb.Items[1] == 'y', 'check 4') "
        "lb.ItemIndex = 1 assert(lb.ItemIndex == 1, 'check 5') lb.Items.clear() assert(lb.Items.Count == 0, 'check 6') "
        "local cb = createComboBox(f) cb.Items.add('p') cb.Items.add('q') cb.ItemIndex = 1 assert(cb.Text == 'q', 'check 7') "
        "local od = createOpenDialog(f) od.Filter = 'Tables|*.CT|All files|*' od.InitialDir = '/tmp' assert(od.Filter:find('Tables'), 'check 8') "
        "local sd = createSaveDialog(f) sd.DefaultExt = 'CT' assert(sd.DefaultExt == 'CT', 'check 9') "
        "assert(getFormCount() >= 0 and type(getForm) == 'function', 'check 10') "
        "function WolfButtonClick(sender) _G.lfmClicked = sender.Caption end "
        "local form = createFormFromFile('" + lfmPath.toStdString() + "') "
        "assert(form.Caption == 'Wolf form!', form.Caption) assert(form.Button1.Caption == 'Go', 'check 11') "
        "assert(form.Edit1.Text == \"it's\", 'check 12') assert(form.List1.Items.Count == 2 and form.List1.Items[0] == 'one', 'check 13') "
        "assert(form.Combo1.Text == 'b', 'check 14') assert(form.Timer1.Interval == 250, 'check 15') assert(form.Inner.Caption == 'deep', 'check 16') "
        "form.Button1.doClick = nil "
        "f.destroy() form.destroy()";
    std::string tier2Error = engine.execute(tier2Script);
    // OnClick by name: click the LFM button for real.
    bool lfmEvent = engine.execute("local form = createFormFromFile('" + lfmPath.toStdString() + "') "
                                   "_G.lfmForm = form").empty();
    if (lfmEvent) {
        for (auto* w : QApplication::topLevelWidgets())
            if (auto* b = w->findChild<QPushButton*>("Button1")) b->click();
        lfmEvent = engine.execute("assert(lfmClicked == 'Go', tostring(lfmClicked)) lfmForm.destroy()").empty();
    }
    QFile::remove(lfmPath);
    bool tier2Gui = tier2Error.empty() && lfmEvent;
    printf("GUI Lua tier 2 (menus, lists, dialogs, LFM forms): %s %s\n", tier2Gui ? "OK" : "FAILED", tier2Error.c_str());
    printf("GUI Lua dot-call methods: %s, processMessages: %s\n", dotCalls ? "OK" : "FAILED", pumps ? "OK" : "FAILED");
    // A table's own forms (<Forms> in a .CT): a binary Lazarus form stream,
    // encoded as Cheat Engine keeps it, becomes the global UDF1 before the
    // table's Lua runs; its button's OnClick is a function the table defines.
    bool tableFormsOk = false;
    {
        auto ss = [](const std::string& v) { return std::string(1, char(v.size())) + v; };
        const std::string stream = "TPF0" + ss("TCEForm") + ss("UDF1") + ss("Caption") + "\x06" + ss("My trainer")
            + ss("ClientWidth") + "\x03\x2C\x01" + ss("OnClose") + "\x07" + ss("UDF1Close") + ss("Font.Height") + "\x02\xF4" + std::string(1, '\0')
            + ss("TCEButton") + ss("CEButton1") + ss("Caption") + "\x06" + ss("Infinite health")
            + ss("OnClick") + "\x07" + ss("CEButton1Click") + std::string(1, '\0') + std::string(1, '\0')
            + std::string(1, '\0');
        const auto encoded = ce::encodeTableFile(stream);
        const std::string forms = "<UDF1 Class=\"TCEForm\" Encoding=\"Ascii85\">" + encoded.value_or("") + "</UDF1>"
                                  "<Bad Class=\"TCEForm\" Encoding=\"Ascii85\">0000</Bad>";
        std::string problems;
        engine.setTableForms(forms);
        const int made = ce::createTableForms(engine.state(), forms, &problems);
        QPointer<QWidget> window;
        for (auto* w : QApplication::topLevelWidgets()) if (w->objectName() == "UDF1") window = w;
        const std::string luaError = engine.execute(
            "assert(UDF1 and UDF1.Caption == 'My trainer', 'UDF1') "
            "assert(UDF1.CEButton1.Caption == 'Infinite health', 'button') "
            "assert(not UDF1.Visible, 'hidden until shown') "
            "function CEButton1Click(sender) _G.tableFormClicked = sender.Caption end");
        if (window) if (auto* b = window->findChild<QPushButton*>("CEButton1")) b->click();
        const bool clicked = engine.execute("assert(tableFormClicked == 'Infinite health')").empty();
        // saveCurrentStateAsDesign: the form as it is now becomes the
        // table's UDF1, keeping what the state does not say (Font.Height).
        const bool unchanged = !engine.changedTableForms();
        const std::string designError = engine.execute(
            "UDF1.Caption = 'Renamed' UDF1.CEButton1.Caption = 'God mode' "
            "assert(UDF1.saveCurrentStateAsDesign() == true, 'saveCurrentStateAsDesign')");
        const auto savedForms = engine.changedTableForms();
        const auto savedList = savedForms ? ce::tableFormsFromXml(*savedForms) : std::vector<ce::TableForm>{};
        const auto savedText = savedList.size() == 2 ? ce::tableFormText(savedList[0]) : std::nullopt;
        const bool designOk = unchanged && designError.empty() && savedText && savedList[1].name == "Bad" &&
            savedText->find("Caption = 'Renamed'") != std::string::npos && savedText->find("'God mode'") != std::string::npos &&
            savedText->find("Font.Height = -12") != std::string::npos && savedText->find("OnClick = CEButton1Click") != std::string::npos;
        printf("GUI Lua a table form's saveCurrentStateAsDesign: %s %s\n", designOk ? "OK" : "FAILED",
               savedText ? (designOk ? "" : savedText->c_str()) : designError.c_str());
        // The next table's forms replace these.
        ce::createTableForms(engine.state(), "", nullptr);
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        tableFormsOk = made == 1 && problems.rfind("Bad: ", 0) == 0 && luaError.empty() && clicked && !window && designOk;
        if (!tableFormsOk) printf("  made %d, problems '%s', %s, clicked %d, closed %d\n", made, problems.c_str(), luaError.c_str(), clicked, !window);
    }
    printf("GUI Lua a table's own forms (UDF1 from <Forms>): %s\n", tableFormsOk ? "OK" : "FAILED");
    // A form saves itself as form text that reads back (saveToStream), and
    // saveToFile is a file write, blocked unless unsafe Lua is allowed.
    const std::string saveError = engine.execute(
        "local f = createForm(false) f.Caption = \"Saved 'form'\" f.Name = 'SaveForm' "
        "local b = createButton(f) b.Name = 'GoButton' b.Caption = 'Go' b.Left = 12 b.Top = 7 "
        "local p = createPanel(f) p.Name = 'Box' local e = createEdit(p) e.Name = 'Inner' e.Text = 'a#b' "
        "local c = createCheckBox(f) c.Name = 'Check' c.Caption = 'On' c.Checked = true "
        "local l = createListBox(f) l.Name = 'List' l.Items.add('one') l.Items.add('two') l.ItemIndex = 1 "
        "local m = createMemo(f) m.Name = 'Notes' m.Lines.Text = 'first\\nsecond' "
        "local s = createMemoryStream() f.saveToStream(s) assert(s.Size > 0, 'nothing written') "
        "local g = createFormFromStream(s) "
        "assert(g.Caption == \"Saved 'form'\", 'caption ' .. tostring(g.Caption)) "
        "assert(g.GoButton.Caption == 'Go' and g.GoButton.Left == 12 and g.GoButton.Top == 7, 'button') "
        "assert(g.Inner.Text == 'a#b', 'edit in a panel') assert(g.Check.Checked == true, 'check box') "
        "assert(g.List.Items.Count == 2 and g.List.Items[1] == 'two' and g.List.ItemIndex == 1, 'list') "
        "assert(g.Notes.Lines.Count == 2 and g.Notes.Lines[1] == 'second', 'memo') "
        "local ok, err = pcall(f.saveToFile, f, '/tmp/wolfce-should-not-exist.lfm') "
        "assert(not ok and tostring(err):find('blocked'), 'saveToFile not blocked: ' .. tostring(err)) "
        "f.destroy() g.destroy()");
    printf("GUI Lua a form saves itself as form text (saveToStream, saveToFile blocked): %s %s\n",
           saveError.empty() ? "OK" : "FAILED", saveError.c_str());
    // The last members of CE's classes added on 4 December 2026.
    const std::string lastMembersError = engine.execute(
        "local f = createForm(false) f.Width = 200 f.Height = 120 "
        "local c = createComboBox(f) c.Width = 150 local x = c.getExtraWidth() "
        "assert(type(x) == 'number' and x > 0 and x < 150, 'getExtraWidth ' .. tostring(x)) "
        "local fd = createFindDialog(f) assert(fd.OnHelp == nil, 'no help yet') "
        "local helped = function() end fd.OnFind = function() end fd.OnHelp = helped "
        "assert(fd.OnHelp == helped and fd.OnFind ~= nil, 'OnHelp kept apart from OnFind') "
        "local lv = createListView(f) lv.Columns.add().Caption = 'one' local two = lv.Columns.add() two.Caption = 'two' two.Width = 77 "
        "lv.Columns.setColumn(0, two) assert(lv.Columns[0].Caption == 'two' and lv.Columns[0].Width == 77, 'setColumn') "
        "local bmp = createBitmap() f.printToRasterImage(bmp) assert(bmp.Width == f.Width and bmp.Height == f.Height, 'printToRasterImage') "
        "assert(createDisassembler().syntaxhighlighting == false, 'syntaxhighlighting') "
        "local fa, why = f.fieldAddress('Caption') assert(fa == nil and why:find('Qt'), 'fieldAddress') "
        "local ms = createMemScan() assert(ms.Customtype == nil and not pcall(function() ms.Customtype = 5 end), 'Customtype') ms.destroy() "
        "fd.destroy() f.destroy()");
    printf("GUI Lua getExtraWidth, OnHelp, setColumn, printToRasterImage, syntaxhighlighting: %s %s\n",
           lastMembersError.empty() ? "OK" : "FAILED", lastMembersError.c_str());
    // Classes the audit measured from 4 December 2026: a bitmap's Canvas
    // draws on the bitmap, SynEdit's editing members, a diagram's blocks
    // and links.
    const std::string drawnError = engine.execute(
        "local bmp = createBitmap(20, 10) local c = bmp.Canvas assert(c ~= nil and bmp.getCanvas() ~= nil, 'Canvas') "
        "c.Brush.Color = 0x0000FF c.fillRect(0, 0, 20, 10) "
        "assert(bmp.getPixel(5, 5) == 0x0000FF, 'drawn on the bitmap: ' .. string.format('%x', bmp.getPixel(5, 5))) "
        "assert(bmp.PixelFormat == pf32bit, 'PixelFormat') bmp.PixelFormat = pf24bit "
        "assert(bmp.getPixel(5, 5) ~= 0x0000FF, 'a new format clears the image') "
        "bmp.TransparentColor = 0x00FF00 assert(bmp.getTransparentColor() == 0x00FF00, 'TransparentColor') "
        "local f = createForm(false) local s = createSynEdit(f) s.SelText = 'abc' "
        "assert(s.CanUndo == true and s.CanRedo == false, 'CanUndo') s.Undo() assert(s.Lines.Text == '' and s.CanRedo, 'Undo') "
        "s.Redo() assert(s.Lines.Text:find('abc'), 'Redo') s.ClearUndo() assert(not s.CanUndo, 'ClearUndo') "
        "s.SelectAll() assert(s.SelEnd == 3, 'SelEnd ' .. tostring(s.SelEnd)) s.ClearSelection() "
        "assert(s.CharWidth > 0 and s.LineHeight > 0 and s.Gutter.Width > 0, 'metrics') "
        "s.ReadOnly = true assert(s.ReadOnly, 'ReadOnly') s.MarkTextAsSaved() "
        "local d = createDiagram(f) local a, b = d.createBlock(), d.createBlock() "
        "a.X, a.Y, a.Width, a.Height = 0, 0, 50, 50 b.X, b.Y, b.Width, b.Height = 40, 40, 50, 50 "
        "assert(a.overlapsWith(b) and a:overlapsWith(b), 'overlapsWith') b.X = 200 assert(not a.overlapsWith(b), 'apart') "
        "assert(a.intersectsWithLine(-10, 25, 100, 25) and not a.intersectsWithLine(60, 0, 60, 100), 'intersectsWithLine') "
        "assert(a.Owner == d and a.BackgroundColor ~= nil, 'Owner') "
        "local l = d.addConnection(a, b) assert(l.OriginBlock == a and l.DestinationBlock == b and l.hasLinkToBlock(b), 'link ends') "
        "assert(#a.getLinks() == 1 and l.PointCount == 0, 'getLinks') l.addPoint(10, 20) l:addPoint(30, 40) "
        "assert(l.PointCount == 2 and l.getPointIndexAt(30, 41) == 1 and l.getPointIndexAt(99, 99) == -1, 'points') "
        "l.removeAllPoints() assert(l.PointCount == 0, 'removeAllPoints') "
        "local v = createVirtualStringTree(f) local r1, r2 = v.addChild(nil), v.addChild(nil) local c1 = v.addChild(r1) "
        "local col = v.Header.Columns.add('Name') local col2 = v.Header.Columns:add('Value') col2.Visible = false "
        "assert(v.Header.Columns.Count == 2 and v.Header.Columns[1] == col2 and col2.Index == 1 and col.Text == 'Name', 'header columns') "
        "assert(col.Visible and not col2.Visible and not col2.Options:find('coVisible'), 'column Visible') "
        "v.Header.AutoResize = true assert(v.Header.AutoResize and v.Header.Options:find('hoAutoResize'), 'AutoResize') "
        "local cb = createCECustomButton(f) assert(cb.ButtonDownColor == 0x20000000, 'button colour default') "
        "assert(v.getFirstChild(nil) == r1 and v.getNextSibling(r1) == r2 and v:getNextSibling(r2) == nil, 'siblings') "
        "assert(v.getFirstChild(r1) == c1 and v.getNodeParent(c1) == r1 and v.getNodeLevel(c1) == 1 and #v.enumChildren(r1) == 1, 'children') "
        "v.setNodeDataAsInteger(c1, 0x1234) assert(v.getNodeDataAsInteger(c1) == 0x1234 and v.getNodeData(c1)[1] == 0x34, 'data') "
        "v.setNodeData(c1, {1, 2}) assert(v.getNodeDataAsInteger(c1) == 0x201, 'setNodeData') "
        "v.FocusedNode = r2 assert(#v.enumSelectedNodes() == 1 and not v.nodeChecked(r2), 'selection') "
        "v.deleteSelectedNodes() assert(v.RootNodeCount == 1, 'deleteSelectedNodes') v.deleteNode(c1) assert(#v.enumChildren(r1) == 0, 'deleteNode') "
        "f.destroy()");
    printf("GUI Lua bitmap Canvas and PixelFormat, SynEdit editing, diagram blocks and links, VirtualStringTree nodes: %s %s\n",
           drawnError.empty() ? "OK" : "FAILED", drawnError.c_str());
    // CE's common control members: getX/setX accessors, Tag, children,
    // events read back, ModalResult closing the form, focus.
    const std::string commonError = engine.execute(
        "local f = createForm(false) f.show() local b = createButton(f) b.Name = 'OkButton' createLabel(f) "
        "b.setCaption('Go') assert(b.getCaption() == 'Go' and b.Caption == 'Go', 'accessors') "
        "local t = createTimer(nil, false) t.setInterval(25) assert(t.getInterval() == 25 and t.Interval == 25, 'timer') "
        "assert(b.getZzz == nil and b.setZzz == nil, 'no accessor for an unknown property') "
        "b.Tag = 42 assert(b.Tag == 42, 'Tag') "
        "local click = function() end b.OnClick = click assert(b.OnClick == click and b.getOnClick() == click, 'OnClick') "
        "assert(f.ControlCount == 2 and f.Control[0] ~= nil and f.getControl(1) ~= nil, 'Control') "
        "assert(f.findComponentByName('OkButton').Caption == 'Go', 'findComponentByName') "
        "assert(b.Owner ~= nil and type(b.ClassName) == 'string', 'Owner') "
        "local e = createEdit(f) e.setFocus() assert(type(e.focused()) == 'boolean', 'focus') "
        "b.ModalResult = mrOK assert(b.ModalResult == mrOK) b.doClick() assert(f.ModalResult == mrOK, 'ModalResult') "
        "t.destroy()");
    const bool commonOk = commonError.empty();
    // showModal waits for the form: a button with ModalResult closes it with
    // that result; a form closed otherwise gives mrCancel.
    auto clickLater = [](const char* name) {
        QTimer::singleShot(150, [name]() {
            for (auto* top : QApplication::topLevelWidgets())
                if (auto* b = top->findChild<QPushButton*>(name)) { b->click(); return; }
        });
    };
    clickLater("modalOk");
    const std::string modalError = engine.execute(
        "local f = createForm(false) local b = createButton(f) b.Name = 'modalOk' b.ModalResult = mrOK "
        "local t0 = os.clock() local r = f.showModal() assert(r == mrOK, 'result ' .. tostring(r)) "
        "local g = createForm(false) local t = createTimer(g, false) t.Interval = 100 t.OnTimer = function() t.Enabled = false g.close() end "
        "t.Enabled = true assert(g.showModal() == mrCancel, 'closed without a result')");
    const bool modal = modalError.empty();
    printf("GUI Lua showModal waits and returns the ModalResult: %s %s\n", modal ? "OK" : "FAILED", modalError.c_str());
    // CE's class tests on GUI objects: a form and a button are WinControls, a
    // label only a Control, a timer and a menu item only Components.
    const std::string inheritsError = engine.execute(
        "local f = createForm(false) local b = createButton(f) local l = createLabel(f) local t = createTimer(f, false) "
        "assert(inheritsFromObject(f) and inheritsFromComponent(f) and inheritsFromControl(f) and inheritsFromWinControl(f), 'form') "
        "assert(inheritsFromWinControl(b), 'button') "
        "assert(inheritsFromControl(l) and not inheritsFromWinControl(l), 'label') "
        "assert(inheritsFromComponent(t) and not inheritsFromControl(t), 'timer') "
        "assert(not inheritsFromComponent(createStringList()) and inheritsFromObject(createStringList()), 'string list') "
        "assert(not inheritsFromObject(5) and not inheritsFromControl('x'), 'plain values') f.destroy()");
    const bool inherits = inheritsError.empty();
    printf("GUI Lua inheritsFrom*: %s %s\n", inherits ? "OK" : "FAILED", inheritsError.c_str());
    // More of CE's GUI functions: dialogs, fonts, form notifications, the
    // main window's timers and Application, taskbar progress.
    QMainWindow appForm;
    appForm.setWindowTitle("Wolf CE test");
    auto* freezeTimer = new QTimer(&appForm);
    freezeTimer->setObjectName("ceFreezeTimer");
    freezeTimer->setInterval(100);
    ce::setLuaMainForm(&appForm);
    int progressStateSeen = -1;
    double progressSeen = -1;
    ce::setLuaProgressHandler([&](int state, double fraction) { progressStateSeen = state; progressSeen = fraction; });
    const std::string moreGuiError = engine.execute(
        "local d = createSelectDirectoryDialog() d.InitialDir = '/tmp' assert(d.InitialDir == '/tmp', 'directory dialog') "
        "local c = createColorDialog() c.Color = 0x0000FF assert(c.Color == 0x0000FF, 'color dialog') "
        "local fd = createFindDialog() fd.FindText = 'health' fd.Options = 4 "
        "assert(fd.FindText == 'health' and fd.Options == 4, 'find dialog') "
        "local found = false fd.OnFind = function() found = true end "
        "local font = createFont() font.Size = 21 font.Color = 0x00FF00 "
        "local f = createForm(false) local l = createLabel(f) l.Font = font "
        "assert(l.Font.Size == 21 and l.Font.Color == 0x00FF00, 'font assigned') "
        "local removed, activeForms = 0, 0 "
        "local r = registerFormRemoveNotification(function(form) removed = removed + 1 end) "
        "local a = registerActiveFormChangeNotification(function(form) activeForms = activeForms + 1 end) "
        "local ac = registerActiveControlChangeNotification(function(control) end) "
        "f.show() f.close() assert(removed == 1, 'remove notification ' .. removed) "
        "unregisterFormRemoveNotification(r) unregisterActiveFormChangeNotification(a) "
        "unregisterActiveControlChangeNotification(ac) "
        "local g = createForm(false) g.show() g.close() assert(removed == 1, 'unregistered') "
        "local t = getFreezeTimer() assert(t and t.Interval == 100, 'freeze timer') "
        "assert(not pcall(t.destroy), 'the freeze timer stays') assert(getUpdateTimer() == nil, 'no update timer here') "
        "local app = getApplication() assert(app.Title == 'Wolf CE test', 'title') app.Title = 'Renamed' "
        "assert(app.Title == 'Renamed' and type(app.processMessages) == 'function', 'application') "
        "setProgressValue(1, 4) setProgressState(4) "
        "assert(type(createMemoryView) == 'function' and type(closeCE) == 'function' and "
        "type(hideAllCEWindows) == 'function' and type(unhideMainCEwindow) == 'function', 'present') "
        "assert(loadFontFromStream(createStringStream('not a font')) == nil, 'not a font') "
        "assert(not pcall(loadFontFromStream, createStringStream('')), 'empty stream') "
        "_G.wolfFindDialogFound = function() return found end");
    QPushButton* findButton = nullptr;
    for (auto* w : QApplication::topLevelWidgets())
        if (w->objectName() == "ceFindDialog") findButton = w->findChild<QPushButton*>("ceFindButton");
    if (findButton) findButton->click();
    const bool findClicked = findButton && engine.execute("assert(wolfFindDialogFound(), 'OnFind')").empty();
    const bool moreGui = moreGuiError.empty() && findClicked && appForm.windowTitle() == "Renamed" &&
                         progressStateSeen == 4 && progressSeen == 0.25;
    printf("GUI Lua dialogs, fonts, form notifications, timers, Application, progress: %s %s\n",
           moreGui ? "OK" : "FAILED", moreGuiError.c_str());
    ce::setLuaProgressHandler({});
    ce::setLuaMainForm(nullptr);

    // Image, Picture and the graphics (PNG, Jpeg, Icon), Calendar, SynEdit.
    const std::string imagesError = engine.execute(
        "local png = createPNG(4, 2) assert(png.Width == 4 and png.Height == 2, 'png size') "
        "assert(png.ClassName == 'TPortableNetworkGraphic' and createJpeg(2, 2).ClassName == 'TJPEGImage' and "
        "createIcon(1, 1).ClassName == 'TIcon', 'graphic classes') "
        "png.setPixel(0, 0, 0x0000FF) assert(png.getPixel(0, 0) == 0x0000FF, 'pixel') "
        "local ms = createMemoryStream() assert(png.saveToStream(ms), 'saveToStream') "
        "ms.Position = 0 local pic = createPicture() assert(pic.loadFromStream(ms, '.png'), 'loadFromStream') "
        "assert(pic.Width == 4 and pic.Height == 2 and pic.PNG.getPixel(0, 0) == 0x0000FF, 'picture from stream') "
        "assert(pic.loadFromStream(createStringStream('not a picture')) == false, 'not a picture') "
        "assert(not pcall(pic.loadFromStream, 'text'), 'not a stream') "
        "local form = createForm(false) wolfImageForm = form "
        "local img = createImage(form) img.Name = 'wolfImage' img.Width = 40 img.Height = 40 "
        "assert(img.ClassName == 'TImage' and img.Picture.Width == 0, 'empty image') "
        "img.Picture = pic assert(img.Picture.Width == 4, 'picture assigned') "
        "img.Picture.PNG.setPixel(1, 0, 0x00FF00) assert(img.getPicture().Bitmap.getPixel(1, 0) == 0x00FF00, 'shared image') "
        "assert(pic.PNG.getPixel(1, 0) ~= 0x00FF00, 'assigned as a copy') "
        "img.Stretch = true img.Proportional = true img.Center = true "
        "assert(img.Stretch and img.getStretch() and img.Proportional and img.Center, 'image flags') "
        "img.setTransparent(true) assert(img.Transparent, 'transparent') "
        "local copy = createPicture() copy.assign(img.Picture) assert(copy.Height == 2, 'assign') "
        "copy.Graphic = createPNG(3, 3) assert(copy.Width == 3, 'Graphic =') "
        "local cal = createCalendar(form) cal.Date = '2026-11-20' "
        "assert(cal.Date == '2026-11-20' and cal.DateTime == 46346, 'calendar ' .. cal.DateTime) "
        "cal.DateTime = 46347 assert(cal.Date == '2026-11-21', 'DateTime =') "
        "assert(type(cal.getDateLocalFormat()) == 'string' and cal.ClassName == 'TCalendar', 'local format') "
        "assert(not pcall(function() cal.Date = '20/11/2026' end), 'bad date') "
        "local se = createSynEdit(form, 1) se.Text = 'mov eax,1' "
        "assert(se.Text == 'mov eax,1' and se.Mode == 1 and se.ClassName == 'TSynEdit', 'synedit')");
    ce::LuaImageWidget* imageWidget = nullptr;
    for (auto* w : QApplication::allWidgets())
        if (w->objectName() == "wolfImage") imageWidget = dynamic_cast<ce::LuaImageWidget*>(w);
    // 4x2 stretched into 40x40, keeping its shape, centered: 40x20 at y 10.
    const bool imageDrawn = imageWidget && imageWidget->targetRect(QSize(40, 40)) == QRect(0, 10, 40, 20);
    const bool images = imagesError.empty() && imageDrawn;
    printf("GUI Lua Image, Picture, PNG/Jpeg/Icon, Calendar, SynEdit: %s %s%s\n", images ? "OK" : "FAILED",
           imagesError.c_str(), imageDrawn ? "" : " (image placement)");
    engine.execute("wolfImageForm.destroy()");
    // PaintBox (OnPaint once per need, not per repaint), ColorBox, ImageList.
    std::string drawControlsError = engine.execute(
        "local form = createForm(true) wolfControlsForm = form form.Width = 200 form.Height = 200 "
        "wolfPaints = 0 "
        "local box = createPaintBox(form) wolfPaintBox = box box.Width = 50 box.Height = 50 "
        "box.OnPaint = function(sender) wolfPaints = wolfPaints + 1 "
        "  sender.Canvas.setPenColor(0x0000FF) sender.Canvas.drawLine(0, 0, 49, 49) end "
        "assert(box.OnPaint ~= nil and box.Canvas ~= nil, 'paint box') form.show() "
        "local colors = createColorBox(form) "
        "assert(colors.Selected == 0 and colors.Items.Count == 16, 'color box ' .. colors.Selected) "
        "colors.Selected = 0x0000FF assert(colors.Text == 'Red' and colors.Selected == 0xFF, 'red') "
        "colors.Selected = 0x123456 assert(colors.Text == 'Custom' and colors.Selected == 0x123456 and colors.Items.Count == 17, 'custom') "
        "local list = createImageList(form) "
        "local a, b = createPNG(2, 2), createPNG(3, 3) "
        "assert(list.Add(a) == 0 and list:Add(b) == 1 and list.Count == 2, 'image list add') "
        "assert(list.getBitmap(1) == b and list:getBitmap(5) == nil, 'image list get') "
        "list.Delete(0) assert(list.Count == 1 and list.getBitmap(0) == b, 'image list delete') "
        "list.Clear() assert(list.Count == 0, 'image list clear')");
    for (int i = 0; i < 30; ++i) { QApplication::processEvents(); QThread::msleep(10); }
    int paintsAfterShow = 0, paintsAfterRepaint = 0;
    if (auto v = engine.evalToString("return tostring(wolfPaints)")) paintsAfterShow = std::atoi(v->c_str());
    engine.execute("wolfPaintBox.Repaint()");
    for (int i = 0; i < 30; ++i) { QApplication::processEvents(); QThread::msleep(10); }
    if (auto v = engine.evalToString("return tostring(wolfPaints)")) paintsAfterRepaint = std::atoi(v->c_str());
    const bool drawControlsOk = drawControlsError.empty() && paintsAfterShow >= 1 && paintsAfterShow <= 2 &&
                            paintsAfterRepaint == paintsAfterShow + 1;
    printf("GUI Lua PaintBox, ColorBox, ImageList: %s %s (paints %d then %d)\n", drawControlsOk ? "OK" : "FAILED",
           drawControlsError.c_str(), paintsAfterShow, paintsAfterRepaint);
    // CE's TCanvas: Pen, Brush and Font objects, corners for rectangles,
    // moveTo/lineTo, textOut, pixels, pictures, accessors.
    const std::string canvasError = engine.execute(
        "local c = wolfPaintBox.Canvas "
        "c.Brush.Color = 0x0000FF c.fillRect(0, 0, 10, 10) "
        "assert(c.getPixel(5, 3) == 0x0000FF and c.getPixel(12, 3) ~= 0x0000FF, 'fillRect by corners') "
        "c.Pen.Color = 0x00FF00 c.Pen.Width = 1 c.moveTo(20, 0) c.lineTo(20, 9) "
        "assert(c.getPixel(20, 5) == 0x00FF00, 'lineTo') local px, py = c.getPenPosition() assert(px == 20 and py == 9, 'pen position') "
        "c.setPixel(30, 30, 0xABCDEF) assert(c.getPixel(30, 30) == 0xABCDEF, 'setPixel') "
        "c.Brush.Style = 1 assert(c.Brush.Style == 1, 'bsClear') c.Brush.Style = 0 "
        "c.Font.Size = 12 c.Font.Color = 0xFFFFFF c.Font.Style = '[fsBold]' "
        "assert(c.Font.Size == 12 and c.Font.Style == '[fsBold]' and c.getFont().Color == 0xFFFFFF, 'font') "
        "assert(c.getTextWidth('Wolf') > 0 and c.getTextHeight('Wolf') > 0, 'text size') c.textOut(0, 20, 'Wolf') "
        "c.Pen.setColor(0x123456) assert(c.Pen.getColor() == 0x123456 and c.Pen.Color == 0x123456, 'pen accessor') "
        "c.Brush.Color = 0x00FFFF c.floodFill(40, 10) assert(c.getPixel(45, 5) == 0x00FFFF, 'floodFill') "
        "c.rectangle(0, 0, 49, 49) c.roundRect(2, 2, 20, 20, 4, 4) c.ellipse(5, 5, 15, 15) "
        "c.gradientFill(0, 0, 10, 10, 0, 0xFFFFFF, 1) c.drawFocusRect({Left=1, Top=1, Right=9, Bottom=9}) "
        "local png = createPNG(4, 4) c.draw(0, 0, png) c.stretchDraw({Left=0, Top=0, Right=8, Bottom=8}, png) "
        "local r = c.getClipRect() assert(r.Right == c.Width and r.Bottom == c.Height and c.getWidth() == c.Width, 'clip rect') "
        "assert(not pcall(function() c.Pen.Bogus = 1 end), 'unknown pen property')");
    printf("GUI Lua Canvas (CE's TCanvas members): %s %s\n", canvasError.empty() ? "OK" : "FAILED", canvasError.c_str());
    // CE's TListView in report style: columns, items with sub-items,
    // selection, check boxes, events, accessors.
    const std::string listViewError = engine.execute(
        "local f = createForm(false) local lv = createListView(f) lv.ViewStyle = vsReport or 3 lv.RowSelect = true "
        "local c1 = lv.Columns.add() c1.Caption = 'Name' c1.Width = 120 local c2 = lv.Columns:add() c2.Caption = 'Value' "
        "assert(lv.Columns.Count == 2 and lv.Columns[1].Caption == 'Value' and lv.Columns[0].Width == 120, 'columns') "
        "local it = lv.Items.add() it.Caption = 'Health' it.SubItems.add('100') "
        "local it2 = lv.Items:add() it2.Caption = 'Gold' it2.SubItems.Text = '5000' "
        "assert(lv.Items.Count == 2 and lv.Items[0].Caption == 'Health' and lv.Items[0].SubItems[0] == '100', 'items') "
        "assert(it2.SubItems.Count == 1 and it2.SubItems[0] == '5000' and it2.Index == 1 and it.getCaption() == 'Health', 'sub items') "
        "selected = nil lv.OnSelectItem = function(sender, item, on) selected = item and item.Caption end "
        "lv.ItemIndex = 1 assert(lv.ItemIndex == 1 and lv.Selected == it2 and selected == 'Gold', 'selection') "
        "it.Selected = true assert(lv.Selected == it, 'select an item') "
        "lv.Checkboxes = true it.Checked = true assert(it.Checked and not it2.Checked, 'check boxes') "
        "it.Data = 42 assert(it.Data == 42 and lv.Items.Item[1].Caption == 'Gold', 'data') "
        "lv.beginUpdate() lv.Items.delete(0) lv.endUpdate() assert(lv.Items.Count == 1 and lv.Items[0].Caption == 'Gold', 'delete') "
        "assert(not pcall(function() return it.Caption end), 'a deleted item is refused') "
        "assert(lv.getItems().Count == 1 and lv.getColumns().Count == 2, 'accessors') "
        "lv.Items.clear() assert(lv.Items.Count == 0 and lv.Selected == nil, 'clear') "
        "local old = lv.Items.add('Legacy') assert(old.Caption == 'Legacy', 'add with a caption') f.destroy()");
    printf("GUI Lua ListView (CE's report list view): %s %s\n", listViewError.empty() ? "OK" : "FAILED", listViewError.c_str());
    const std::string treeNodeError = engine.execute(
        "local f = createForm(false) local tv = createTreeView(f) local root = tv.Items.add('root') "
        "local a = root.add('a') local b = root.add('b') "
        "assert(root.Count == 2 and root.getLastChild() == b and b.getPrevSibling() == a, 'children') "
        "assert(root.getNext() == a and a.getNext() == b and b.getPrev() == a and root.getPrev() == nil, 'tree order') "
        "a.ImageIndex = 3 assert(a.ImageIndex == 3 and b.ImageIndex == -1, 'image index') "
        "assert(a.getText() == 'a' and root.getCount() == 2, 'accessors') "
        "local r = a.getDisplayRect() assert(type(r.Left) == 'number' and r.Bottom >= r.Top, 'display rect') "
        "b.MultiSelected = true assert(b.MultiSelected, 'multi selected') f.destroy()");
    printf("GUI Lua TreeNode members: %s %s\n", treeNodeError.empty() ? "OK" : "FAILED", treeNodeError.c_str());
    std::string smallMembersError = engine.execute(
        "local f = createForm(false) smallForm = f firstShows = 0 creates = 0 "
        "local t = f.registerFirstShowCallback(function(sender) firstShows = firstShows + 1 end) "
        "f.registerCreateCallback(function() creates = creates + 1 end) "
        "local gone = f.registerFirstShowCallback(function() firstShows = firstShows + 100 end) f.unregisterFirstShowCallback(gone) "
        "local pb = createProgressBar(f) pb.Min = 0 pb.Max = 25 pb.Position = 0 pb.stepIt() assert(pb.Position == 10 and pb.Step == 10, 'stepIt') "
        "pb.Step = 20 pb.stepIt() assert(pb.Position == 25, 'stepIt stays in range') pb.stepBy(-5) assert(pb.Position == 20, 'stepBy') "
        "pb.setPosition2(3) assert(pb.Position == 3, 'setPosition2') "
        "local rg = createRadioGroup(f) rg.Items.add('a') rg.Items.add('b') rg.Items.add('c') rg.Columns = 2 "
        "assert(rg.Columns == 2 and rg.getRows() == 2 and rg.getColumns() == 2, 'radio columns') "
        "local pc = createPageControl(f) local p1 = pc.addTab() local p2 = pc.addTab() "
        "assert(pc.Page[1] == p2 and pc.Page[5] == nil, 'Page[]') pc.ShowTabs = false assert(pc.ShowTabs == false, 'ShowTabs') "
        "assert(type(pc.tabRect(0).Left) == 'number', 'tabRect') "
        "local tv = createTreeView(f) local a = tv.Items.add('a') local c = tv.Items.add('c') local b = tv.Items.insert(c, 'b') "
        "local d = tv.Items.insertBehind(c, 'd') assert(tv.Items.getCount() == 4 and tv.Items[1] == b and tv.Items[3] == d, 'insert') "
        "assert(tv.Items.getFirstVisibleNode() == a and tv.Items.getLastVisibleNode() == d, 'visible nodes') "
        "local lv = createListView(f) local col = lv.Columns.add() col.setCaption('C') col.setWidth(80) col.setAutosize(false) "
        "assert(col.Caption == 'C' and col.Width == 80, 'column setters ' .. tostring(col.Caption) .. ' ' .. tostring(col.Width)) local it = lv.Items.add() it.setCaption('x') "
        "assert(it.Caption == 'x' and type(it.displayRect().Top) == 'number', 'item setters') "
        "local s = createStructure('S') local e = s.addElement() e.Offset = 4 local copy = s.clone() "
        "assert(copy.Count == 1 and copy.getElement(0).Offset == 4 and copy.getElement(0) ~= e, 'clone') "
        "assert(s.getElementByOffsetExact(4) == e and s.getElementByOffsetExact(5) == nil and s.Internal == false, 'exact') "
        "f.show()");
    for (int i = 0; i < 20; ++i) { QApplication::processEvents(); QThread::msleep(10); }
    if (smallMembersError.empty())
        smallMembersError = engine.execute("assert(firstShows == 1 and creates == 1, 'form callbacks ' .. firstShows .. ' ' .. creates) "
                                           "smallForm.show() smallForm.hide() smallForm.show() smallForm.destroy()");
    for (int i = 0; i < 5; ++i) QApplication::processEvents();
    if (smallMembersError.empty())
        smallMembersError = engine.execute("assert(firstShows == 1, 'first show runs once')");
    printf("GUI Lua smaller CE members (ProgressBar, RadioGroup, PageControl, TreeNodes, ListView setters, structures, form callbacks): %s %s\n",
           smallMembersError.empty() ? "OK" : "FAILED", smallMembersError.c_str());
    engine.execute("wolfControlsForm.destroy()");
    // A CE thread that loops with sleep runs from the GUI's event loop: the
    // window keeps running, the thread ticks, Terminated ends it.
    bool threadsOk = engine.execute("guiTicks = 0 guiThread = createThread(function(t) "
                                    "while not t.Terminated do guiTicks = guiTicks + 1 sleep(5) end end)").empty();
    {
        // Pumped until the thread has ticked ten times (a few seconds at most
        // on a busy machine), then until it has finished.
        QElapsedTimer pump;
        pump.start();
        int events = 0;
        auto ticked = [&] { return engine.execute("assert(guiTicks >= 10)").empty(); };
        while (pump.elapsed() < 5000 && !(events > 10 && ticked())) { QApplication::processEvents(QEventLoop::AllEvents, 5); ++events; }
        threadsOk = threadsOk && events > 10 && engine.execute("assert(guiTicks >= 10, 'ticks ' .. guiTicks)").empty();
        engine.execute("guiThread.terminate()");
        pump.restart();
        auto finished = [&] { return engine.execute("assert(guiThread.Finished)").empty(); };
        while (pump.elapsed() < 5000 && !finished()) QApplication::processEvents(QEventLoop::AllEvents, 5);
        threadsOk = threadsOk && engine.execute("assert(guiThread.Finished, 'finished')").empty();
    }
    printf("GUI Lua threads run from the event loop: %s\n", threadsOk ? "OK" : "FAILED");
    const bool common = commonOk && modal && inherits && moreGui && threadsOk && images && drawControlsOk;
    printf("GUI Lua common control members (accessors, Tag, Control[], ModalResult): %s %s\n",
           common ? "OK" : "FAILED", commonError.c_str());
    // createComponentClass in the window's Lua: a control on a form by its class name.
    const std::string componentError = engine.execute(
        "local f = createForm(false) local b = createComponentClass('TButton', f) "
        "b.Caption = 'From a class name' assert(b.Caption == 'From a class name') "
        "local names = getPropertyList(b) local seen = {} for i = 0, names.Count - 1 do seen[names[i]] = true end "
        "assert(seen.Caption and seen.Width, 'property list') names.destroy() f.destroy()");
    printf("createComponentClass and getPropertyList on a window control: %s %s\n", componentError.empty() ? "OK" : "FAILED",
           componentError.c_str());
    // The table check counts these as present (wolfce-cli lacks them): each
    // must be a global in the window's Lua.
    std::string notGlobal;
    for (const auto& name : ce::guiLuaGlobals())
        if (!engine.execute("assert(_G['" + name + "'] ~= nil)").empty()) notGlobal += name + " ";
    printf("every name the table check counts as a window Lua global is one: %s %s\n", notGlobal.empty() ? "OK" : "FAILED",
           notGlobal.c_str());
    // Batch 15: the Auto Assembler and Lua engine windows are real windows here.
    const std::string windowsError = engine.execute(
        "local aa = createAutoAssemblerForm('nop') assert(aa.Assemblescreen.Lines.Text:find('nop'), 'AA text') "
        "aa.Width = 500 assert(aa.Width == 500, 'form width') aa.Caption = 'AA' assert(aa.Caption == 'AA') "
        "local e = createLuaEngine() e.mScript.Lines.Text = 'print(6*7)' "
        "e.mOutput.Lines.add('one') e.mOutput.Lines.add('two') "
        "assert(e.mOutput.Lines.Count == 2 and e.mOutput.Lines[1] == 'two' and e.cbShowOnPrint.Checked ~= nil, 'Lua engine controls') "
        "aa.destroy() e.destroy()");
    printf("createAutoAssemblerForm and createLuaEngine as windows: %s %s\n", windowsError.empty() ? "OK" : "FAILED",
           windowsError.c_str());
    // Batch 17: a Markdown viewer and CE's custom button.
    const std::string batch17Error = engine.execute(
        "local f = createForm(false) local v = createMarkDownViewer(f) "
        "v.Lines.Text = '# Title\\n\\nSome *text*' assert(v.Lines.Count == 3 and v.Lines[0] == '# Title', 'markdown lines') "
        "local b = createCECustomButton(f) b.Caption = 'Go' b.RoundingX = 9 b.ButtonColor = 0x00FF00 "
        "assert(b.Caption == 'Go' and b.RoundingX == 9 and b.ButtonColor == 0x00FF00, 'custom button') "
        "local painted = 0 b.FramesPerSecond = 100 b.OnPaint = function() painted = painted + 1 end "
        "b.startAnimatorTimer() b.stopAnimatorTimer() f.destroy()");
    printf("createMarkDownViewer and createCECustomButton: %s %s\n", batch17Error.empty() ? "OK" : "FAILED",
           batch17Error.c_str());
    // Lua Studio: a breakpoint stops the script with the stack, locals and
    // the stopped line; evaluate, step over, then continue to the end.
    std::string studioError;
    {
        ce::gui::LuaStudio studio(&engine);
        studio.show();
        studio.setScriptForTest("local bonus = 10\n"
                                "local function add(a, b)\n"
                                "  local sum = a + b + bonus\n"
                                "  return sum\n"
                                "end\n"
                                "studioResult = add(1, 2)\n"
                                "print('done ' .. studioResult)\n");
        studio.toggleBreakpointForTest(3);
        int step = 0;
        std::function<void()> drive = [&]() {
            if (!studio.stoppedForTest()) { QTimer::singleShot(10, drive); return; }
            if (step == 0) {
                if (studio.executionLineForTest() != 3) studioError += "line " + std::to_string(studio.executionLineForTest()) + "; ";
                if (!studio.stackTextForTest().startsWith("add Lua Studio:3")) studioError += "stack: " + studio.stackTextForTest().toStdString() + "; ";
                if (studio.localsTextForTest() != "a=1 b=2 bonus=10") studioError += "locals: " + studio.localsTextForTest().toStdString() + "; ";
                studio.evaluateForTest("a + b * bonus");
                if (const QByteArray dir = qgetenv("WOLFCE_SCREENSHOT_DIR"); !dir.isEmpty())
                    studio.grab().save(QString::fromLocal8Bit(dir) + "/lua-studio-stopped.png");
                if (!studio.outputTextForTest().contains("a + b * bonus = 21")) studioError += "evaluate; ";
                ++step;
                studio.actForTest(ce::LuaDebugAction::StepOver);
                QTimer::singleShot(10, drive);
            } else if (step == 1) {
                if (studio.executionLineForTest() != 4) studioError += "after step over: line " + std::to_string(studio.executionLineForTest()) + "; ";
                ++step;
                studio.actForTest(ce::LuaDebugAction::Continue);
            }
        };
        QTimer::singleShot(10, drive);
        studio.runForTest();
        if (step != 2) studioError += "stopped " + std::to_string(step) + " times; ";
        if (!studio.outputTextForTest().contains("done 13")) studioError += "output: " + studio.outputTextForTest().toStdString() + "; ";
        if (studio.executionLineForTest() != 0 || studio.stoppedForTest()) studioError += "still marked as stopped; ";
        // Stop from the first line: the script ends with the debugger's error.
        QTimer::singleShot(10, [&]() { studio.actForTest(ce::LuaDebugAction::Stop); });
        studio.toggleBreakpointForTest(3);
        studio.toggleBreakpointForTest(1);
        studio.runForTest();
        if (!studio.outputTextForTest().contains("stopped in the Lua debugger")) studioError += "stop; ";

        // In place: a breakpoint in the table's own script stops when a
        // cheat calls into it (here a plain execute), and Lua Studio shows
        // that script at the line.
        engine.evalToString("function studioTableHeal(n)\n"
                            "  local healed = n * 2\n"
                            "  return healed\n"
                            "end\n", "=Table Lua Script");
        studio.showScriptForTest("=Table Lua Script");
        studio.toggleBreakpointForTest(2);
        studio.showScriptForTest("");   // back to the scratch script: the table's breakpoint stays
        bool inPlace = false;
        QTimer::singleShot(10, [&]() {
            inPlace = studio.stoppedForTest() && studio.shownScriptForTest() == "=Table Lua Script" &&
                      studio.executionLineForTest() == 2 && studio.localsTextForTest() == "n=5";
            if (!inPlace) studioError += "in place: " + studio.shownScriptForTest() + " line " +
                                         std::to_string(studio.executionLineForTest()) + " " + studio.localsTextForTest().toStdString() + "; ";
            studio.actForTest(ce::LuaDebugAction::Continue);
        });
        const std::string healed = engine.execute("assert(studioTableHeal(5) == 10)");
        if (!healed.empty() || !inPlace) studioError += "table script: " + healed + "; ";
        // The profiler: the table's function called three times shows with its count.
        studio.showScriptForTest("=Table Lua Script");
        studio.toggleBreakpointForTest(2);   // off again
        studio.profileForTest(true);
        engine.execute("for i = 1, 3 do studioTableHeal(i) end");
        studio.profileForTest(false);
        if (!studio.profileTextForTest().contains("studioTableHeal 3")) studioError += "profile: " + studio.profileTextForTest().toStdString() + "; ";

        // Check: a function this build lacks, and a syntax error, by line.
        studio.showScriptForTest("");
        studio.setScriptForTest("local x = 1\nprint(x)\nnoSuchFunctionHere(x)\n");
        if (studio.checkScript() != 1 || !studio.outputTextForTest().contains("line 3: noSuchFunctionHere is not a function"))
            studioError += "check missing: " + studio.outputTextForTest().toStdString() + "; ";
        studio.setScriptForTest("local y = 1\nif y then\nprint(y)\n");
        if (studio.checkScript() != 1 || !studio.outputTextForTest().contains("Check: line 4:"))
            studioError += "check syntax: " + studio.outputTextForTest().right(300).toStdString() + "; ";
        studio.setScriptForTest("print(1)\n");
        if (studio.checkScript() != 0) studioError += "check clean; ";

        // A conditional breakpoint with a watch, then the table's script
        // edited in place and saved to the table.
        studio.showScriptForTest("");
        studio.setScriptForTest("local total = 0\n"
                                "for i = 1, 5 do\n"
                                "  total = total + i\n"
                                "end\n");
        studio.toggleBreakpointForTest(1);   // the earlier stop's breakpoint, off
        studio.setConditionForTest(3, "i == 4");
        studio.addWatchForTest("total * 2");
        int stops = 0;
        QString watched;
        std::function<void()> conditional = [&]() {
            if (!studio.stoppedForTest()) { QTimer::singleShot(10, conditional); return; }
            ++stops;
            if (stops == 1) watched = studio.watchTextForTest();
            studio.actForTest(ce::LuaDebugAction::Continue);
            if (stops < 10) QTimer::singleShot(10, conditional);
        };
        QTimer::singleShot(10, conditional);
        studio.runForTest();
        if (stops != 1 || watched != "total * 2=12") studioError += "condition: " + std::to_string(stops) + " " + watched.toStdString() + "; ";
        QString edited;
        QObject::connect(&studio, &ce::gui::LuaStudio::tableScriptEdited, [&](const QString& script) { edited = script; });
        studio.showScriptForTest("=Table Lua Script");
        const bool editable = studio.editableForTest();
        studio.setScriptForTest("-- edited in Lua Studio\n");
        studio.saveToTableForTest();
        if (!editable || edited != "-- edited in Lua Studio\n" || engine.chunkText("=Table Lua Script").value_or("") != "-- edited in Lua Studio\n")
            studioError += "table script edit; ";
    }
    // Members of CE's Edit, Memo, CheckBox, Panel, Form, Treeview and
    // WinControl classes (from CE's class list): selection, text options,
    // check states, key events and kept options.
    std::string memberError = engine.execute(
        "local f=createForm(false) f.Name='ceMemberForm' memberForm=f "
        "local e=createEdit(f) e.Name='ceMemberEdit' e.Text='hello world' "
        "e.SelStart=6 e.SelLength=5 assert(e.SelText=='world' and e.SelStart==6 and e.SelLength==5, 'edit selection '..e.SelText) "
        "e.SelText='there' assert(e.Text=='hello there', 'SelText '..e.Text) e.selectAll() assert(e.SelLength==11, 'selectAll') "
        "e.clearSelection() assert(e.SelLength==0, 'clearSelection') "
        "e.PasswordChar='*' assert(e.PasswordChar=='*', 'PasswordChar') e.PasswordChar='' assert(e.PasswordChar=='', 'PasswordChar off') "
        "e.Alignment=1 assert(e.Alignment==1, 'Alignment') "
        "keys={} e.OnKeyPress=function(s,k) keys[#keys+1]=k if k=='a' then return 'b' end if k=='x' then return nil end return k end "
        "e.OnKeyDown=function(s,k) keys.down=k return k end "
        "assert(type(e.OnKeyPress)=='function' and type(e.getOnKeyPress())=='function', 'event read back') "
        "local m=createMemo(f) m.Lines.Text='one' m.append('two') assert(m.Lines.Count==2, 'append '..m.Lines.Count) "
        "m.WordWrap=false assert(m.WordWrap==false, 'WordWrap') m.WantTabs=true assert(m.WantTabs, 'WantTabs') "
        "m.WantReturns=false assert(m.WantReturns==false, 'WantReturns') m.Scrollbars=ssVertical or 2 assert(m.Scrollbars==2, 'Scrollbars') "
        "m.SelStart=0 m.SelLength=3 assert(m.SelText=='one', 'memo selection') "
        "local c=createCheckBox(f) c.AllowGrayed=true c.State=2 assert(c.State==2 and c.AllowGrayed, 'grayed') "
        "c.State=1 assert(c.Checked and c.State==1, 'State') "
        "local p=createPanel(f) assert(p.Alignment==2 and p.BevelOuter==2, 'panel defaults') p.BevelOuter=0 p.BevelWidth=3 "
        "assert(p.BevelOuter==0 and p.BevelWidth==3 and p.getBevelWidth()==3, 'bevel') "
        "f.DoubleBuffered=true assert(f.DoubleBuffered and f.getDoubleBuffered(), 'DoubleBuffered') "
        "f.AlphaBlend=true f.AlphaBlendValue=128 assert(f.AlphaBlend and f.AlphaBlendValue==128, 'AlphaBlend') "
        "f.BorderStyle=bsSingle or 1 assert(f.BorderStyle==1 and f.getBorderStyle()==1, 'BorderStyle') "
        "local b=createButton(f) f.DefaultControl=b f.CancelControl=b assert(f.DefaultControl==b and f.CancelControl==b, 'Default/CancelControl') "
        "f.OnCloseQuery=function() return false end assert(type(f.OnCloseQuery)=='function', 'OnCloseQuery') "
        "b.Left=300 b.Top=200 assert(f.getControlIndex(e)==0 and f.getControlAtPos(b.Left+1, b.Top+1)==b, 'control index/at pos') "
        "assert(type(f.Handle)=='number' and f.Handle~=0, 'Handle') f.reAlign() f.disableAlign() f.enableAlign() "
        "local t=createTreeView(f) local n=t.Items.add('root') t.Items.addChild(n, 'leaf') t.fullExpand() t.fullCollapse() "
        "t.Selected=n assert(t.Selected==n or t.Selected.Text=='root', 'tree Selected') t.beginUpdate() t.endUpdate() "
        "local fo=e.Font fo.Style='[fsBold,fsItalic]' assert(fo.Style=='[fsBold,fsItalic]' and fo.Bold, 'font Style '..fo.Style) "
        "fo.Height=-16 assert(fo.Size==12 and fo.Height==-16, 'font Height '..fo.Size..' '..fo.Height) "
        "fo.setName('Monospace') assert(fo.getName()=='Monospace', 'font accessor') fo.CharSet=0 assert(fo.CharSet==0, 'CharSet') "
        "m.Font.assign(fo) assert(m.Font.Size==12 and m.Font.Bold, 'font assign') "
        "e.RGBColor=0x102030 assert(e.RGBColor==0x102030 and e.Color==0x302010, 'RGBColor') "
        "local sx,sy=e.clientToScreen(5,7) local cx,cy=e.screenToClient(sx,sy) assert(cx==5 and cy==7, 'clientToScreen') "
        "e.setSize(90,30) local w,h=e.getSize() assert(w==90 and h==30, 'getSize') "
        "local pm=createPopupMenu(f) local mi=createMenuItem(pm) mi.setCaption('Item') pm.Items.add(mi) "
        "assert(mi.getCaption()=='Item' and mi.MenuIndex==0 and mi.Parent~=nil, 'menu item') "
        "mi.ImageIndex=3 mi.Shortcut=0x4000+0x41 assert(mi.ImageIndex==3 and mi.Shortcut=='Ctrl+A', 'menu item shortcut '..mi.Shortcut) "
        "mi.setOnClick(function() end) assert(type(mi.getOnClick())=='function', 'menu item OnClick') "
        "e.PopupMenu=pm assert(e.getPopupMenu()~=nil, 'PopupMenu accessor')");
    if (memberError.empty()) {
        QWidget* edit = nullptr;
        QWidget* form = nullptr;
        for (QWidget* w : QApplication::allWidgets()) {
            if (w->objectName() == "ceMemberEdit") edit = w;
            if (w->objectName() == "ceMemberForm") form = w;
        }
        if (auto* line = qobject_cast<QLineEdit*>(edit)) {
            line->setText("");
            for (QChar ch : QString("axc")) {
                QKeyEvent key(QEvent::KeyPress, Qt::Key_A + (ch.unicode() - 'a'), Qt::NoModifier, QString(ch));
                QApplication::sendEvent(line, &key);
            }
            if (line->text() != "bc") memberError += "OnKeyPress gave '" + line->text().toStdString() + "'; ";
        } else {
            memberError += "edit not found; ";
        }
        if (form) {
            form->show();
            form->close();
            if (!form->isVisible()) memberError += "OnCloseQuery did not keep the form open; ";
        }
        if (memberError.empty())
            memberError = engine.execute(
                "assert(#keys==3 and keys[1]=='a' and keys[2]=='x' and keys.down==67, 'keys '..#keys..' '..tostring(keys.down)) "
                "memberForm.OnCloseQuery=nil memberForm.destroy() memberForm=nil");
    }
    printf("CE control class members: %s %s\n", memberError.empty() ? "OK" : "FAILED", memberError.c_str());
    printf("Lua Studio: breakpoint, stack, locals, evaluate, step over, continue, stop: %s %s\n",
           studioError.empty() ? "OK" : "FAILED", studioError.c_str());
    bool ok = smallMembersError.empty() && treeNodeError.empty() && listViewError.empty() && canvasError.empty() && memberError.empty() && studioError.empty() && batch17Error.empty() && windowsError.empty() && componentError.empty() && notGlobal.empty() && common && up1 && up2 && up3 && upClamp && down1 && down2 && downEmpty && escapeClears && menuItemOk && formPaints && trainerPaints && bitmapGc && widgetGc && fontGc && canvasGc && controls && moreControls &&
              dotCalls && pumps && tier1Gui && tier2Gui && tableFormsOk && saveError.empty() && lastMembersError.empty() && diagramError.empty() && drawnError.empty();
    printf("gui luaconsole smoke: %s (up=%d%d%d clamp=%d down=%d%d empty=%d escape=%d menuItem=%d)\n",
           ok ? "OK" : "FAILED", (int)up1, (int)up2, (int)up3, (int)upClamp,
           (int)down1, (int)down2, (int)downEmpty, (int)escapeClears, (int)menuItemOk);
    return ok ? 0 : 1;
}

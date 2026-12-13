/// Lua GUI bindings — create Qt6 widgets from Lua.
/// Supports: createForm, createButton, createLabel, createEdit, createCheckBox, createListView,
///           createMemo, createPanel, createGroupBox, createTimer, getMainForm.
/// Property access via __index/__newindex metamethods. Font is a sub-object; ws.Font.Size = 14
/// reads/writes the widget's current QFont.

#include "scripting/lua_gui.hpp"
namespace ce { void markLuaStateStart(struct lua_State* L); }
#include "gui/app_paths.hpp"
#include "scripting/lua_hotkeys.hpp"
#include "scripting/lua_safe.hpp"
#include "scripting/lua_long_call.hpp"
#include "gui/canvaswidget.hpp"
#include "gui/code_editor.hpp"
#include "scripting/lua_picture.hpp"
#include "core/table_forms.hpp"
#include "gui/view_events.hpp"

extern "C" {
#include <lua.h>
#include <lauxlib.h>
}

#include <QWidget>
#include <QStyleOptionComboBox>
#include <QStyle>
#include <QMainWindow>
#include <QMenu>
#include <QMenuBar>
#include <QAction>
#include <QDialog>
#include <QPushButton>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QTextBrowser>
#include <QFrame>
#include <QGroupBox>
#include <QCheckBox>
#include <QListWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QApplication>
#include <algorithm>
#include <strings.h>
#include <map>
#include <functional>
#include <QDir>
#include <QCursor>
#include <QFile>
#include <QAbstractButton>
#include <QRadioButton>
#include <QSlider>
#include <QProgressBar>
#include <QKeySequence>
#include <QFileDialog>
#include <QColorDialog>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QComboBox>
#include <QIcon>
#include <QPixmap>
#include <QStandardPaths>
#include <QInputDialog>
#include <QGuiApplication>
#include <QClipboard>
#include <QEventLoop>
#include <QMetaObject>
#include <QMetaProperty>
#include <QEvent>
#include <QFont>
#include <QCalendarWidget>
#include <QDate>
#include <QLocale>
#include <QPalette>
#include <QColor>
#include <QStringList>
#include <QPointer>
#include <QButtonGroup>
#include <QMouseEvent>
#include <QResizeEvent>
#include <QTabWidget>
#include <QStackedWidget>
#include <QTreeWidget>
#include <QHeaderView>
#include <QGridLayout>
#include <QTabBar>
#include <QPainter>
#include <QFontMetrics>
#include <QAbstractScrollArea>
#include <QScrollBar>
#include <QShortcut>
#include <QTreeWidgetItemIterator>
#include <QLinearGradient>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFocusEvent>
#include <QKeyEvent>
#include <QMimeData>
#include <QSettings>
#include <QTextCursor>
#include <QUrl>
#include <QWindow>
#include <unordered_set>
#include <QScreen>
#include <cstdio>
#include <cstring>
#include <new>
#include <unordered_map>
#include <string>

#undef lua_pushcfunction
#define lua_pushcfunction(L, fn) ce::pushSafeLuaFunction((L), (fn))
#undef lua_register
#define lua_register(L, name, fn) ce::registerSafeLuaFunction((L), (name), (fn))
#define luaL_setfuncs(L, functions, upvalues) ce::setSafeLuaFunctions((L), (functions), (upvalues))

namespace ce {

struct CallbackBinding {
    int ref = LUA_NOREF;
    QMetaObject::Connection connection;
};

// Store Lua callback references per Qt object.
// INVARIANT: these maps are only touched from the GUI thread (the single Lua
// state lives there). Keys are raw QObject* but each entry is erased
// synchronously by QObject::destroyed (see trackDestroyed / the OnClose lambda)
// before the object's address can be recycled, so stale-key collisions cannot
// occur as long as that single-thread invariant holds.
// TODO(security): move the callback ref into the widget userdata (now that it
// has __gc) to eliminate the global raw-pointer-keyed maps entirely.
static std::unordered_map<QObject*, CallbackBinding> clickCallbacks;
static std::unordered_map<QObject*, CallbackBinding> changeCallbacks;
static std::unordered_map<QObject*, CallbackBinding> closeCallbacks;
static std::unordered_map<QObject*, CallbackBinding> timerCallbacks;
static lua_State* guiLuaState = nullptr;
static QPointer<QMainWindow> guiMainForm;

// ── Widget userdata wrapper ──

struct LuaWidget {
    QPointer<QWidget> widget;
    QPointer<QTimer> timer; // Non-null only for timer objects
};

static const char* WIDGET_MT = "CEWidget";
static const char* WIDGETFONT_MT = "CEWidgetFont";

struct LuaWidgetFont {
    QPointer<QWidget> widget;
};

struct LuaWidgetRef { LuaWidget* data; };
struct LuaWidgetFontRef { LuaWidgetFont* data; };

static LuaWidget* checkWidget(lua_State* L, int idx) {
    auto* ref = (LuaWidgetRef*)luaL_checkudata(L, idx, WIDGET_MT);
    if (!ref->data) luaL_error(L, "widget userdata has been collected");
    return ref->data;
}

static LuaWidgetFont* checkWidgetFont(lua_State* L, int idx) {
    auto* ref = (LuaWidgetFontRef*)luaL_checkudata(L, idx, WIDGETFONT_MT);
    if (!ref->data) luaL_error(L, "font userdata has been collected");
    return ref->data;
}

// Fetch the live QWidget* from a widget userdata, raising a Lua error if the
// underlying Qt object has already been destroyed (e.g. WA_DeleteOnClose form
// closed, or a parent form took its children down). Guards against UAF.
static QWidget* liveWidget(lua_State* L, int idx) {
    auto* lw = checkWidget(L, idx);
    if (!lw->widget) {
        luaL_error(L, "widget has been destroyed");
        return nullptr; // unreachable; luaL_error does a longjmp
    }
    return lw->widget.data();
}

static void pushWidget(lua_State* L, QWidget* w, QTimer* t = nullptr) {
    auto* ref = (LuaWidgetRef*)lua_newuserdata(L, sizeof(LuaWidgetRef));
    ref->data = nullptr;
    luaL_setmetatable(L, WIDGET_MT);
    ref->data = new LuaWidget{w, t};
}

static int widget_gc(lua_State* L) {
    auto* ref = (LuaWidgetRef*)luaL_checkudata(L, 1, WIDGET_MT);
    delete ref->data;
    ref->data = nullptr;
    return 0;
}

static void pushWidgetFont(lua_State* L, QWidget* w) {
    auto* ref = (LuaWidgetFontRef*)lua_newuserdata(L, sizeof(LuaWidgetFontRef));
    ref->data = nullptr;
    luaL_setmetatable(L, WIDGETFONT_MT);
    ref->data = new LuaWidgetFont{w};
}

// A system color (clBtnFace, clWindowText, ...: 0x80000000 plus Windows'
// color index) as the desktop's own color for that part; clNone is
// transparent and clDefault the window color. Nothing for a plain color.
static bool systemColor(unsigned int v, QColor& out) {
    if (v == 0x1FFFFFFFu) { out = QColor(0, 0, 0, 0); return true; }                                        // clNone
    if (v == 0x20000000u) { out = QApplication::palette().color(QPalette::Window); return true; }           // clDefault
    if (!(v & 0x80000000u)) return false;
    const QPalette palette = QApplication::palette();
    switch (v & 0xFF) {
    case 5: out = palette.color(QPalette::Base); break;                                // clWindow
    case 6: case 7: case 8: case 9: case 18: out = palette.color(QPalette::WindowText); break;   // frame, menu, window, caption and button text
    case 13: case 29: out = palette.color(QPalette::Highlight); break;                 // clHighlight, clMenuHighlight
    case 14: out = palette.color(QPalette::HighlightedText); break;
    case 17: case 19: out = palette.color(QPalette::Disabled, QPalette::WindowText); break;   // clGrayText, inactive caption text
    case 16: case 21: out = palette.color(QPalette::Dark); break;                      // shadows
    case 20: case 22: out = palette.color(QPalette::Light); break;                     // highlights
    case 23: out = palette.color(QPalette::ToolTipText); break;                        // clInfoText
    case 24: out = palette.color(QPalette::ToolTipBase); break;                        // clInfoBk
    case 26: out = palette.color(QPalette::Link); break;                               // clHotLight
    case 12: out = palette.color(QPalette::Mid); break;                                // clAppWorkspace
    default: out = palette.color(QPalette::Window); break;                             // faces, menus, bars, the form
    }
    return true;
}

// Parse 0x00BBGGRR (CE's TColor convention) or "#RRGGBB" / "RRGGBB" / Qt color name.
static QColor parseLuaColor(lua_State* L, int idx) {
    if (lua_type(L, idx) == LUA_TNUMBER) {
        unsigned int v = (unsigned int)lua_tointeger(L, idx);
        if (QColor system; systemColor(v, system)) return system;
        // CE TColor packs as 0x00BBGGRR — swap to RGB.
        int r = v & 0xFF;
        int g = (v >> 8) & 0xFF;
        int b = (v >> 16) & 0xFF;
        return QColor(r, g, b);
    }
    return QColor(QString::fromUtf8(luaL_checkstring(L, idx)));
}

// Pack QColor as CE-style TColor int 0x00BBGGRR.
static lua_Integer colorToTColor(QColor c) {
    return (lua_Integer)((c.blue() << 16) | (c.green() << 8) | c.red());
}

static void unrefCallback(int ref) {
    if (guiLuaState && ref != LUA_NOREF && ref != LUA_REFNIL)
        luaL_unref(guiLuaState, LUA_REGISTRYINDEX, ref);
}

static void clearCallback(QObject* object, std::unordered_map<QObject*, CallbackBinding>& callbacks) {
    auto it = callbacks.find(object);
    if (it == callbacks.end())
        return;
    QObject::disconnect(it->second.connection);
    unrefCallback(it->second.ref);
    callbacks.erase(it);
}

static int storeCallback(lua_State* L, int index) {
    lua_pushvalue(L, index);
    return luaL_ref(L, LUA_REGISTRYINDEX);
}

static void invokeLuaCallback(int ref, QWidget* widget, QTimer* timer = nullptr) {
    if (!guiLuaState)
        return;
    // A long call is waiting on the Lua stack (runPumped): skip this tick
    // rather than run table Lua inside it. Timers fire again on their own.
    if (ce::longCallActive())
        return;

    lua_rawgeti(guiLuaState, LUA_REGISTRYINDEX, ref);
    if (widget)
        pushWidget(guiLuaState, widget, timer);
    else
        lua_pushnil(guiLuaState);
    if (lua_pcall(guiLuaState, 1, 0, 0) != LUA_OK) {
        const char* err = lua_tostring(guiLuaState, -1);
        std::fprintf(stderr, "[CE Lua GUI] callback error: %s\n", err ? err : "unknown error");
        ce::reportLuaCallbackError(err ? err : "unknown error");
        lua_pop(guiLuaState, 1);
    }
}

static void trackDestroyed(QObject* object) {
    QObject::connect(object, &QObject::destroyed, [object]() {
        clearCallback(object, clickCallbacks);
        clearCallback(object, changeCallbacks);
        clearCallback(object, timerCallbacks);
    });
}

// ── Font sub-object ──
static int widgetfont_newindex(lua_State* L);
static int widgetfont_index(lua_State* L) {
    auto* f = checkWidgetFont(L, 1);
    const char* key = luaL_checkstring(L, 2);
    if (!f->widget) { lua_pushnil(L); return 1; }
    QFont qf = f->widget->font();
    if (!strcmp(key, "Name")) { lua_pushstring(L, qf.family().toUtf8()); return 1; }
    if (!strcmp(key, "Size")) {
        int s = qf.pointSize();
        if (s <= 0) s = qf.pixelSize();
        lua_pushinteger(L, s > 0 ? s : 0); return 1;
    }
    if (!strcmp(key, "Bold")) { lua_pushboolean(L, qf.bold()); return 1; }
    if (!strcmp(key, "Italic")) { lua_pushboolean(L, qf.italic()); return 1; }
    if (!strcmp(key, "Color")) {
        QColor c = f->widget->palette().color(QPalette::WindowText);
        lua_pushinteger(L, colorToTColor(c)); return 1;
    }
    // Height: CE's pixel height, negative for a size in points (at 96 DPI).
    if (!strcmp(key, "Height")) {
        lua_pushinteger(L, qf.pointSize() > 0 ? -((qf.pointSize() * 96 + 36) / 72) : qf.pixelSize());
        return 1;
    }
    // Style: the set of fsBold, fsItalic, fsUnderline, fsStrikeOut as CE writes it.
    if (!strcmp(key, "Style")) {
        QStringList set;
        if (qf.bold()) set << "fsBold";
        if (qf.italic()) set << "fsItalic";
        if (qf.underline()) set << "fsUnderline";
        if (qf.strikeOut()) set << "fsStrikeOut";
        lua_pushstring(L, ("[" + set.join(",") + "]").toUtf8().constData());
        return 1;
    }
    // Pitch: fpDefault 0, fpVariable 1, fpFixed 2.
    if (!strcmp(key, "Pitch")) { lua_pushinteger(L, qf.fixedPitch() ? 2 : f->widget->property("ceFontPitch").toInt()); return 1; }
    // CharSet (DEFAULT_CHARSET 1), Orientation (tenths of a degree) and
    // Quality (fqDefault 0): kept; Qt picks the glyphs.
    if (!strcmp(key, "CharSet") || !strcmp(key, "Orientation") || !strcmp(key, "Quality")) {
        const QVariant v = f->widget->property((QByteArray("ceFont") + key).constData());
        lua_pushinteger(L, v.isValid() ? v.toLongLong() : key[0] == 'C' ? 1 : 0);
        return 1;
    }
    if (!strcmp(key, "assign")) {   // font.assign(other) or font:assign(other): copies it
        lua_pushvalue(L, 1);
        lua_pushcclosure(L, [](lua_State* L) -> int {
            const int other = lua_gettop(L);   // the last argument (a leading self is skipped)
            auto* to = checkWidgetFont(L, lua_upvalueindex(1));
            auto* from = checkWidgetFont(L, other);
            if (to->widget && from->widget) {
                to->widget->setFont(from->widget->font());
                QPalette pal = to->widget->palette();
                const QColor color = from->widget->palette().color(QPalette::WindowText);
                pal.setColor(QPalette::WindowText, color);
                pal.setColor(QPalette::Text, color);
                to->widget->setPalette(pal);
            }
            return 0;
        }, 1);
        return 1;
    }
    // getName() / setName(v) and the other accessors.
    if ((!strncmp(key, "get", 3) || !strncmp(key, "set", 3)) && key[3] >= 'A' && key[3] <= 'Z') {
        static const char* const properties[] = {"Name", "Size", "Color", "Bold", "Italic", "Height", "Style",
                                                 "Pitch", "CharSet", "Orientation", "Quality"};
        for (const char* p : properties) {
            if (strcmp(key + 3, p)) continue;
            lua_pushvalue(L, 1);
            lua_pushstring(L, p);
            lua_pushboolean(L, key[0] == 's');
            lua_pushcclosure(L, [](lua_State* L) -> int {
                const bool setter = lua_toboolean(L, lua_upvalueindex(3));
                if (lua_gettop(L) >= 1 && lua_rawequal(L, 1, lua_upvalueindex(1))) lua_remove(L, 1);
                lua_settop(L, setter ? 1 : 0);
                lua_pushvalue(L, lua_upvalueindex(1));
                lua_pushvalue(L, lua_upvalueindex(2));
                if (setter) {
                    lua_rotate(L, 1, 2);   // font, name, value
                    widgetfont_newindex(L);
                    return 0;
                }
                return widgetfont_index(L);
            }, 3);
            return 1;
        }
    }
    lua_pushnil(L);
    return 1;
}
static int widgetfont_newindex(lua_State* L) {
    auto* f = checkWidgetFont(L, 1);
    if (!f->widget) return 0;
    const char* key = luaL_checkstring(L, 2);
    // Read the arguments before building any QFont/QPalette/QString: a bad
    // argument longjmps out and would skip their destructors.
    if (!strcmp(key, "Name")) {
        const char* family = luaL_checkstring(L, 3);
        QFont qf = f->widget->font();
        qf.setFamily(QString::fromUtf8(family));
        f->widget->setFont(qf);
        return 0;
    }
    if (!strcmp(key, "Size")) {
        const int size = (int)luaL_checkinteger(L, 3);
        QFont qf = f->widget->font();
        if (size > 0) qf.setPointSize(size);
        f->widget->setFont(qf);
        return 0;
    }
    if (!strcmp(key, "Bold") || !strcmp(key, "Italic")) {
        const bool on = lua_toboolean(L, 3);
        QFont qf = f->widget->font();
        if (key[0] == 'B') qf.setBold(on); else qf.setItalic(on);
        f->widget->setFont(qf);
        return 0;
    }
    if (!strcmp(key, "Height")) {
        const int height = (int)luaL_checkinteger(L, 3);
        QFont qf = f->widget->font();
        if (height < 0) qf.setPointSize(std::max(1, (-height * 72 + 48) / 96));
        else if (height > 0) qf.setPixelSize(height);
        f->widget->setFont(qf);
        return 0;
    }
    if (!strcmp(key, "Style")) {
        // A set as CE writes it ("[fsBold,fsItalic]") or its bits (1 bold, 2 italic, 4 underline, 8 strike out).
        int bits = 0;
        if (lua_type(L, 3) == LUA_TNUMBER) bits = (int)lua_tointeger(L, 3);
        else {
            const char* text = luaL_checkstring(L, 3);
            if (strstr(text, "fsBold")) bits |= 1;
            if (strstr(text, "fsItalic")) bits |= 2;
            if (strstr(text, "fsUnderline")) bits |= 4;
            if (strstr(text, "fsStrikeOut")) bits |= 8;
        }
        QFont qf = f->widget->font();
        qf.setBold(bits & 1);
        qf.setItalic(bits & 2);
        qf.setUnderline(bits & 4);
        qf.setStrikeOut(bits & 8);
        f->widget->setFont(qf);
        return 0;
    }
    if (!strcmp(key, "Pitch")) {
        const int pitch = (int)luaL_checkinteger(L, 3);
        QFont qf = f->widget->font();
        qf.setFixedPitch(pitch == 2);
        if (pitch == 2) qf.setStyleHint(QFont::Monospace);
        f->widget->setFont(qf);
        f->widget->setProperty("ceFontPitch", pitch);
        return 0;
    }
    if (!strcmp(key, "CharSet") || !strcmp(key, "Orientation") || !strcmp(key, "Quality")) {
        const lua_Integer value = luaL_checkinteger(L, 3);
        f->widget->setProperty((QByteArray("ceFont") + key).constData(), static_cast<qlonglong>(value));
        return 0;
    }
    if (!strcmp(key, "Color")) {
        const QColor color = parseLuaColor(L, 3);
        QPalette pal = f->widget->palette();
        pal.setColor(QPalette::WindowText, color);
        pal.setColor(QPalette::Text, color);
        f->widget->setPalette(pal);
        return 0;
    }
    return 0;
}
static int widgetfont_gc(lua_State* L) {
    auto* ref = (LuaWidgetFontRef*)luaL_checkudata(L, 1, WIDGETFONT_MT);
    delete ref->data;
    ref->data = nullptr;
    return 0;
}

// CE main window component names table scripts use. Each gets an invisible
// widget under a hidden holder, made on first use.
static QWidget* mainFormStandIn(const char* key) {
    static const char* const names[] = {
        "Splitter1", "Panel1", "Panel2", "Panel3", "Panel4", "Panel5", "Panel6", "Panel7", "Panel8", "Panel9",
        "Panel10", "Panel14", "Foundlist3", "btnNewScan", "btnNextScan", "btnUndoScan", "scanvalue", "scanvalue2",
        "ScanType", "VarType", "cbHexadecimal", "ProcessLabel", "lblcompareToSavedScan", "Label1", "Label2",
        "Label3", "Logo", "btnMemoryView", "btnAddAddressManually", "SettingsButton", "cbSpeedhack", "cbUnrandomizer",
        "cbPauseWhileScanning", "Foundlist", "lblScanType", "lblValueType", "MainMenu1"};
    if (!guiMainForm) return nullptr;
    bool known = false;
    for (const char* n : names) known = known || !strcmp(n, key);
    if (!known) return nullptr;
    static QPointer<QWidget> holder;
    if (!holder) {
        holder = new QWidget(guiMainForm.data());
        holder->setObjectName("ceMainFormStandIns");
        holder->hide();   // never shown: what is under it never appears
    }
    if (auto* existing = holder->findChild<QWidget*>(QString::fromUtf8(key), Qt::FindDirectChildrenOnly)) return existing;
    auto* standIn = new QWidget(holder);
    standIn->setObjectName(QString::fromUtf8(key));
    standIn->setProperty("ceStandIn", true);
    return standIn;
}

// ── Tier 2: menus, file dialogs, list and combo boxes, forms ──
// (docs/LUA_COMPAT.md). Objects follow Cheat Engine's Lua model: a menu's
// Items is a menu item whose add/insert/delete edit it, Strings objects have
// add/clear/Count/getString, and forms find their children by Name.

static int widget_bound_method(lua_State* L);
static int widget_newindex(lua_State* L);
static QWidget* getParentWidget(lua_State* L, int idx);
static QTreeWidget* newTreeView(QWidget* parent);
static QFrame* newSplitter(QWidget* parent);

// ── CE's control placement ──
// CE places a control by Left, Top, Width and Height (and Align), not in a
// layout. Forms, panels, group boxes and tab pages made from Lua are such
// containers ("ceAbsolute"); a control made in one starts at 0,0 with CE's
// default size. A container of Wolf CE's own (a window with a layout) still
// takes the control into its layout.
static bool placesByPosition(const QWidget* parent) {
    return parent && (parent->property("ceAbsolute").toBool() || !parent->layout());
}
static void placeControl(QWidget* parent, QWidget* w, QSize size = QSize()) {
    if (!parent) { if (size.isValid()) w->resize(size); return; }
    if (!placesByPosition(parent)) { parent->layout()->addWidget(w); return; }
    if (size.isValid()) w->resize(size); else w->adjustSize();
    w->move(0, 0);
    if (parent->isVisible()) w->show();
}
static void markAbsolute(QWidget* container) { container->setProperty("ceAbsolute", true); }

// Align (alNone 0, alTop 1, alBottom 2, alLeft 3, alRight 4, alClient 5):
// aligned children share the container's client area in CE's order (top and
// bottom first, then left and right, then client), each in creation order.
class CeAligner : public QObject {
public:
    explicit CeAligner(QWidget* parent) : QObject(parent), parent_(parent) { parent->installEventFilter(this); }
    static void relayout(QWidget* parent) {
        if (!parent) return;
        QRect r = parent->contentsRect();
        if (auto* gb = qobject_cast<QGroupBox*>(parent)) r.setTop(r.top() + gb->fontMetrics().height());
        const auto children = parent->findChildren<QWidget*>(QString(), Qt::FindDirectChildrenOnly);
        auto place = [&](int first, int second) {
            for (auto* c : children) {
                const int align = c->property("ceAlign").toInt();
                if (!align || (align != first && align != second) || c->isHidden()) continue;
                switch (align) {
                case 1: c->setGeometry(r.left(), r.top(), r.width(), c->height()); r.setTop(r.top() + c->height()); break;
                case 2: c->setGeometry(r.left(), r.bottom() - c->height() + 1, r.width(), c->height()); r.setBottom(r.bottom() - c->height()); break;
                case 3: c->setGeometry(r.left(), r.top(), c->width(), r.height()); r.setLeft(r.left() + c->width()); break;
                case 4: c->setGeometry(r.right() - c->width() + 1, r.top(), c->width(), r.height()); r.setRight(r.right() - c->width()); break;
                case 5: c->setGeometry(r); break;
                }
            }
        };
        place(1, 2);   // top and bottom
        place(3, 4);   // then left and right
        place(5, 5);   // then the rest
    }
    static void ensure(QWidget* parent) {
        if (parent && !parent->property("ceAligner").toBool()) {
            parent->setProperty("ceAligner", true);
            new CeAligner(parent);
        }
    }
protected:
    bool eventFilter(QObject* o, QEvent* e) override {
        if (o == parent_ && e->type() == QEvent::Resize) relayout(parent_);
        return false;
    }
private:
    QWidget* parent_;
};
static int ceAlignValue(lua_State* L, int idx) {
    if (lua_type(L, idx) == LUA_TSTRING) {
        static const char* names[] = {"alNone", "alTop", "alBottom", "alLeft", "alRight", "alClient"};
        for (int i = 0; i < 6; ++i) if (!strcmp(lua_tostring(L, idx), names[i])) return i;
        return 0;
    }
    return static_cast<int>(std::clamp<lua_Integer>(luaL_optinteger(L, idx, 0), 0, 5));
}
// A label or check box sizes itself to its text, as CE's AutoSize does.
static void autoSizeToText(QWidget* w) {
    if (!placesByPosition(w->parentWidget()) || !w->property("ceAutoSize").value<QVariant>().toBool()) return;
    w->adjustSize();
}

static const char* MENUITEM_MT = "CEMenuItem";
static const char* STRINGS_MT = "CEStrings";

struct LuaMenuItem {
    QPointer<QAction> action;   // a menu item; null for a menu's root
    QPointer<QMenu> menu;       // a popup menu's root
    QPointer<QMenuBar> bar;     // a main menu's root
};
struct LuaMenuItemRef { LuaMenuItem* data; };
struct LuaStrings { QPointer<QWidget> widget; };
struct LuaStringsRef { LuaStrings* data; };

// CE's TRadioGroup: a titled box with one radio button per Items string;
// ItemIndex is the chosen one (-1: none).
class LuaRadioGroup : public QGroupBox {
public:
    explicit LuaRadioGroup(QWidget* parent) : QGroupBox(parent), group_(new QButtonGroup(this)) {
        new QVBoxLayout(this);
    }
    QStringList items() const {
        QStringList out;
        for (auto* b : group_->buttons()) out << b->text();
        return out;
    }
    void setItems(const QStringList& items) {
        const int keep = index();
        for (auto* b : group_->buttons()) { group_->removeButton(b); delete b; }
        for (const auto& text : items) add(text);
        if (keep >= 0 && keep < static_cast<int>(items.size())) setIndex(keep);
    }
    void add(const QString& text) {
        auto* b = new QRadioButton(text, this);
        group_->addButton(b, static_cast<int>(group_->buttons().size()));
        if (columns_ > 1) relayout();
        else layout()->addWidget(b);
    }
    int index() const { return group_->checkedId(); }
    void setIndex(int i) {
        if (auto* b = group_->button(i)) { b->setChecked(true); return; }
        group_->setExclusive(false);   // none chosen
        if (auto* b = group_->checkedButton()) b->setChecked(false);
        group_->setExclusive(true);
    }
    QButtonGroup* group() const { return group_; }
    // Columns: the buttons in that many columns, filled top to bottom as CE.
    int columns() const { return columns_; }
    int rows() const {
        const int count = static_cast<int>(group_->buttons().size());
        return columns_ > 0 ? (count + columns_ - 1) / columns_ : count;
    }
    void setColumns(int columns) {
        columns_ = std::clamp(columns, 1, 64);
        relayout();
    }
private:
    void relayout() {
        const auto buttons = group_->buttons();
        delete layout();
        if (columns_ <= 1) {
            auto* box = new QVBoxLayout(this);
            for (auto* b : buttons) box->addWidget(b);
            return;
        }
        auto* grid = new QGridLayout(this);
        const int perColumn = rows();
        for (int i = 0; i < buttons.size(); ++i) grid->addWidget(buttons[i], i % perColumn, i / perColumn);
    }
    QButtonGroup* group_;
    int columns_ = 1;
};

// CE's TTreeView: nodes are items of a QTreeWidget. A node object stays
// valid only while its item exists (Lua may keep it after a clear).
static const char* TREENODE_MT = "CETreeNode";
static std::unordered_set<QTreeWidgetItem*>& liveTreeItems() {
    static std::unordered_set<QTreeWidgetItem*> items;
    return items;
}
class LuaTreeItem : public QTreeWidgetItem {
public:
    explicit LuaTreeItem(QTreeWidget* tree) : QTreeWidgetItem(tree) { liveTreeItems().insert(this); }
    explicit LuaTreeItem(QTreeWidgetItem* parent) : QTreeWidgetItem(parent) { liveTreeItems().insert(this); }
    ~LuaTreeItem() override { liveTreeItems().erase(this); }
};
// item null: the tree's Items (all nodes).
struct LuaTreeNode { QPointer<QTreeWidget> tree; QTreeWidgetItem* item = nullptr; };
struct LuaTreeNodeRef { LuaTreeNode* data; };

static void pushMenuItem(lua_State* L, QAction* action, QMenu* menu, QMenuBar* bar) {
    auto* ref = (LuaMenuItemRef*)lua_newuserdata(L, sizeof(LuaMenuItemRef));
    ref->data = nullptr;
    luaL_setmetatable(L, MENUITEM_MT);
    ref->data = new LuaMenuItem{action, menu, bar};
}
static LuaMenuItem* checkMenuItem(lua_State* L, int idx) {
    auto* ref = (LuaMenuItemRef*)luaL_checkudata(L, idx, MENUITEM_MT);
    if (!ref->data) luaL_error(L, "menu item userdata has been collected");
    return ref->data;
}
static int menuitem_gc(lua_State* L) {
    auto* ref = (LuaMenuItemRef*)luaL_checkudata(L, 1, MENUITEM_MT);
    delete ref->data;
    ref->data = nullptr;
    return 0;
}
// The actions shown under an item: the bar's, the popup's or the submenu's.
static QList<QAction*> menuChildren(const LuaMenuItem* m) {
    if (m->bar) return m->bar->actions();
    if (m->action) return m->action->menu() ? m->action->menu()->actions() : QList<QAction*>{};
    if (m->menu) return m->menu->actions();
    return {};
}
static QWidget* menuTarget(LuaMenuItem* m, bool create) {
    if (m->bar) return m->bar;
    if (m->action) {
        QMenu* sub = m->action->menu();
        if (!sub && create) {
            sub = new QMenu(m->action->text());
            QObject::connect(m->action, &QObject::destroyed, sub, &QObject::deleteLater);
            m->action->setMenu(sub);
        }
        return sub;
    }
    return m->menu;
}
static void invokeMenuCallback(int ref, QAction* action) {
    if (!guiLuaState || ce::longCallActive()) return;
    lua_rawgeti(guiLuaState, LUA_REGISTRYINDEX, ref);
    pushMenuItem(guiLuaState, action, nullptr, nullptr);
    if (lua_pcall(guiLuaState, 1, 0, 0) != LUA_OK) {
        const char* err = lua_tostring(guiLuaState, -1);
        std::fprintf(stderr, "[CE Lua GUI] menu callback error: %s\n", err ? err : "unknown error");
        ce::reportLuaCallbackError(std::string("Menu: ") + (err ? err : "unknown error"));
        lua_pop(guiLuaState, 1);
    }
}

static int menuitem_add(lua_State* L) {
    auto* self = checkMenuItem(L, 1);
    auto* child = checkMenuItem(L, 2);
    if (!child->action) return luaL_error(L, "add: the item is not a menu item");
    if (auto* target = menuTarget(self, true)) target->addAction(child->action);
    return 0;
}
static int menuitem_insert(lua_State* L) {
    auto* self = checkMenuItem(L, 1);
    const lua_Integer index = luaL_checkinteger(L, 2);
    auto* child = checkMenuItem(L, 3);
    if (!child->action) return luaL_error(L, "insert: the item is not a menu item");
    auto* target = menuTarget(self, true);
    if (!target) return 0;
    const auto list = target->actions();
    target->insertAction(index >= 0 && index < list.size() ? list[index] : nullptr, child->action);
    return 0;
}
static int menuitem_delete(lua_State* L) {
    auto* self = checkMenuItem(L, 1);
    const auto list = menuChildren(self);
    const lua_Integer index = luaL_checkinteger(L, 2);
    if (index >= 0 && index < list.size()) list[index]->deleteLater();
    return 0;
}
static int menuitem_clear(lua_State* L) {
    auto* self = checkMenuItem(L, 1);
    for (auto* a : menuChildren(self)) a->deleteLater();
    return 0;
}
static int menuitem_destroy(lua_State* L) {
    auto* self = checkMenuItem(L, 1);
    if (self->action) self->action->deleteLater();
    else if (self->menu) self->menu->deleteLater();
    return 0;
}
static int menuitem_click(lua_State* L) {
    auto* self = checkMenuItem(L, 1);
    if (self->action) self->action->trigger();
    return 0;
}
static int menuitem_getItem(lua_State* L) {
    auto* self = checkMenuItem(L, 1);
    const auto list = menuChildren(self);
    const lua_Integer index = luaL_checkinteger(L, 2);
    if (index < 0 || index >= list.size()) { lua_pushnil(L); return 1; }
    pushMenuItem(L, list[index], nullptr, nullptr);
    return 1;
}
static int menuitem_popup(lua_State* L) {   // PopupMenu.popup(x, y)
    auto* self = checkMenuItem(L, 1);
    if (self->menu) self->menu->popup(QPoint((int)luaL_optinteger(L, 2, QCursor::pos().x()),
                                             (int)luaL_optinteger(L, 3, QCursor::pos().y())));
    return 0;
}

static int menuitem_newindex(lua_State* L);
static void pushStoredCallback(lua_State* L, QObject* object, std::unordered_map<QObject*, CallbackBinding>& callbacks);
static int menuitem_index(lua_State* L) {
    auto* m = checkMenuItem(L, 1);
    if (lua_type(L, 2) == LUA_TNUMBER) {   // Items[i]
        lua_pushcfunction(L, menuitem_getItem);
        lua_pushvalue(L, 1);
        lua_pushvalue(L, 2);
        lua_call(L, 2, 1);
        return 1;
    }
    const char* key = luaL_checkstring(L, 2);
    QAction* a = m->action;
    auto method = [&](lua_CFunction f) {
        lua_pushvalue(L, 1);
        lua_pushcfunction(L, f);
        lua_pushcclosure(L, widget_bound_method, 2);
        return 1;
    };
    if (!strcmp(key, "Caption")) {
        lua_pushstring(L, (a ? a->text() : m->menu ? m->menu->title() : QString()).toUtf8().constData());
        return 1;
    }
    if (!strcmp(key, "OnPopup")) {
        QMenu* menu = m->menu ? m->menu.data() : a ? a->menu() : nullptr;
        if (menu && menu->property("cePopupRef").isValid()) lua_rawgeti(L, LUA_REGISTRYINDEX, menu->property("cePopupRef").toInt());
        else lua_pushnil(L);
        return 1;
    }
    if (!strcmp(key, "Name")) { lua_pushstring(L, a ? a->objectName().toUtf8().constData() : ""); return 1; }
    if (!strcmp(key, "Visible")) { lua_pushboolean(L, a ? a->isVisible() : true); return 1; }
    if (!strcmp(key, "Enabled")) { lua_pushboolean(L, a ? a->isEnabled() : true); return 1; }
    if (!strcmp(key, "Checked")) { lua_pushboolean(L, a && a->isChecked()); return 1; }
    if (!strcmp(key, "Shortcut") || !strcmp(key, "ShortCut")) {
        lua_pushstring(L, a ? a->shortcut().toString().toUtf8().constData() : "");
        return 1;
    }
    if (!strcmp(key, "Count")) { lua_pushinteger(L, menuChildren(m).size()); return 1; }
    if (!strcmp(key, "Items")) { lua_pushvalue(L, 1); return 1; }
    if (!strcmp(key, "getItems")) return method([](lua_State* S) -> int { lua_pushvalue(S, 1); return 1; });   // menu.getItems()
    if (!strcmp(key, "add") || !strcmp(key, "Add")) return method(menuitem_add);
    if (!strcmp(key, "insert") || !strcmp(key, "Insert")) return method(menuitem_insert);
    if (!strcmp(key, "delete") || !strcmp(key, "Delete")) return method(menuitem_delete);
    if (!strcmp(key, "clear") || !strcmp(key, "Clear")) return method(menuitem_clear);
    if (!strcmp(key, "destroy") || !strcmp(key, "free")) return method(menuitem_destroy);
    if (!strcmp(key, "click") || !strcmp(key, "doClick")) return method(menuitem_click);
    if (!strcmp(key, "getItem") || !strcmp(key, "Item")) return method(menuitem_getItem);
    if (!strcmp(key, "popup") || !strcmp(key, "PopUp")) return method(menuitem_popup);
    if (!strcmp(key, "OnClick")) {
        if (a) pushStoredCallback(L, a, clickCallbacks);
        else lua_pushnil(L);
        return 1;
    }
    // ImageIndex and FontColor are kept (Wolf CE's menus show no table images
    // or colors); clDefault is 0x20000000.
    if (!strcmp(key, "ImageIndex") || !strcmp(key, "FontColor")) {
        const QVariant v = a ? a->property(key[0] == 'I' ? "ceImageIndex" : "ceFontColor") : QVariant();
        lua_pushinteger(L, v.isValid() ? v.toLongLong() : key[0] == 'I' ? -1 : 0x20000000);
        return 1;
    }
    if (!strcmp(key, "ImageList")) {
        const QVariant v = a ? a->property("ceImageListRef") : QVariant();
        if (v.isValid()) lua_rawgeti(L, LUA_REGISTRYINDEX, v.toInt());
        else lua_pushnil(L);
        return 1;
    }
    // Parent: the item (or menu) this item is shown under; MenuIndex: its place there.
    if (!strcmp(key, "Parent") || !strcmp(key, "MenuIndex") || !strcmp(key, "Menu")) {
        QWidget* holder = nullptr;
        if (a)
            for (QObject* o : a->associatedObjects())
                if (qobject_cast<QMenu*>(o) || qobject_cast<QMenuBar*>(o)) { holder = static_cast<QWidget*>(o); break; }
        if (key[0] == 'M' && key[1] == 'e' && key[4] == 'I') {
            lua_pushinteger(L, holder ? holder->actions().indexOf(a) : -1);
            return 1;
        }
        if (!strcmp(key, "Menu")) {   // the menu bar or popup menu at the top
            while (auto* menu = qobject_cast<QMenu*>(holder)) {
                QWidget* up = nullptr;
                for (QObject* o : menu->menuAction()->associatedObjects())
                    if (qobject_cast<QMenu*>(o) || qobject_cast<QMenuBar*>(o)) { up = static_cast<QWidget*>(o); break; }
                if (!up) break;
                holder = up;
            }
        }
        if (auto* bar = qobject_cast<QMenuBar*>(holder)) pushMenuItem(L, nullptr, nullptr, bar);
        else if (auto* menu = qobject_cast<QMenu*>(holder)) {
            bool sub = false;
            for (QObject* o : menu->menuAction()->associatedObjects())
                sub = sub || qobject_cast<QMenu*>(o) || qobject_cast<QMenuBar*>(o);
            if (sub && strcmp(key, "Menu")) pushMenuItem(L, menu->menuAction(), nullptr, nullptr);
            else pushMenuItem(L, nullptr, menu, nullptr);
        } else lua_pushnil(L);
        return 1;
    }
    // getCaption() / setCaption(v) and the other accessors.
    if ((!strncmp(key, "get", 3) || !strncmp(key, "set", 3)) && key[3] >= 'A' && key[3] <= 'Z') {
        static const char* const properties[] = {"Caption", "Count", "OnClick", "Shortcut", "ShortCut", "Name", "Visible",
                                                 "Enabled", "Checked", "ImageIndex", "FontColor", "ImageList",
                                                 "MenuIndex", "Parent"};
        for (const char* p : properties) {
            if (strcmp(key + 3, p)) continue;
            lua_pushvalue(L, 1);
            lua_pushstring(L, p);
            lua_pushboolean(L, key[0] == 's');
            lua_pushcclosure(L, [](lua_State* L) -> int {
                const bool setter = lua_toboolean(L, lua_upvalueindex(3));
                // Called as item.getX() or item:getX(): drop a leading self.
                if (lua_gettop(L) >= 1 && lua_rawequal(L, 1, lua_upvalueindex(1))) lua_remove(L, 1);
                lua_settop(L, setter ? 1 : 0);
                lua_pushvalue(L, lua_upvalueindex(1));
                lua_pushvalue(L, lua_upvalueindex(2));
                if (setter) {
                    lua_rotate(L, 1, 2);   // item, name, value
                    menuitem_newindex(L);
                    return 0;
                }
                return menuitem_index(L);
            }, 3);
            return 1;
        }
    }
    lua_pushnil(L);
    return 1;
}
static int menuitem_newindex(lua_State* L) {
    auto* m = checkMenuItem(L, 1);
    const char* key = luaL_checkstring(L, 2);
    QAction* a = m->action;
    if (!strcmp(key, "Caption")) {
        const QString text = QString::fromUtf8(luaL_checkstring(L, 3));
        if (a) { a->setText(text); if (a->menu()) a->menu()->setTitle(text); }
        else if (m->menu) m->menu->setTitle(text);
        return 0;
    }
    // OnPopup: called just before the menu shows (scripts tick, hide and enable their items there).
    // On a popup menu, and on an item that has a submenu.
    if (!strcmp(key, "OnPopup")) {
        QMenu* menu = m->menu ? m->menu.data() : a ? a->menu() : nullptr;
        if (!menu) return 0;
        if (menu->property("cePopupRef").isValid()) unrefCallback(menu->property("cePopupRef").toInt());
        QObject::disconnect(menu, &QMenu::aboutToShow, menu, nullptr);
        menu->setProperty("cePopupRef", QVariant());
        if (lua_isnil(L, 3)) return 0;
        luaL_checktype(L, 3, LUA_TFUNCTION);
        const int ref = storeCallback(L, 3);
        menu->setProperty("cePopupRef", ref);
        QObject::connect(menu, &QMenu::aboutToShow, menu, [ref, menu]() {
            if (!guiLuaState || ce::longCallActive()) return;
            lua_rawgeti(guiLuaState, LUA_REGISTRYINDEX, ref);
            pushMenuItem(guiLuaState, nullptr, menu, nullptr);
            if (lua_pcall(guiLuaState, 1, 0, 0) != LUA_OK) {
                const char* err = lua_tostring(guiLuaState, -1);
                ce::reportLuaCallbackError(std::string("OnPopup: ") + (err ? err : "unknown error"));
                lua_pop(guiLuaState, 1);
            }
        });
        return 0;
    }
    if (!a) return 0;
    if (!strcmp(key, "Name")) a->setObjectName(QString::fromUtf8(luaL_checkstring(L, 3)));
    else if (!strcmp(key, "Visible")) a->setVisible(lua_toboolean(L, 3));
    else if (!strcmp(key, "Enabled")) a->setEnabled(lua_toboolean(L, 3));
    else if (!strcmp(key, "AutoCheck") || !strcmp(key, "RadioItem")) a->setCheckable(lua_toboolean(L, 3) || a->isCheckable());
    else if (!strcmp(key, "Checked")) { a->setCheckable(true); a->setChecked(lua_toboolean(L, 3)); }
    else if ((!strcmp(key, "Shortcut") || !strcmp(key, "ShortCut")) && lua_type(L, 3) == LUA_TSTRING)
        a->setShortcut(QKeySequence(QString::fromUtf8(lua_tostring(L, 3))));
    else if (!strcmp(key, "Shortcut") || !strcmp(key, "ShortCut")) {
        // CE's TShortCut number: the key code, with Shift 0x2000, Ctrl 0x4000, Alt 0x8000.
        const lua_Integer code = luaL_checkinteger(L, 3);
        int keys = static_cast<int>(code & 0xFF);
        if (keys >= 0x70 && keys <= 0x87) keys = Qt::Key_F1 + (keys - 0x70);
        if (code & 0x2000) keys |= Qt::SHIFT;
        if (code & 0x4000) keys |= Qt::CTRL;
        if (code & 0x8000) keys |= Qt::ALT;
        a->setShortcut(code ? QKeySequence(keys) : QKeySequence());
    }
    else if (!strcmp(key, "ImageIndex")) a->setProperty("ceImageIndex", static_cast<qlonglong>(luaL_checkinteger(L, 3)));
    else if (!strcmp(key, "FontColor")) a->setProperty("ceFontColor", static_cast<qlonglong>(luaL_checkinteger(L, 3)));
    else if (!strcmp(key, "ImageList")) {
        if (a->property("ceImageListRef").isValid()) unrefCallback(a->property("ceImageListRef").toInt());
        a->setProperty("ceImageListRef", lua_isnil(L, 3) ? QVariant() : QVariant(storeCallback(L, 3)));
    }
    else if (!strcmp(key, "OnClick")) {
        clearCallback(a, clickCallbacks);
        if (lua_isnil(L, 3)) return 0;
        luaL_checktype(L, 3, LUA_TFUNCTION);
        const int ref = storeCallback(L, 3);
        CallbackBinding binding;
        binding.ref = ref;
        binding.connection = QObject::connect(a, &QAction::triggered, [ref, a]() { invokeMenuCallback(ref, a); });
        clickCallbacks[a] = binding;
        QObject::connect(a, &QObject::destroyed, [a]() { clearCallback(a, clickCallbacks); });
    }
    return 0;
}

static QObject* ownerObject(lua_State* L, int idx) {
    if (auto* ref = (LuaWidgetRef*)luaL_testudata(L, idx, WIDGET_MT); ref && ref->data) return ref->data->widget;
    if (auto* ref = (LuaMenuItemRef*)luaL_testudata(L, idx, MENUITEM_MT); ref && ref->data) {
        if (ref->data->bar) return ref->data->bar;
        if (ref->data->menu) return ref->data->menu;
        return ref->data->action;
    }
    return qApp;
}
static int l_createMenuItem(lua_State* L) {
    auto* action = new QAction(ownerObject(L, 1));
    pushMenuItem(L, action, nullptr, nullptr);
    return 1;
}
static int l_createPopupMenu(lua_State* L) {
    QObject* owner = ownerObject(L, 1);
    auto* menu = new QMenu(qobject_cast<QWidget*>(owner));
    if (!qobject_cast<QWidget*>(owner)) QObject::connect(qApp, &QObject::destroyed, menu, &QObject::deleteLater);
    pushMenuItem(L, nullptr, menu, nullptr);
    return 1;
}
static QMenuBar* menuBarOf(QWidget* w, bool create) {
    if (auto* main = qobject_cast<QMainWindow*>(w)) return main->menuBar();
    if (auto* bar = w->findChild<QMenuBar*>(QString(), Qt::FindDirectChildrenOnly)) return bar;
    if (!create) return nullptr;
    auto* bar = new QMenuBar(w);
    if (w->layout()) w->layout()->setMenuBar(bar);
    else { bar->setGeometry(0, 0, w->width(), bar->sizeHint().height()); bar->show(); }
    return bar;
}
static int l_createMainMenu(lua_State* L) {
    QWidget* form = getParentWidget(L, 1);
    if (!form) return luaL_error(L, "createMainMenu needs a form");
    pushMenuItem(L, nullptr, nullptr, menuBarOf(form, true));
    return 1;
}

void pushStringListFromText(lua_State* L, const std::string& text);   // scripting/lua_streams.cpp

// Strings: the items of a list or combo box (and a memo's lines).
static void pushStrings(lua_State* L, QWidget* w) {
    auto* ref = (LuaStringsRef*)lua_newuserdata(L, sizeof(LuaStringsRef));
    ref->data = nullptr;
    luaL_setmetatable(L, STRINGS_MT);
    ref->data = new LuaStrings{w};
}
static QWidget* liveStrings(lua_State* L, int idx) {
    auto* ref = (LuaStringsRef*)luaL_checkudata(L, idx, STRINGS_MT);
    if (!ref->data || !ref->data->widget) luaL_error(L, "the list has been destroyed");
    return ref->data->widget;
}
static int strings_gc(lua_State* L) {
    auto* ref = (LuaStringsRef*)luaL_checkudata(L, 1, STRINGS_MT);
    delete ref->data;
    ref->data = nullptr;
    return 0;
}
static QStringList stringsOf(QWidget* w) {
    QStringList out;
    if (auto* list = qobject_cast<QListWidget*>(w)) for (int i = 0; i < list->count(); ++i) out << list->item(i)->text();
    else if (auto* combo = qobject_cast<QComboBox*>(w)) for (int i = 0; i < combo->count(); ++i) out << combo->itemText(i);
    else if (auto* memo = qobject_cast<QPlainTextEdit*>(w)) { if (!memo->toPlainText().isEmpty()) out = memo->toPlainText().split('\n'); }
    else if (auto* radio = dynamic_cast<LuaRadioGroup*>(w)) out = radio->items();
    else if (qobject_cast<QTextBrowser*>(w)) {   // a MarkDownViewer: its Markdown text
        const QString text = w->property("ceMarkdown").toString();
        if (!text.isEmpty()) out = text.split('\n');
    }
    return out;
}
static void setStrings(QWidget* w, const QStringList& items) {
    if (auto* list = qobject_cast<QListWidget*>(w)) { list->clear(); list->addItems(items); }
    else if (auto* combo = qobject_cast<QComboBox*>(w)) { combo->clear(); combo->addItems(items); }
    else if (auto* memo = qobject_cast<QPlainTextEdit*>(w)) memo->setPlainText(items.join('\n'));
    else if (auto* radio = dynamic_cast<LuaRadioGroup*>(w)) radio->setItems(items);
    else if (auto* viewer = qobject_cast<QTextBrowser*>(w)) {
        const QString text = items.join('\n');
        viewer->setProperty("ceMarkdown", text);
        viewer->setMarkdown(text);
    }
}
static int strings_add(lua_State* L) {
    QWidget* w = liveStrings(L, 1);
    const QString text = QString::fromUtf8(luaL_checkstring(L, 2));
    if (auto* list = qobject_cast<QListWidget*>(w)) list->addItem(text);
    else if (auto* combo = qobject_cast<QComboBox*>(w)) combo->addItem(text);
    else if (auto* memo = qobject_cast<QPlainTextEdit*>(w)) memo->appendPlainText(text);
    else if (auto* radio = dynamic_cast<LuaRadioGroup*>(w)) radio->add(text);
    lua_pushinteger(L, stringsOf(w).size() - 1);
    return 1;
}
static int strings_clear(lua_State* L) { setStrings(liveStrings(L, 1), {}); return 0; }
static int strings_getString(lua_State* L) {
    const auto items = stringsOf(liveStrings(L, 1));
    const lua_Integer i = luaL_checkinteger(L, 2);
    lua_pushstring(L, i >= 0 && i < items.size() ? items[i].toUtf8().constData() : "");
    return 1;
}
static int strings_setString(lua_State* L) {
    QWidget* w = liveStrings(L, 1);
    auto items = stringsOf(w);
    const lua_Integer i = luaL_checkinteger(L, 2);
    if (i >= 0 && i < items.size()) { items[i] = QString::fromUtf8(luaL_checkstring(L, 3)); setStrings(w, items); }
    return 0;
}
static int strings_delete(lua_State* L) {
    QWidget* w = liveStrings(L, 1);
    auto items = stringsOf(w);
    const lua_Integer i = luaL_checkinteger(L, 2);
    if (i >= 0 && i < items.size()) { items.removeAt(i); setStrings(w, items); }
    return 0;
}
static int strings_insert(lua_State* L) {
    QWidget* w = liveStrings(L, 1);
    auto items = stringsOf(w);
    const lua_Integer i = std::clamp<lua_Integer>(luaL_checkinteger(L, 2), 0, items.size());
    items.insert(i, QString::fromUtf8(luaL_checkstring(L, 3)));
    setStrings(w, items);
    return 0;
}
static int strings_indexOf(lua_State* L) {
    lua_pushinteger(L, stringsOf(liveStrings(L, 1)).indexOf(QString::fromUtf8(luaL_checkstring(L, 2))));
    return 1;
}
static int strings_index(lua_State* L) {
    QWidget* w = liveStrings(L, 1);
    if (lua_type(L, 2) == LUA_TNUMBER) {
        const auto items = stringsOf(w);
        const lua_Integer i = lua_tointeger(L, 2);
        if (i >= 0 && i < items.size()) lua_pushstring(L, items[i].toUtf8().constData()); else lua_pushnil(L);
        return 1;
    }
    const char* key = luaL_checkstring(L, 2);
    auto method = [&](lua_CFunction f) {
        lua_pushvalue(L, 1);
        lua_pushcfunction(L, f);
        lua_pushcclosure(L, widget_bound_method, 2);
        return 1;
    };
    if (!strcmp(key, "Count")) { lua_pushinteger(L, stringsOf(w).size()); return 1; }
    if (!strcmp(key, "Text")) { lua_pushstring(L, stringsOf(w).join('\n').toUtf8().constData()); return 1; }
    if (!strcmp(key, "add") || !strcmp(key, "Add")) return method(strings_add);
    if (!strcmp(key, "clear") || !strcmp(key, "Clear")) return method(strings_clear);
    if (!strcmp(key, "getString")) return method(strings_getString);
    if (!strcmp(key, "setString")) return method(strings_setString);
    if (!strcmp(key, "delete") || !strcmp(key, "Delete")) return method(strings_delete);
    if (!strcmp(key, "insert") || !strcmp(key, "Insert")) return method(strings_insert);
    if (!strcmp(key, "indexOf") || !strcmp(key, "IndexOf")) return method(strings_indexOf);
    lua_pushnil(L);
    return 1;
}
static int strings_newindex(lua_State* L) {
    QWidget* w = liveStrings(L, 1);
    if (lua_type(L, 2) == LUA_TNUMBER) {
        auto items = stringsOf(w);
        const lua_Integer i = lua_tointeger(L, 2);
        if (i >= 0 && i < items.size()) { items[i] = QString::fromUtf8(luaL_checkstring(L, 3)); setStrings(w, items); }
        return 0;
    }
    if (!strcmp(luaL_checkstring(L, 2), "Text")) setStrings(w, QString::fromUtf8(luaL_checkstring(L, 3)).split('\n'));
    return 0;
}
static int strings_len(lua_State* L) { lua_pushinteger(L, stringsOf(liveStrings(L, 1)).size()); return 1; }

// Tree nodes.
static void pushTreeNode(lua_State* L, QTreeWidget* tree, QTreeWidgetItem* item) {
    auto* ref = (LuaTreeNodeRef*)lua_newuserdata(L, sizeof(LuaTreeNodeRef));
    ref->data = nullptr;
    luaL_setmetatable(L, TREENODE_MT);
    ref->data = new LuaTreeNode{tree, item};
}
static LuaTreeNode* liveTreeNode(lua_State* L, int idx, bool allowItems = false) {
    auto* ref = (LuaTreeNodeRef*)luaL_checkudata(L, idx, TREENODE_MT);
    if (!ref->data || !ref->data->tree) luaL_error(L, "the tree view has been destroyed");
    if (!ref->data->item ? !allowItems : !liveTreeItems().count(ref->data->item))
        luaL_error(L, "the tree node has been deleted");
    return ref->data;
}
// A node argument: nil (top level) or a node of `tree`.
static QTreeWidgetItem* optTreeNode(lua_State* L, int idx, QTreeWidget* tree) {
    if (lua_isnoneornil(L, idx)) return nullptr;
    auto* n = liveTreeNode(L, idx, true);
    if (n->tree != tree) luaL_error(L, "the node belongs to another tree view");
    return n->item;
}
static int treenode_gc(lua_State* L) {
    auto* ref = (LuaTreeNodeRef*)luaL_checkudata(L, 1, TREENODE_MT);
    delete ref->data;
    ref->data = nullptr;
    return 0;
}
static int treenode_eq(lua_State* L) {
    auto* a = (LuaTreeNodeRef*)luaL_testudata(L, 1, TREENODE_MT);
    auto* b = (LuaTreeNodeRef*)luaL_testudata(L, 2, TREENODE_MT);
    lua_pushboolean(L, a && b && a->data && b->data && a->data->tree == b->data->tree && a->data->item == b->data->item);
    return 1;
}
// Every node in display order (TTreeNodes.Item[i] counts them all).
static QList<QTreeWidgetItem*> allTreeItems(QTreeWidget* tree) {
    QList<QTreeWidgetItem*> out;
    std::function<void(QTreeWidgetItem*)> walk = [&](QTreeWidgetItem* item) {
        out << item;
        for (int i = 0; i < item->childCount(); ++i) walk(item->child(i));
    };
    for (int i = 0; i < tree->topLevelItemCount(); ++i) walk(tree->topLevelItem(i));
    return out;
}
static QTreeWidgetItem* newTreeItem(QTreeWidget* tree, QTreeWidgetItem* parent, const QString& text, int at = -1) {
    QTreeWidgetItem* item = nullptr;
    if (parent) {
        item = new LuaTreeItem(parent);
        if (at >= 0 && at < parent->childCount() - 1) parent->insertChild(at, parent->takeChild(parent->indexOfChild(item)));
    } else {
        item = new LuaTreeItem(tree);
        if (at >= 0 && at < tree->topLevelItemCount() - 1)
            tree->insertTopLevelItem(at, tree->takeTopLevelItem(tree->indexOfTopLevelItem(item)));
    }
    item->setText(0, text);
    return item;
}
// Items.add(text) / Items.add(node, text): after `node`, at its level.
static int treenodes_add(lua_State* L) {
    auto* self = liveTreeNode(L, 1, true);
    QTreeWidget* tree = self->tree;
    if (lua_type(L, 2) == LUA_TSTRING && lua_isnone(L, 3)) {
        pushTreeNode(L, tree, newTreeItem(tree, nullptr, QString::fromUtf8(lua_tostring(L, 2))));
        return 1;
    }
    QTreeWidgetItem* sibling = optTreeNode(L, 2, tree);
    const QString text = QString::fromUtf8(luaL_optstring(L, 3, ""));
    QTreeWidgetItem* parent = sibling ? sibling->parent() : nullptr;
    const int at = sibling ? (parent ? parent->indexOfChild(sibling) : tree->indexOfTopLevelItem(sibling)) + 1 : -1;
    pushTreeNode(L, tree, newTreeItem(tree, parent, text, at));
    return 1;
}
// Items.addChild(node, text): the last child of `node` (nil: top level).
static int treenodes_addChild(lua_State* L) {
    auto* self = liveTreeNode(L, 1, true);
    QTreeWidget* tree = self->tree;
    QTreeWidgetItem* parent = optTreeNode(L, 2, tree);
    pushTreeNode(L, tree, newTreeItem(tree, parent, QString::fromUtf8(luaL_optstring(L, 3, ""))));
    return 1;
}
// Items.addFirst(node, text) / addChildFirst(node, text).
static int treenodes_addFirst(lua_State* L) {
    auto* self = liveTreeNode(L, 1, true);
    QTreeWidget* tree = self->tree;
    QTreeWidgetItem* sibling = optTreeNode(L, 2, tree);
    pushTreeNode(L, tree, newTreeItem(tree, sibling ? sibling->parent() : nullptr, QString::fromUtf8(luaL_optstring(L, 3, "")), 0));
    return 1;
}
static int treenodes_addChildFirst(lua_State* L) {
    auto* self = liveTreeNode(L, 1, true);
    QTreeWidget* tree = self->tree;
    pushTreeNode(L, tree, newTreeItem(tree, optTreeNode(L, 2, tree), QString::fromUtf8(luaL_optstring(L, 3, "")), 0));
    return 1;
}
static int treenodes_clear(lua_State* L) { liveTreeNode(L, 1, true)->tree->clear(); return 0; }
static int treenodes_getItem(lua_State* L) {
    auto* self = liveTreeNode(L, 1, true);
    const auto items = allTreeItems(self->tree);
    const lua_Integer i = luaL_checkinteger(L, 2);
    if (i >= 0 && i < items.size()) pushTreeNode(L, self->tree, items[i]); else lua_pushnil(L);
    return 1;
}
static int treenode_delete(lua_State* L) { delete liveTreeNode(L, 1)->item; return 0; }
static int treenode_deleteChildren(lua_State* L) { qDeleteAll(liveTreeNode(L, 1)->item->takeChildren()); return 0; }
static int treenode_expand(lua_State* L) {
    auto* n = liveTreeNode(L, 1);
    n->item->setExpanded(true);
    if (lua_toboolean(L, 2)) for (auto* i : allTreeItems(n->tree)) { for (auto* p = i->parent(); p; p = p->parent()) if (p == n->item) { i->setExpanded(true); break; } }
    return 0;
}
static int treenode_collapse(lua_State* L) {
    auto* n = liveTreeNode(L, 1);
    n->item->setExpanded(false);
    if (lua_toboolean(L, 2)) for (auto* i : allTreeItems(n->tree)) { for (auto* p = i->parent(); p; p = p->parent()) if (p == n->item) { i->setExpanded(false); break; } }
    return 0;
}
static int treenode_makeVisible(lua_State* L) { auto* n = liveTreeNode(L, 1); n->tree->scrollToItem(n->item); return 0; }
static int treenode_getFirstChild(lua_State* L) {
    auto* n = liveTreeNode(L, 1);
    if (n->item->childCount()) pushTreeNode(L, n->tree, n->item->child(0)); else lua_pushnil(L);
    return 1;
}
static int treenode_getNextSibling(lua_State* L) {
    auto* n = liveTreeNode(L, 1);
    QTreeWidgetItem* p = n->item->parent();
    const int at = p ? p->indexOfChild(n->item) : n->tree->indexOfTopLevelItem(n->item);
    QTreeWidgetItem* next = p ? p->child(at + 1) : n->tree->topLevelItem(at + 1);
    if (next) pushTreeNode(L, n->tree, next); else lua_pushnil(L);
    return 1;
}
// The node after this one in the tree's order (depth first), or before it.
static int treenode_getNext(lua_State* L) {
    auto* n = liveTreeNode(L, 1);
    const auto all = allTreeItems(n->tree);
    const auto at = all.indexOf(n->item);
    if (at >= 0 && at + 1 < all.size()) pushTreeNode(L, n->tree, all[at + 1]); else lua_pushnil(L);
    return 1;
}
static int treenode_getPrev(lua_State* L) {
    auto* n = liveTreeNode(L, 1);
    const auto all = allTreeItems(n->tree);
    const auto at = all.indexOf(n->item);
    if (at > 0) pushTreeNode(L, n->tree, all[at - 1]); else lua_pushnil(L);
    return 1;
}
static int treenode_getPrevSibling(lua_State* L) {
    auto* n = liveTreeNode(L, 1);
    QTreeWidgetItem* p = n->item->parent();
    const int at = p ? p->indexOfChild(n->item) : n->tree->indexOfTopLevelItem(n->item);
    QTreeWidgetItem* prev = at <= 0 ? nullptr : p ? p->child(at - 1) : n->tree->topLevelItem(at - 1);
    if (prev) pushTreeNode(L, n->tree, prev); else lua_pushnil(L);
    return 1;
}
static int treenode_getLastChild(lua_State* L) {
    auto* n = liveTreeNode(L, 1);
    if (n->item->childCount()) pushTreeNode(L, n->tree, n->item->child(n->item->childCount() - 1)); else lua_pushnil(L);
    return 1;
}
// node.add(text): a child node at the end.
static int treenode_add(lua_State* L) {
    auto* n = liveTreeNode(L, 1);
    const char* text = luaL_optstring(L, 2, "");
    pushTreeNode(L, n->tree, newTreeItem(n->tree, n->item, QString::fromUtf8(text)));
    return 1;
}
// getDisplayRect(): where the node is shown, as {Left, Top, Right, Bottom}.
static int treenode_getDisplayRect(lua_State* L) {
    auto* n = liveTreeNode(L, 1);
    const QRect r = n->tree->visualItemRect(n->item);
    lua_createtable(L, 0, 4);
    lua_pushinteger(L, r.left()); lua_setfield(L, -2, "Left");
    lua_pushinteger(L, r.top()); lua_setfield(L, -2, "Top");
    lua_pushinteger(L, r.right() + 1); lua_setfield(L, -2, "Right");
    lua_pushinteger(L, r.bottom() + 1); lua_setfield(L, -2, "Bottom");
    return 1;
}
static int treenode_index(lua_State* L) {
    auto method = [&](lua_CFunction f) {
        lua_pushvalue(L, 1);
        lua_pushcfunction(L, f);
        lua_pushcclosure(L, widget_bound_method, 2);
        return 1;
    };
    auto* ref = (LuaTreeNodeRef*)luaL_checkudata(L, 1, TREENODE_MT);
    const bool isItems = ref->data && !ref->data->item;
    auto* n = liveTreeNode(L, 1, true);
    QTreeWidget* tree = n->tree;
    if (lua_type(L, 2) == LUA_TNUMBER) {   // Items[i] (all nodes) or node[i] (children)
        const lua_Integer i = lua_tointeger(L, 2);
        QTreeWidgetItem* item = nullptr;
        if (isItems) { const auto all = allTreeItems(tree); if (i >= 0 && i < all.size()) item = all[i]; }
        else if (i >= 0 && i < n->item->childCount()) item = n->item->child(static_cast<int>(i));
        if (item) pushTreeNode(L, tree, item); else lua_pushnil(L);
        return 1;
    }
    const char* key = luaL_checkstring(L, 2);
    if (isItems) {
        if (!strcmp(key, "Count")) { lua_pushinteger(L, allTreeItems(tree).size()); return 1; }
        if (!strcmp(key, "add") || !strcmp(key, "Add")) return method(treenodes_add);
        if (!strcmp(key, "addChild") || !strcmp(key, "AddChild")) return method(treenodes_addChild);
        if (!strcmp(key, "addFirst") || !strcmp(key, "AddFirst")) return method(treenodes_addFirst);
        if (!strcmp(key, "addChildFirst") || !strcmp(key, "AddChildFirst")) return method(treenodes_addChildFirst);
        if (!strcmp(key, "clear") || !strcmp(key, "Clear")) return method(treenodes_clear);
        if (!strcmp(key, "getItem") || !strcmp(key, "Item")) return method(treenodes_getItem);
        if (!strcmp(key, "getCount")) return method([](lua_State* S) -> int {
            lua_pushinteger(S, allTreeItems(liveTreeNode(S, 1, true)->tree).size());
            return 1;
        });
        // insert(node, text): a sibling before node; insertBehind(node, text): after it.
        if (!strcmp(key, "insert") || !strcmp(key, "insertBehind")) {
            const bool behind = key[6] == 'B';
            lua_pushvalue(L, 1);
            lua_pushboolean(L, behind);
            lua_pushcclosure(L, [](lua_State* S) -> int {
                if (lua_gettop(S) >= 1 && lua_rawequal(S, 1, lua_upvalueindex(1))) lua_remove(S, 1);
                lua_pushvalue(S, lua_upvalueindex(1));
                lua_insert(S, 1);   // items, node, text
                auto* self = liveTreeNode(S, 1, true);
                QTreeWidget* tree = self->tree;
                QTreeWidgetItem* sibling = optTreeNode(S, 2, tree);
                const char* text = luaL_optstring(S, 3, "");
                QTreeWidgetItem* parent = sibling ? sibling->parent() : nullptr;
                int at = -1;
                if (sibling) at = (parent ? parent->indexOfChild(sibling) : tree->indexOfTopLevelItem(sibling)) +
                                  (lua_toboolean(S, lua_upvalueindex(2)) ? 1 : 0);
                pushTreeNode(S, tree, newTreeItem(tree, parent, QString::fromUtf8(text), at));
                return 1;
            }, 2);
            return 1;
        }
        if (!strcmp(key, "getFirstVisibleNode") || !strcmp(key, "getLastVisibleNode")) {
            const bool last = key[3] == 'L';
            return method(last ? static_cast<lua_CFunction>([](lua_State* S) -> int {
                QTreeWidget* tree = liveTreeNode(S, 1, true)->tree;
                QTreeWidgetItem* item = tree->topLevelItemCount() ? tree->topLevelItem(tree->topLevelItemCount() - 1) : nullptr;
                while (item && item->isExpanded() && item->childCount()) item = item->child(item->childCount() - 1);
                if (item) pushTreeNode(S, tree, item); else lua_pushnil(S);
                return 1;
            }) : static_cast<lua_CFunction>([](lua_State* S) -> int {
                QTreeWidget* tree = liveTreeNode(S, 1, true)->tree;
                if (tree->topLevelItemCount()) pushTreeNode(S, tree, tree->topLevelItem(0)); else lua_pushnil(S);
                return 1;
            }));
        }
        lua_pushnil(L);
        return 1;
    }
    QTreeWidgetItem* item = n->item;
    if (!strcmp(key, "Text")) { lua_pushstring(L, item->text(0).toUtf8().constData()); return 1; }
    if (!strcmp(key, "Data")) { lua_pushinteger(L, item->data(0, Qt::UserRole).toLongLong()); return 1; }
    if (!strcmp(key, "Expanded")) { lua_pushboolean(L, item->isExpanded()); return 1; }
    if (!strcmp(key, "Selected")) { lua_pushboolean(L, item->isSelected()); return 1; }
    if (!strcmp(key, "Count")) { lua_pushinteger(L, item->childCount()); return 1; }
    if (!strcmp(key, "HasChildren")) { lua_pushboolean(L, item->childCount() > 0); return 1; }
    if (!strcmp(key, "Index")) {
        lua_pushinteger(L, item->parent() ? item->parent()->indexOfChild(item) : tree->indexOfTopLevelItem(item));
        return 1;
    }
    if (!strcmp(key, "AbsoluteIndex")) { lua_pushinteger(L, allTreeItems(tree).indexOf(item)); return 1; }
    if (!strcmp(key, "Level")) { int level = 0; for (auto* p = item->parent(); p; p = p->parent()) ++level; lua_pushinteger(L, level); return 1; }
    if (!strcmp(key, "Parent")) { if (item->parent()) pushTreeNode(L, tree, item->parent()); else lua_pushnil(L); return 1; }
    if (!strcmp(key, "Items")) { lua_pushvalue(L, 1); return 1; }   // node.Items[i]: its children
    if (!strcmp(key, "TreeView") || !strcmp(key, "Owner")) { pushWidget(L, tree); return 1; }
    if (!strcmp(key, "delete") || !strcmp(key, "Delete")) return method(treenode_delete);
    if (!strcmp(key, "deleteChildren") || !strcmp(key, "DeleteChildren")) return method(treenode_deleteChildren);
    if (!strcmp(key, "expand") || !strcmp(key, "Expand")) return method(treenode_expand);
    if (!strcmp(key, "collapse") || !strcmp(key, "Collapse")) return method(treenode_collapse);
    if (!strcmp(key, "makeVisible") || !strcmp(key, "MakeVisible")) return method(treenode_makeVisible);
    if (!strcmp(key, "getFirstChild") || !strcmp(key, "GetFirstChild")) return method(treenode_getFirstChild);
    if (!strcmp(key, "getNextSibling") || !strcmp(key, "GetNextSibling")) return method(treenode_getNextSibling);
    if (!strcmp(key, "getPrevSibling") || !strcmp(key, "GetPrevSibling")) return method(treenode_getPrevSibling);
    if (!strcmp(key, "getLastChild") || !strcmp(key, "GetLastChild")) return method(treenode_getLastChild);
    if (!strcmp(key, "getNext") || !strcmp(key, "GetNext")) return method(treenode_getNext);
    if (!strcmp(key, "getPrev") || !strcmp(key, "GetPrev")) return method(treenode_getPrev);
    if (!strcmp(key, "add") || !strcmp(key, "Add")) return method(treenode_add);
    if (!strcmp(key, "getDisplayRect")) return method(treenode_getDisplayRect);
    if (!strcmp(key, "MultiSelected")) { lua_pushboolean(L, item->isSelected()); return 1; }
    // ImageIndex, SelectedIndex, StateIndex: kept (Wolf CE's trees show no images).
    if (!strcmp(key, "ImageIndex") || !strcmp(key, "SelectedIndex") || !strcmp(key, "StateIndex")) {
        const int role = key[0] == 'I' ? Qt::UserRole + 8 : key[1] == 'e' ? Qt::UserRole + 9 : Qt::UserRole + 10;
        const QVariant v = item->data(0, role);
        lua_pushinteger(L, v.isValid() ? v.toLongLong() : -1);
        return 1;
    }
    // getText() / getData() and the other accessors.
    if (!strncmp(key, "get", 3) && key[3] >= 'A' && key[3] <= 'Z') {
        lua_pushvalue(L, 1);
        lua_pushstring(L, key + 3);
        lua_pushcclosure(L, [](lua_State* S) -> int {
            lua_settop(S, 0);
            lua_pushvalue(S, lua_upvalueindex(1));
            lua_pushvalue(S, lua_upvalueindex(2));
            return treenode_index(S);
        }, 2);
        return 1;
    }
    lua_pushnil(L);
    return 1;
}
static int treenode_newindex(lua_State* L) {
    auto* n = liveTreeNode(L, 1);
    const char* key = luaL_checkstring(L, 2);
    if (!strcmp(key, "Text")) n->item->setText(0, QString::fromUtf8(luaL_checkstring(L, 3)));
    else if (!strcmp(key, "Data")) n->item->setData(0, Qt::UserRole, QVariant::fromValue<qlonglong>(luaL_checkinteger(L, 3)));
    else if (!strcmp(key, "Expanded")) n->item->setExpanded(lua_toboolean(L, 3));
    else if (!strcmp(key, "MultiSelected")) n->item->setSelected(lua_toboolean(L, 3));
    else if (!strcmp(key, "ImageIndex") || !strcmp(key, "SelectedIndex") || !strcmp(key, "StateIndex")) {
        const int role = key[0] == 'I' ? Qt::UserRole + 8 : key[1] == 'e' ? Qt::UserRole + 9 : Qt::UserRole + 10;
        n->item->setData(0, role, QVariant::fromValue<qlonglong>(luaL_checkinteger(L, 3)));
    }
    else if (!strcmp(key, "Selected")) {
        if (lua_toboolean(L, 3)) n->tree->setCurrentItem(n->item);
        else n->item->setSelected(false);
    }
    return 0;
}

// CE's dialog filter "Tables|*.CT|All files|*" in Qt's form.
static QString qtFilter(const QString& ce) {
    const auto parts = ce.split('|');
    QStringList out;
    for (int i = 0; i + 1 < parts.size(); i += 2)
        out << parts[i] + " (" + QString(parts[i + 1]).replace(';', ' ') + ")";
    return out.isEmpty() ? ce : out.join(";;");
}
static int filedialog_execute(lua_State* L) {
    auto* dialog = qobject_cast<QFileDialog*>(liveWidget(L, 1));
    lua_pushboolean(L, dialog && dialog->exec() == QDialog::Accepted);
    return 1;
}
static bool isFindDialog(QWidget* w) { return w && w->objectName() == "ceFindDialog"; }
static int finddialog_execute(lua_State* L) {
    auto* dialog = liveWidget(L, 1);
    if (!isFindDialog(dialog)) return 0;
    dialog->show();
    dialog->raise();
    dialog->activateWindow();
    lua_pushboolean(L, true);
    return 1;
}
static int colordialog_execute(lua_State* L) {
    auto* dialog = qobject_cast<QColorDialog*>(liveWidget(L, 1));
    lua_pushboolean(L, dialog && dialog->exec() == QDialog::Accepted);
    return 1;
}

// A page of a page control (TTabSheet): its QTabWidget, or null.
static QTabWidget* tabWidgetOfPage(QWidget* page) {
    auto* stack = qobject_cast<QStackedWidget*>(page ? page->parentWidget() : nullptr);
    auto* tabs = qobject_cast<QTabWidget*>(stack ? stack->parentWidget() : nullptr);
    return tabs && tabs->indexOf(page) >= 0 ? tabs : nullptr;
}
// pageControl.addTab(): a new page (TTabSheet) whose Caption is its tab.
// getExtraWidth(): the pixels of a combo box that are not its text: the
// frame and the arrow button.
static int combobox_getExtraWidth(lua_State* L) {
    auto* combo = qobject_cast<QComboBox*>(liveWidget(L, 1));
    if (!combo) { lua_pushinteger(L, 0); return 1; }
    QStyleOptionComboBox option;
    option.initFrom(combo);
    option.editable = combo->isEditable();
    const QRect text = combo->style()->subControlRect(QStyle::CC_ComboBox, &option, QStyle::SC_ComboBoxEditField, combo);
    lua_pushinteger(L, std::max(0, combo->width() - text.width()));
    return 1;
}
static int pagecontrol_addTab(lua_State* L) {
    auto* tabs = qobject_cast<QTabWidget*>(liveWidget(L, 1));
    if (!tabs) return luaL_error(L, "addTab needs a page control");
    auto* page = new QWidget;
    markAbsolute(page);
    tabs->addTab(page, QString::fromUtf8(luaL_optstring(L, 2, "")));
    trackDestroyed(page);
    pushWidget(L, page);
    return 1;
}

// Extra properties of the tier 2 widgets: -1 when `key` is not one of them.
// ── Image (CE's TImage) and Calendar ──

static ce::LuaImageWidget* liveImage(lua_State* L) {
    auto* image = dynamic_cast<ce::LuaImageWidget*>(liveWidget(L, 1));
    if (!image) luaL_error(L, "not an Image");
    return image;
}
static int image_getPicture(lua_State* L) {
    auto* image = liveImage(L);
    ce::pushPicture(L, image->picture, image);
    return 1;
}
// setPicture(picture), and Image.Picture = picture: copies the picture in.
static int image_setPicture(lua_State* L) {
    auto* image = liveImage(L);
    auto source = ce::pictureImageAt(L, 2);
    if (!source) return luaL_error(L, "setPicture needs a Picture, Bitmap, PNG, Jpeg or Icon");
    if (source != image->picture) *image->picture = *source;
    image->update();
    return 0;
}
static int image_loadImageFromFile(lua_State* L) {
    auto* image = liveImage(L);
    const char* path = luaL_checkstring(L, 2);
    ce::checkLuaFileRead(L, path);
    bool ok;
    {
        QImage loaded;
        ok = loaded.load(QString::fromUtf8(path));
        if (ok) *image->picture = std::move(loaded);
    }
    image->update();
    lua_pushboolean(L, ok);
    return 1;
}
static int image_getStretch(lua_State* L) { lua_pushboolean(L, liveImage(L)->stretch); return 1; }
static int image_setStretch(lua_State* L) { auto* i = liveImage(L); i->stretch = lua_toboolean(L, 2); i->update(); return 0; }
static int image_getTransparent(lua_State* L) { lua_pushboolean(L, liveImage(L)->transparent); return 1; }
static int image_setTransparent(lua_State* L) { auto* i = liveImage(L); i->transparent = lua_toboolean(L, 2); i->update(); return 0; }

// Calendar.DateTime: days since December 30, 1899 (Lazarus's TDateTime).
static const QDate kDateTimeEpoch(1899, 12, 30);
static int calendar_getDateLocalFormat(lua_State* L) {
    auto* calendar = qobject_cast<QCalendarWidget*>(liveWidget(L, 1));
    if (!calendar) return luaL_error(L, "not a Calendar");
    lua_pushstring(L, QLocale::system().toString(calendar->selectedDate(), QLocale::ShortFormat).toUtf8().constData());
    return 1;
}

// ── The Memory Viewer for table Lua ──
// CE's Memoryview (getMemoryViewForm()), with its DisassemblerView and
// HexadecimalView. The panes publish CE's members as Qt properties and
// methods, so this file reaches them by name and needs not link them.
static bool isMemoryViewer(QWidget* w) { return w && w->inherits("ce::gui::MemoryBrowser"); }
static bool isViewerPane(QWidget* w) { return w && (w->inherits("ce::gui::HexView") || w->inherits("ce::gui::DisasmView")); }
static QWidget* viewerPane(QWidget* viewer, const char* className) {
    for (auto* child : viewer->findChildren<QWidget*>())
        if (child->inherits(className)) return child;
    return nullptr;
}

static int memoryViewer_marked(lua_State* L, const char* name) {
    QWidget* w = liveWidget(L, 1);
    const qulonglong address = lua_gettop(L) >= 2 ? static_cast<qulonglong>(luaL_checkinteger(L, 2)) : 0;
    bool marked = false;
    if (!strcmp(name, "isMarkedAddress"))
        QMetaObject::invokeMethod(w, name, Qt::DirectConnection, Q_RETURN_ARG(bool, marked), Q_ARG(qulonglong, address));
    else if (!strcmp(name, "clearMarkedAddresses"))
        QMetaObject::invokeMethod(w, name, Qt::DirectConnection);
    else
        QMetaObject::invokeMethod(w, name, Qt::DirectConnection, Q_ARG(qulonglong, address));
    if (strcmp(name, "isMarkedAddress")) return 0;
    lua_pushboolean(L, marked);
    return 1;
}
static int memoryViewer_addMarkedAddress(lua_State* L) { return memoryViewer_marked(L, "addMarkedAddress"); }
static int memoryViewer_removeMarkedAddress(lua_State* L) { return memoryViewer_marked(L, "removeMarkedAddress"); }
static int memoryViewer_clearMarkedAddresses(lua_State* L) { return memoryViewer_marked(L, "clearMarkedAddresses"); }
static int memoryViewer_isMarkedAddress(lua_State* L) { return memoryViewer_marked(L, "isMarkedAddress"); }

// The function of the selected instruction, one line per instruction in
// disassemble()'s form ("address - bytes - opcode : extra"): from the start
// of the symbol it is in (else the selected instruction) to its first return.
static int memoryViewer_disassembleSelectedFunction(lua_State* L) {
    QWidget* pane = viewerPane(liveWidget(L, 1), "ce::gui::DisasmView");
    const lua_Integer selected = pane ? static_cast<lua_Integer>(pane->property("SelectedAddress").toULongLong()) : 0;
    if (!selected) { lua_pushnil(L); lua_pushliteral(L, "no instruction is selected"); return 2; }
    static const char* chunk =
        "local selected = ...\n"
        "local start = selected\n"
        "local name = getNameFromAddress(selected) or ''\n"
        "local offset = name:find('!', 1, true) and name:match('%+0x(%x+)$')\n"
        "if offset then start = selected - tonumber(offset, 16) end\n"
        "local lines, address = {}, start\n"
        "for _ = 1, 4096 do\n"
        "  local line, size = disassemble(address)\n"
        "  if not line or not size or size <= 0 then break end\n"
        "  lines[#lines + 1] = line\n"
        "  address = address + size\n"
        "  local _, _, text = splitDisassembledString(line)\n"
        "  local opcode = text:match('^(%S+)')\n"
        "  if address > selected and (opcode == 'ret' or opcode == 'retn' or opcode == 'retf') then break end\n"
        "end\n"
        "return table.concat(lines, '\\n')\n";
    if (luaL_loadbuffer(L, chunk, strlen(chunk), "=disassembleSelectedFunction") != LUA_OK) return lua_error(L);
    lua_pushinteger(L, selected);
    lua_call(L, 1, 1);
    return 1;
}

// One hook per pane calls the table's OnAddressChange, OnByteSelect and
// OnSelectionChange with (pane, address[, address2]).
static void ensureViewEventHook(QWidget* pane) {
    if (pane->property("ceViewEvents").isValid()) return;
    ce::gui::ViewEventHook hook = [](QObject* object, const char* event, uint64_t a, uint64_t b) {
        auto* widget = qobject_cast<QWidget*>(object);
        const QVariant ref = object->property((QByteArray("ce") + event + "Ref").constData());
        if (!guiLuaState || !widget || !ref.isValid() || ce::longCallActive()) return;
        lua_rawgeti(guiLuaState, LUA_REGISTRYINDEX, ref.toInt());
        pushWidget(guiLuaState, widget);
        lua_pushinteger(guiLuaState, static_cast<lua_Integer>(a));
        int args = 2;
        if (strcmp(event, "OnAddressChange")) { lua_pushinteger(guiLuaState, static_cast<lua_Integer>(b)); args = 3; }
        if (lua_pcall(guiLuaState, args, 0, 0) != LUA_OK) {
            const char* err = lua_tostring(guiLuaState, -1);
            std::fprintf(stderr, "[CE Lua GUI] %s error: %s\n", event, err ? err : "unknown error");
            ce::reportLuaCallbackError(err ? err : "unknown error");
            lua_pop(guiLuaState, 1);
        }
    };
    pane->setProperty("ceViewEvents", QVariant::fromValue(hook));
}

// The hex pane's text hooks: fn(sender, address, text) returns the text to draw.
static void ensureViewTextHook(QWidget* pane) {
    if (pane->property("ceViewText").isValid()) return;
    ce::gui::ViewTextHook hook = [](QObject* object, const char* event, uint64_t address, const QString& text) -> QString {
        auto* widget = qobject_cast<QWidget*>(object);
        const QVariant ref = object->property((QByteArray("ce") + event + "Ref").constData());
        if (!guiLuaState || !widget || !ref.isValid() || ce::longCallActive()) return text;
        lua_rawgeti(guiLuaState, LUA_REGISTRYINDEX, ref.toInt());
        pushWidget(guiLuaState, widget);
        lua_pushinteger(guiLuaState, static_cast<lua_Integer>(address));
        lua_pushstring(guiLuaState, text.toUtf8().constData());
        if (lua_pcall(guiLuaState, 3, 1, 0) != LUA_OK) {
            const char* err = lua_tostring(guiLuaState, -1);
            std::fprintf(stderr, "[CE Lua GUI] %s error: %s\n", event, err ? err : "unknown error");
            ce::reportLuaCallbackError(err ? err : "unknown error");
            lua_pop(guiLuaState, 1);
            // One report, not one a byte: the hook is dropped after an error.
            const QVariant old = object->property((QByteArray("ce") + event + "Ref").constData());
            if (old.isValid()) unrefCallback(old.toInt());
            object->setProperty((QByteArray("ce") + event + "Ref").constData(), QVariant());
            return text;
        }
        QString result = lua_type(guiLuaState, -1) == LUA_TSTRING ? QString::fromUtf8(lua_tostring(guiLuaState, -1)) : text;
        lua_pop(guiLuaState, 1);
        return result;
    };
    pane->setProperty("ceViewText", QVariant::fromValue(hook));
}
// The disassembler's OnExtraLineRender: fn(sender, address, aboveInstruction,
// selected) returns a picture (a Bitmap or Picture) and, optionally, where in
// its strip it goes. The sender is CE's DisassemblerviewLine: a table with
// the line's Address, Selected and Owner (the view).
static void ensureViewLineImageHook(QWidget* pane) {
    if (pane->property("ceViewLineImage").isValid()) return;
    ce::gui::ViewLineImageHook hook = [](QObject* object, uint64_t address, bool above, bool selected) -> ce::gui::LineImage {
        auto* widget = qobject_cast<QWidget*>(object);
        const char* refName = "ceOnExtraLineRenderRef";
        const QVariant ref = object->property(refName);
        if (!guiLuaState || !widget || !ref.isValid() || ce::longCallActive()) return {};
        lua_State* L = guiLuaState;
        const int top = lua_gettop(L);
        lua_rawgeti(L, LUA_REGISTRYINDEX, ref.toInt());
        lua_newtable(L);
        lua_pushinteger(L, static_cast<lua_Integer>(address));
        lua_setfield(L, -2, "Address");
        lua_pushboolean(L, selected);
        lua_setfield(L, -2, "Selected");
        pushWidget(L, widget);
        lua_setfield(L, -2, "Owner");
        lua_pushliteral(L, "TDisassemblerviewLine");
        lua_setfield(L, -2, "ClassName");
        lua_pushinteger(L, static_cast<lua_Integer>(address));
        lua_pushboolean(L, above);
        lua_pushboolean(L, selected);
        if (lua_pcall(L, 4, 3, 0) != LUA_OK) {
            const char* err = lua_tostring(L, -1);
            std::fprintf(stderr, "[CE Lua GUI] OnExtraLineRender error: %s\n", err ? err : "unknown error");
            ce::reportLuaCallbackError(err ? err : "unknown error");
            lua_settop(L, top);
            // One report, not one a line: the hook is dropped after an error.
            unrefCallback(ref.toInt());
            object->setProperty(refName, QVariant());
            return {};
        }
        ce::gui::LineImage line;
        if (auto image = ce::pictureImageAt(L, top + 1)) line.image = *image;
        if (lua_isinteger(L, top + 2)) line.x = static_cast<int>(std::clamp<lua_Integer>(lua_tointeger(L, top + 2), 0, 1 << 20));
        if (lua_isinteger(L, top + 3)) line.y = static_cast<int>(std::clamp<lua_Integer>(lua_tointeger(L, top + 3), 0, 1 << 20));
        lua_settop(L, top);
        return line;
    };
    pane->setProperty("ceViewLineImage", QVariant::fromValue(hook));
}
static bool isLineImageHook(QWidget* w, const char* key) {
    return w->inherits("ce::gui::DisasmView") && !strcmp(key, "OnExtraLineRender");
}

static bool isTextHook(QWidget* w, const char* key) {
    return w->inherits("ce::gui::HexView") && (!strcmp(key, "OnValueRender") || !strcmp(key, "OnCharacterRender"));
}

static bool isViewEvent(QWidget* w, const char* key) {
    if (isTextHook(w, key) || isLineImageHook(w, key)) return true;
    if (w->inherits("ce::gui::HexView")) return !strcmp(key, "OnAddressChange") || !strcmp(key, "OnByteSelect");
    return !strcmp(key, "OnSelectionChange");
}

// CE's OrderedList over a Memory Viewer's back history (HexadecimalView.History):
// Count, push(address), pop() and peek(); nil from pop and peek when empty.
static QWidget* historyViewer(lua_State* L) {
    lua_getfield(L, 1, "__viewer");
    QWidget* viewer = liveWidget(L, -1);
    lua_pop(L, 1);
    return viewer;
}
static int history_call(lua_State* L, const char* name) {
    luaL_checktype(L, 1, LUA_TTABLE);
    QWidget* viewer = historyViewer(L);
    if (!strcmp(name, "historyPush")) {
        QMetaObject::invokeMethod(viewer, name, Qt::DirectConnection, Q_ARG(qulonglong, static_cast<qulonglong>(luaL_checkinteger(L, 2))));
        return 0;
    }
    int count = 0;
    QMetaObject::invokeMethod(viewer, "historyCount", Qt::DirectConnection, Q_RETURN_ARG(int, count));
    if (!count) { lua_pushnil(L); return 1; }
    qulonglong value = 0;
    QMetaObject::invokeMethod(viewer, name, Qt::DirectConnection, Q_RETURN_ARG(qulonglong, value));
    lua_pushinteger(L, static_cast<lua_Integer>(value));
    return 1;
}
static int history_push(lua_State* L) { return history_call(L, "historyPush"); }
static int history_pop(lua_State* L) { return history_call(L, "historyPop"); }
static int history_peek(lua_State* L) { return history_call(L, "historyPeek"); }
static int history_index(lua_State* L) {
    const char* key = luaL_checkstring(L, 2);
    if (!strcmp(key, "Count")) {
        int count = 0;
        QMetaObject::invokeMethod(historyViewer(L), "historyCount", Qt::DirectConnection, Q_RETURN_ARG(int, count));
        lua_pushinteger(L, count);
        return 1;
    }
    if (!strcmp(key, "ClassName")) { lua_pushliteral(L, "TOrderedList"); return 1; }
    lua_pushnil(L);
    return 1;
}
static void pushViewerHistory(lua_State* L, QWidget* viewer) {
    lua_newtable(L);
    pushWidget(L, viewer);
    lua_setfield(L, -2, "__viewer");
    // obj.push(x) and obj:push(x) both: the functions take the list first,
    // so the dot form is bound to it here.
    for (auto [name, f] : {std::pair<const char*, lua_CFunction>{"push", history_push}, {"pop", history_pop}, {"peek", history_peek}}) {
        lua_pushvalue(L, -1);
        lua_pushcclosure(L, f, 0);
        lua_pushcclosure(L, [](lua_State* L) -> int {
            // Called as list.f(...) or list:f(...): put the list first once.
            const bool colon = lua_gettop(L) >= 1 && lua_rawequal(L, 1, lua_upvalueindex(1));
            if (!colon) { lua_pushvalue(L, lua_upvalueindex(1)); lua_insert(L, 1); }
            lua_pushvalue(L, lua_upvalueindex(2));
            lua_insert(L, 1);
            lua_call(L, lua_gettop(L) - 1, LUA_MULTRET);
            return lua_gettop(L);
        }, 2);
        lua_setfield(L, -2, name);
    }
    lua_newtable(L);
    lua_pushcfunction(L, history_index);
    lua_setfield(L, -2, "__index");
    lua_setmetatable(L, -2);
}

static int memoryViewerIndex(lua_State* L, QWidget* w, const char* key) {
    auto method = [&](lua_CFunction f) { lua_pushcfunction(L, f); return 1; };   // bound by widget_index
    if (isMemoryViewer(w)) {
        if (!strcmp(key, "DisassemblerView") || !strcmp(key, "HexadecimalView")) {
            QWidget* pane = viewerPane(w, key[0] == 'D' ? "ce::gui::DisasmView" : "ce::gui::HexView");
            if (pane) pushWidget(L, pane); else lua_pushnil(L);
            return 1;
        }
        if (!strcmp(key, "addMarkedAddress")) return method(memoryViewer_addMarkedAddress);
        if (!strcmp(key, "removeMarkedAddress")) return method(memoryViewer_removeMarkedAddress);
        if (!strcmp(key, "clearMarkedAddresses")) return method(memoryViewer_clearMarkedAddresses);
        if (!strcmp(key, "isMarkedAddress")) return method(memoryViewer_isMarkedAddress);
        if (!strcmp(key, "disassembleSelectedFunction")) return method(memoryViewer_disassembleSelectedFunction);
        if (!strcmp(key, "ClassName")) { lua_pushliteral(L, "TMemoryBrowser"); return 1; }
        return -1;
    }
    if (!isViewerPane(w)) return -1;
    if (!strcmp(key, "ClassName")) {
        lua_pushstring(L, w->inherits("ce::gui::HexView") ? "THexView" : "TDisassemblerview");
        return 1;
    }
    if (!strcmp(key, "Osb") && w->inherits("ce::gui::DisasmView")) {
        // CE's Osb: the view's picture, a Bitmap as the view is drawn now.
        QWidget* view = static_cast<QAbstractScrollArea*>(w)->viewport();
        lua_getglobal(L, "createBitmap");
        lua_pushinteger(L, std::max(1, view->width()));
        lua_pushinteger(L, std::max(1, view->height()));
        lua_call(L, 2, 1);
        if (auto image = ce::pictureImageAt(L, -1))
            *image = view->grab().toImage().convertToFormat(QImage::Format_ARGB32_Premultiplied);
        return 1;
    }
    if (!strcmp(key, "History") && w->inherits("ce::gui::HexView")) {
        QWidget* viewer = w->window();
        if (isMemoryViewer(viewer)) pushViewerHistory(L, viewer); else lua_pushnil(L);
        return 1;
    }
    if (isViewEvent(w, key)) {
        const QVariant ref = w->property((QByteArray("ce") + key + "Ref").constData());
        if (ref.isValid()) lua_rawgeti(L, LUA_REGISTRYINDEX, ref.toInt()); else lua_pushnil(L);
        return 1;
    }
    // CE's members, which the pane declares itself (not those of its Qt bases).
    const QMetaObject* meta = w->metaObject();
    const int index = meta->indexOfProperty(key);
    if (index < QAbstractScrollArea::staticMetaObject.propertyCount()) return -1;
    const QVariant value = meta->property(index).read(w);
    switch (value.typeId()) {
        case QMetaType::Bool: lua_pushboolean(L, value.toBool()); break;
        case QMetaType::QString: lua_pushstring(L, value.toString().toUtf8().constData()); break;
        default: lua_pushinteger(L, static_cast<lua_Integer>(value.toULongLong())); break;
    }
    return 1;
}

static bool memoryViewerNewIndex(lua_State* L, QWidget* w, const char* key) {
    if (!isViewerPane(w)) return false;
    if (isViewEvent(w, key)) {
        const QByteArray name = QByteArray("ce") + key + "Ref";
        if (const QVariant old = w->property(name.constData()); old.isValid()) unrefCallback(old.toInt());
        if (lua_isnil(L, 3)) { w->setProperty(name.constData(), QVariant()); w->update(); return true; }
        luaL_checktype(L, 3, LUA_TFUNCTION);
        w->setProperty(name.constData(), storeCallback(L, 3));
        if (isTextHook(w, key)) ensureViewTextHook(w);
        else if (isLineImageHook(w, key)) ensureViewLineImageHook(w);
        else ensureViewEventHook(w);
        w->update();
        return true;
    }
    const QMetaObject* meta = w->metaObject();
    const int index = meta->indexOfProperty(key);
    if (index < QAbstractScrollArea::staticMetaObject.propertyCount()) return false;
    QMetaProperty property = meta->property(index);
    if (!property.isWritable()) { luaL_error(L, "%s is read-only", key); return true; }
    QVariant value;
    switch (property.typeId()) {
        case QMetaType::Bool: value = static_cast<bool>(lua_toboolean(L, 3)); break;
        case QMetaType::QString: value = QString::fromUtf8(luaL_checkstring(L, 3)); break;
        case QMetaType::Int: value = static_cast<int>(luaL_checkinteger(L, 3)); break;
        default: value = static_cast<qulonglong>(luaL_checkinteger(L, 3)); break;
    }
    property.write(w, value);
    return true;
}

static int imageCalendarIndex(lua_State* L, QWidget* w, const char* key) {
    auto method = [&](lua_CFunction f) { lua_pushcfunction(L, f); return 1; };   // bound by widget_index
    if (auto* image = dynamic_cast<ce::LuaImageWidget*>(w)) {
        if (!strcmp(key, "Picture")) { ce::pushPicture(L, image->picture, image); return 1; }
        if (!strcmp(key, "Stretch")) { lua_pushboolean(L, image->stretch); return 1; }
        if (!strcmp(key, "Proportional")) { lua_pushboolean(L, image->proportional); return 1; }
        if (!strcmp(key, "Center")) { lua_pushboolean(L, image->center); return 1; }
        if (!strcmp(key, "Transparent")) { lua_pushboolean(L, image->transparent); return 1; }
        if (!strcmp(key, "getPicture")) return method(image_getPicture);
        if (!strcmp(key, "setPicture")) return method(image_setPicture);
        if (!strcmp(key, "loadImageFromFile")) return method(image_loadImageFromFile);
        if (!strcmp(key, "getStretch")) return method(image_getStretch);
        if (!strcmp(key, "setStretch")) return method(image_setStretch);
        if (!strcmp(key, "getTransparent")) return method(image_getTransparent);
        if (!strcmp(key, "setTransparent")) return method(image_setTransparent);
        if (!strcmp(key, "ClassName")) { lua_pushstring(L, "TImage"); return 1; }
    }
    if (auto* calendar = qobject_cast<QCalendarWidget*>(w)) {
        if (!strcmp(key, "Date")) {
            lua_pushstring(L, calendar->selectedDate().toString(QStringLiteral("yyyy-MM-dd")).toUtf8().constData());
            return 1;
        }
        if (!strcmp(key, "DateTime")) {
            lua_pushnumber(L, static_cast<lua_Number>(kDateTimeEpoch.daysTo(calendar->selectedDate())));
            return 1;
        }
        if (!strcmp(key, "getDateLocalFormat")) return method(calendar_getDateLocalFormat);
        if (!strcmp(key, "ClassName")) { lua_pushstring(L, "TCalendar"); return 1; }
    }
    if (dynamic_cast<ce::gui::CodeEditor*>(w) && w->property("ceSynEdit").isValid()) {
        if (!strcmp(key, "ClassName")) { lua_pushstring(L, "TSynEdit"); return 1; }
        if (!strcmp(key, "Mode")) { lua_pushinteger(L, w->property("ceSynEdit").toInt()); return 1; }
    }
    return -1;
}

static bool imageCalendarNewIndex(lua_State* L, QWidget* w, const char* key) {
    if (auto* image = dynamic_cast<ce::LuaImageWidget*>(w)) {
        bool* flag = !strcmp(key, "Stretch") ? &image->stretch : !strcmp(key, "Proportional") ? &image->proportional
                   : !strcmp(key, "Center") ? &image->center : !strcmp(key, "Transparent") ? &image->transparent : nullptr;
        if (flag) { *flag = lua_toboolean(L, 3); image->update(); return true; }
        if (!strcmp(key, "Picture")) {
            auto source = ce::pictureImageAt(L, 3);
            if (!source) { luaL_error(L, "Picture needs a Picture, Bitmap, PNG, Jpeg or Icon"); return true; }
            if (source != image->picture) *image->picture = *source;
            image->update();
            return true;
        }
    }
    if (auto* calendar = qobject_cast<QCalendarWidget*>(w)) {
        if (!strcmp(key, "Date")) {
            const char* text = luaL_checkstring(L, 3);
            const QDate date = QDate::fromString(QString::fromUtf8(text), QStringLiteral("yyyy-MM-dd"));
            if (!date.isValid()) { luaL_error(L, "Date must be yyyy-mm-dd, not '%s'", text); return true; }
            calendar->setSelectedDate(date);
            return true;
        }
        if (!strcmp(key, "DateTime")) {
            const lua_Number days = luaL_checknumber(L, 3);
            if (!(days > -60000 && days < 3000000)) { luaL_error(L, "DateTime out of range"); return true; }
            calendar->setSelectedDate(kDateTimeEpoch.addDays(static_cast<qint64>(days)));
            return true;
        }
    }
    return false;
}

// ── ColorBox and PaintBox (createColorBox, createPaintBox) ──

// CE's TColorBox: a list of the standard colors, each with a swatch; Selected
// is the chosen one as a TColor (0x00BBGGRR). A color not in the list is
// added as "Custom".
class LuaColorBox : public QComboBox {
public:
    explicit LuaColorBox(QWidget* parent) : QComboBox(parent) {
        static const std::pair<const char*, unsigned> colors[] = {
            {"Black", 0x000000}, {"Maroon", 0x000080}, {"Green", 0x008000}, {"Olive", 0x008080},
            {"Navy", 0x800000},  {"Purple", 0x800080}, {"Teal", 0x808000},  {"Gray", 0x808080},
            {"Silver", 0xC0C0C0}, {"Red", 0x0000FF},   {"Lime", 0x00FF00},  {"Yellow", 0x00FFFF},
            {"Blue", 0xFF0000},  {"Fuchsia", 0xFF00FF}, {"Aqua", 0xFFFF00}, {"White", 0xFFFFFF}};
        for (const auto& [name, color] : colors) addColor(QString::fromLatin1(name), color);
        setCurrentIndex(0);
    }
    void addColor(const QString& name, unsigned tcolor) {
        QPixmap swatch(12, 12);
        swatch.fill(QColor(tcolor & 0xFF, (tcolor >> 8) & 0xFF, (tcolor >> 16) & 0xFF));
        addItem(QIcon(swatch), name, tcolor);
    }
    unsigned selected() const { return currentIndex() < 0 ? 0 : currentData().toUInt(); }
    void select(unsigned tcolor) {
        tcolor &= 0xFFFFFF;
        int at = findData(tcolor);
        if (at < 0) { addColor(QStringLiteral("Custom"), tcolor); at = count() - 1; }
        setCurrentIndex(at);
    }
};

// A PaintBox's OnPaint runs when the control needs painting (shown, resized,
// Repaint or Invalidate), and draws into its Canvas, which it then shows. Not
// on every repaint: drawing repaints the control, which would call it again.
static void markPaintBoxDirty(QWidget* w) { w->setProperty("cePaintDirty", true); w->update(); }
static QObject* paintBoxFilter();
static void pushCanvasFor(lua_State* L, ce::gui::CanvasWidget* canvas);

// Control.Canvas of a control that is not a paint box: CE tables use it to
// measure text (getTextWidth, getTextHeight) with the control's font. Its
// Font is the control's; drawing calls are accepted and do nothing, since
// Wolf CE draws these controls itself (createPaintBox gives a canvas that
// draws).
static int controlCanvasTextWidth(lua_State* L) {
    QWidget* widget = liveWidget(L, lua_upvalueindex(1));
    const int at = lua_istable(L, 1) ? 2 : 1;   // canvas.getTextWidth(s) or canvas:getTextWidth(s)
    const QFontMetrics metrics(widget ? widget->font() : QApplication::font());
    lua_pushinteger(L, metrics.horizontalAdvance(QString::fromUtf8(luaL_optstring(L, at, ""))));
    return 1;
}

static int controlCanvasTextHeight(lua_State* L) {
    QWidget* widget = liveWidget(L, lua_upvalueindex(1));
    const QFontMetrics metrics(widget ? widget->font() : QApplication::font());
    lua_pushinteger(L, metrics.height());
    return 1;
}

static void pushControlCanvas(lua_State* L, QWidget* w) {
    lua_newtable(L);
    const std::pair<const char*, lua_CFunction> measures[] = {
        {"getTextWidth", controlCanvasTextWidth}, {"GetTextWidth", controlCanvasTextWidth},
        {"getTextHeight", controlCanvasTextHeight}, {"GetTextHeight", controlCanvasTextHeight}};
    for (const auto& [name, fn] : measures) {
        pushWidget(L, w);
        lua_pushcclosure(L, fn, 1);
        lua_setfield(L, -2, name);
    }
    // Every drawing method of the paint box canvas, so a script that draws on
    // a form's or a button's Canvas runs on (nothing is drawn there).
    for (const char* name : {"textOut", "textRect", "rect", "rectangle", "fillRect", "roundRect", "line", "lineTo", "moveTo",
                             "ellipse", "draw", "stretchDraw", "clear", "gradientFill", "copyRect", "polygon", "floodFill",
                             "setPixel", "drawFocusRect", "setPenPosition", "drawLine", "drawText"}) {
        lua_pushcfunction(L, [](lua_State*) -> int { return 0; });
        lua_setfield(L, -2, name);
    }
    lua_pushcfunction(L, [](lua_State* L) -> int { lua_pushinteger(L, 0); return 1; });
    lua_setfield(L, -2, "getPixel");
    lua_pushcfunction(L, [](lua_State* L) -> int { lua_pushinteger(L, 0); lua_pushinteger(L, 0); return 2; });
    lua_setfield(L, -2, "getPenPosition");
    pushWidget(L, w);
    lua_pushcclosure(L, [](lua_State* L) -> int {
        QWidget* widget = liveWidget(L, lua_upvalueindex(1));
        lua_newtable(L);
        const std::pair<const char*, int> sides[] = {{"Left", 0}, {"Top", 0}, {"Right", widget ? widget->width() : 0},
                                                     {"Bottom", widget ? widget->height() : 0}};
        for (const auto& [side, value] : sides) { lua_pushinteger(L, value); lua_setfield(L, -2, side); }
        return 1;
    }, 1);
    lua_setfield(L, -2, "getClipRect");
    pushWidgetFont(L, w);
    lua_setfield(L, -2, "Font");
    for (const char* name : {"Brush", "Pen"}) {
        lua_newtable(L);
        lua_pushinteger(L, 0);
        lua_setfield(L, -2, "Color");
        lua_setfield(L, -2, name);
    }
    lua_pushinteger(L, w->width());
    lua_setfield(L, -2, "Width");
    lua_pushinteger(L, w->height());
    lua_setfield(L, -2, "Height");
}

// A form's or a panel's own Canvas, as in Cheat Engine, where a script
// paints its window: a transparent canvas the size of the control, under
// its other controls. Made when the script first asks for Canvas or sets
// OnPaint. Its name starts with "qt_", so it is not one of the control's
// components. Other controls keep the stand-in canvas above.
static ce::gui::CanvasWidget* ownCanvasOf(QWidget* w) {
    if (!w || !(w->property("ceForm").toBool() || w->property("cePanel").toBool())) return nullptr;
    const QString name = QStringLiteral("qt_ceOwnCanvas");
    if (auto* existing = w->findChild<ce::gui::CanvasWidget*>(name, Qt::FindDirectChildrenOnly)) return existing;
    struct Filter : QObject {
        bool eventFilter(QObject* target, QEvent* event) override {
            auto* owner = qobject_cast<QWidget*>(target);
            if (!owner) return false;
            if (event->type() == QEvent::Resize || event->type() == QEvent::Show) {
                if (auto* canvas = owner->findChild<ce::gui::CanvasWidget*>(QStringLiteral("qt_ceOwnCanvas"), Qt::FindDirectChildrenOnly)) {
                    canvas->setGeometry(owner->rect());
                    canvas->lower();
                }
                owner->setProperty("cePaintDirty", true);
            }
            if (event->type() == QEvent::Paint && owner->property("cePaintDirty").toBool() && owner->property("ceOnPaintRef").isValid()) {
                owner->setProperty("cePaintDirty", false);
                invokeLuaCallback(owner->property("ceOnPaintRef").toInt(), owner);
            }
            return false;
        }
    };
    static Filter* filter = new Filter;
    auto* canvas = new ce::gui::CanvasWidget(w);
    canvas->setObjectName(name);
    canvas->setAttribute(Qt::WA_TransparentForMouseEvents);
    canvas->setFocusPolicy(Qt::NoFocus);
    canvas->setGeometry(w->rect());
    // The control's font and text colour, so text measures and shows as the control's own would.
    canvas->canvasFont() = w->font();
    canvas->setFontColor(w->palette().color(QPalette::WindowText));
    canvas->pen().setColor(w->palette().color(QPalette::WindowText));
    canvas->lower();
    canvas->show();
    w->installEventFilter(filter);
    return canvas;
}

static int tier2Index(lua_State* L, QWidget* w, const char* key, bool children) {
    auto method = [&](lua_CFunction f) { lua_pushcfunction(L, f); return 1; };   // bound by widget_index
    if (auto* box = dynamic_cast<LuaColorBox*>(w)) {
        if (!strcmp(key, "Selected")) { lua_pushinteger(L, box->selected()); return 1; }
    }
    if (!strcmp(key, "Canvas") && !qobject_cast<ce::gui::CanvasWidget*>(w)) {
        if (auto* own = ownCanvasOf(w)) pushCanvasFor(L, own); else pushControlCanvas(L, w);
        return 1;
    }
    if ((w->property("ceForm").toBool() || w->property("cePanel").toBool()) && !qobject_cast<ce::gui::CanvasWidget*>(w)) {
        if (!strcmp(key, "OnPaint")) {
            const int ref = w->property("ceOnPaintRef").isValid() ? w->property("ceOnPaintRef").toInt() : LUA_NOREF;
            if (ref == LUA_NOREF) lua_pushnil(L); else lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
            return 1;
        }
        if (!strcmp(key, "Repaint") || !strcmp(key, "Invalidate") || !strcmp(key, "repaint"))
            if (w->findChild<ce::gui::CanvasWidget*>(QStringLiteral("qt_ceOwnCanvas"), Qt::FindDirectChildrenOnly))
                return method([](lua_State* S) -> int {
                    markPaintBoxDirty(liveWidget(S, 1));
                    return 0;
                });
    }
    if (auto* canvas = qobject_cast<ce::gui::CanvasWidget*>(w); canvas && canvas->property("cePaintBox").toBool()) {
        if (!strcmp(key, "Canvas")) { pushCanvasFor(L, canvas); return 1; }
        if (!strcmp(key, "Repaint") || !strcmp(key, "Invalidate") || !strcmp(key, "Refresh") || !strcmp(key, "repaint"))
            return method([](lua_State* S) -> int {
                markPaintBoxDirty(liveWidget(S, 1));
                return 0;
            });
        if (!strcmp(key, "OnPaint")) {
            const int ref = canvas->property("ceOnPaintRef").isValid() ? canvas->property("ceOnPaintRef").toInt() : LUA_NOREF;
            if (ref == LUA_NOREF) lua_pushnil(L); else lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
            return 1;
        }
    }
    if (auto* combo = qobject_cast<QComboBox*>(w)) {
        if (!strcmp(key, "Items")) { pushStrings(L, w); return 1; }
        if (!strcmp(key, "ItemIndex")) { lua_pushinteger(L, combo->currentIndex()); return 1; }
        if (!strcmp(key, "Text")) { lua_pushstring(L, combo->currentText().toUtf8().constData()); return 1; }
        if (!strcmp(key, "getExtraWidth")) return method(combobox_getExtraWidth);
    }
    if (auto* list = qobject_cast<QListWidget*>(w)) {
        if (!strcmp(key, "Items")) { pushStrings(L, w); return 1; }
        if (!strcmp(key, "ItemIndex")) { lua_pushinteger(L, list->currentRow()); return 1; }
    }
    if (auto* tabs = qobject_cast<QTabWidget*>(w)) {
        if (!strcmp(key, "addTab") || !strcmp(key, "AddTab")) return method(pagecontrol_addTab);
        if (!strcmp(key, "ActivePageIndex") || !strcmp(key, "TabIndex")) { lua_pushinteger(L, tabs->currentIndex()); return 1; }
        if (!strcmp(key, "PageCount")) { lua_pushinteger(L, tabs->count()); return 1; }
        if (!strcmp(key, "ActivePage")) { if (tabs->currentWidget()) pushWidget(L, tabs->currentWidget()); else lua_pushnil(L); return 1; }
    }
    if (auto* tabs = tabWidgetOfPage(w)) {
        if (!strcmp(key, "Caption")) { lua_pushstring(L, tabs->tabText(tabs->indexOf(w)).toUtf8().constData()); return 1; }
        if (!strcmp(key, "PageIndex") || !strcmp(key, "TabIndex")) { lua_pushinteger(L, tabs->indexOf(w)); return 1; }
    }
    if (auto* radio = dynamic_cast<LuaRadioGroup*>(w)) {
        if (!strcmp(key, "Items")) { pushStrings(L, w); return 1; }
        if (!strcmp(key, "ItemIndex")) { lua_pushinteger(L, radio->index()); return 1; }
        if (!strcmp(key, "Columns")) { lua_pushinteger(L, radio->columns()); return 1; }
        if (!strcmp(key, "getRows")) {
            return method([](lua_State* S) -> int {
                auto* r = dynamic_cast<LuaRadioGroup*>(liveWidget(S, 1));
                lua_pushinteger(S, r ? r->rows() : 0);
                return 1;
            });
        }
    }
    if (auto* tree = qobject_cast<QTreeWidget*>(w)) {
        if (!strcmp(key, "Items")) { pushTreeNode(L, tree, nullptr); return 1; }
        if (!strcmp(key, "Selected")) {
            auto* item = tree->currentItem();
            if (item && liveTreeItems().count(item)) pushTreeNode(L, tree, item); else lua_pushnil(L);
            return 1;
        }
        // tv.getSelected() and tv.setSelected(node), as the Selected property.
        if (!strcmp(key, "getSelected")) return method([](lua_State* S) -> int {
            auto* t = qobject_cast<QTreeWidget*>(liveWidget(S, 1));
            auto* item = t ? t->currentItem() : nullptr;
            if (item && liveTreeItems().count(item)) pushTreeNode(S, t, item); else lua_pushnil(S);
            return 1;
        });
        if (!strcmp(key, "setSelected")) return method([](lua_State* S) -> int {
            auto* t = qobject_cast<QTreeWidget*>(liveWidget(S, 1));
            if (t) t->setCurrentItem(optTreeNode(S, 2, t));
            return 0;
        });
    }
    if (auto* dialog = qobject_cast<QColorDialog*>(w)) {
        if (!strcmp(key, "execute") || !strcmp(key, "Execute")) return method(colordialog_execute);
        if (!strcmp(key, "Color")) { lua_pushinteger(L, colorToTColor(dialog->currentColor())); return 1; }
    }
    if (isFindDialog(w)) {
        if (!strcmp(key, "execute") || !strcmp(key, "Execute")) return method(finddialog_execute);
        if (!strcmp(key, "OnFind")) { pushStoredCallback(L, w, changeCallbacks); return 1; }
        if (!strcmp(key, "OnHelp")) {
            auto* help = w->findChild<QPushButton*>("ceFindHelp");
            if (help) pushStoredCallback(L, help, changeCallbacks); else lua_pushnil(L);
            return 1;
        }
        if (!strcmp(key, "FindText")) {
            auto* text = w->findChild<QLineEdit*>("ceFindText");
            lua_pushstring(L, text ? text->text().toUtf8().constData() : "");
            return 1;
        }
        if (!strcmp(key, "Options")) {
            auto* matchCase = w->findChild<QCheckBox*>("ceFindMatchCase");
            lua_pushinteger(L, matchCase && matchCase->isChecked() ? 4 : 0);   // frMatchCase
            return 1;
        }
    }
    if (auto* dialog = qobject_cast<QFileDialog*>(w)) {
        if (!strcmp(key, "execute") || !strcmp(key, "Execute")) return method(filedialog_execute);
        if (!strcmp(key, "FileName")) {
            lua_pushstring(L, dialog->selectedFiles().value(0).toUtf8().constData());
            return 1;
        }
        if (!strcmp(key, "InitialDir")) { lua_pushstring(L, dialog->directory().absolutePath().toUtf8().constData()); return 1; }
        if (!strcmp(key, "Filter")) { lua_pushstring(L, dialog->nameFilters().join(";;").toUtf8().constData()); return 1; }
        if (!strcmp(key, "DefaultExt")) { lua_pushstring(L, dialog->defaultSuffix().toUtf8().constData()); return 1; }
        // Files: every chosen file (a multi-select open dialog), as a Stringlist.
        if (!strcmp(key, "Files")) {
            pushStringListFromText(L, dialog->selectedFiles().join('\n').toStdString());
            return 1;
        }
        // Options: Lazarus's TOpenOptions as text, "[ofAllowMultiSelect,...]".
        if (!strcmp(key, "Options")) {
            const QVariant options = dialog->property("ceDialogOptions");
            lua_pushstring(L, options.isValid() ? options.toString().toUtf8().constData() : "[ofEnableSizing,ofViewDetail]");
            return 1;
        }
        // FilterIndex: the chosen filter, counted from 1 as in Lazarus.
        if (!strcmp(key, "FilterIndex")) {
            lua_pushinteger(L, dialog->nameFilters().indexOf(dialog->selectedNameFilter()) + 1);
            return 1;
        }
    }
    if (!strcmp(key, "Menu")) {
        if (QMenuBar* bar = menuBarOf(w, false)) { pushMenuItem(L, nullptr, nullptr, bar); return 1; }
        lua_pushnil(L);
        return 1;
    }
    if (!strcmp(key, "PopupMenu")) {
        if (auto* menu = w->property("cePopupMenu").value<QMenu*>()) { pushMenuItem(L, nullptr, menu, nullptr); return 1; }
        lua_pushnil(L);
        return 1;
    }
    // A form's DefaultControl and CancelControl: the buttons Enter and Escape press.
    if (!strcmp(key, "DefaultControl") || !strcmp(key, "CancelControl")) {
        auto* control = qobject_cast<QWidget*>(w->property(key[0] == 'D' ? "ceDefaultControl" : "ceCancelControl").value<QObject*>());
        if (control) pushWidget(L, control);
        else lua_pushnil(L);
        return 1;
    }
    // A child control by its Name, as CE forms give them (form.Button1).
    if (!children) return -1;
    if (auto* child = w->findChild<QWidget*>(QString::fromUtf8(key))) {
        pushWidget(L, child, child->property("ceTimer").value<QTimer*>());
        return 1;
    }
    // Parts of CE's own main window (Splitter1, Panel5, Foundlist3, ...) that
    // table scripts hide or colour ("compact view", themes): stand-ins that
    // take the settings and keep them, without changing Wolf CE's window.
    if (w == guiMainForm.data())
        if (QWidget* standIn = mainFormStandIn(key)) {
            pushWidget(L, standIn);
            return 1;
        }
    return -1;
}

// Extra settable properties: false when `key` is not one of them.
static bool tier2NewIndex(lua_State* L, QWidget* w, const char* key) {
    if (auto* box = dynamic_cast<LuaColorBox*>(w); box && !strcmp(key, "Selected")) {
        box->select(static_cast<unsigned>(luaL_checkinteger(L, 3)));
        return true;
    }
    // OnPaint of a form or panel: called when it needs painting, to draw on its own Canvas.
    if (!strcmp(key, "OnPaint") && !qobject_cast<ce::gui::CanvasWidget*>(w) && ownCanvasOf(w)) {
        if (w->property("ceOnPaintRef").isValid()) luaL_unref(L, LUA_REGISTRYINDEX, w->property("ceOnPaintRef").toInt());
        if (lua_isfunction(L, 3)) {
            w->setProperty("ceOnPaintRef", storeCallback(L, 3));
            markPaintBoxDirty(w);
        } else {
            w->setProperty("ceOnPaintRef", QVariant());
        }
        return true;
    }
    if (auto* canvas = qobject_cast<ce::gui::CanvasWidget*>(w);
        canvas && canvas->property("cePaintBox").toBool() && !strcmp(key, "OnPaint")) {
        if (canvas->property("ceOnPaintRef").isValid()) luaL_unref(L, LUA_REGISTRYINDEX, canvas->property("ceOnPaintRef").toInt());
        if (lua_isfunction(L, 3)) {
            canvas->setProperty("ceOnPaintRef", storeCallback(L, 3));
            markPaintBoxDirty(canvas);
        } else {
            canvas->setProperty("ceOnPaintRef", QVariant());
        }
        return true;
    }
    if (auto* combo = qobject_cast<QComboBox*>(w)) {
        if (!strcmp(key, "ItemIndex")) { combo->setCurrentIndex((int)luaL_checkinteger(L, 3)); return true; }
        if (!strcmp(key, "Text")) {
            const QString text = QString::fromUtf8(luaL_checkstring(L, 3));
            const int at = combo->findText(text);
            if (at >= 0) combo->setCurrentIndex(at);
            else { combo->setEditable(true); combo->setEditText(text); }
            return true;
        }
        if (!strcmp(key, "Style")) {   // csDropDownList = 2 in CE, a string in some tables
            const bool list = lua_type(L, 3) == LUA_TSTRING ? QString(lua_tostring(L, 3)).contains("List") : lua_tointeger(L, 3) == 2;
            combo->setEditable(!list);
            return true;
        }
        if (!strcmp(key, "OnChange") || !strcmp(key, "OnSelect")) {
            clearCallback(w, changeCallbacks);
            if (lua_isnil(L, 3)) return true;
            luaL_checktype(L, 3, LUA_TFUNCTION);
            const int ref = storeCallback(L, 3);
            CallbackBinding binding;
            binding.ref = ref;
            binding.connection = QObject::connect(combo, &QComboBox::currentIndexChanged, [ref, w]() { invokeLuaCallback(ref, w); });
            changeCallbacks[w] = binding;
            return true;
        }
    }
    if (auto* list = qobject_cast<QListWidget*>(w)) {
        if (!strcmp(key, "ItemIndex")) { list->setCurrentRow((int)luaL_checkinteger(L, 3)); return true; }
    }
    // A callback on `signal` of `sender` under `key` (one per widget).
    auto bindChange = [&](auto* sender, auto signal) {
        clearCallback(w, changeCallbacks);
        if (lua_isnil(L, 3)) return true;
        luaL_checktype(L, 3, LUA_TFUNCTION);
        const int ref = storeCallback(L, 3);
        CallbackBinding binding;
        binding.ref = ref;
        binding.connection = QObject::connect(sender, signal, [ref, w]() { invokeLuaCallback(ref, w); });
        changeCallbacks[w] = binding;
        return true;
    };
    if (auto* tabs = qobject_cast<QTabWidget*>(w)) {
        if (!strcmp(key, "ActivePageIndex") || !strcmp(key, "TabIndex")) { tabs->setCurrentIndex((int)luaL_checkinteger(L, 3)); return true; }
        if (!strcmp(key, "ActivePage")) { tabs->setCurrentWidget(liveWidget(L, 3)); return true; }
        if (!strcmp(key, "OnChange")) return bindChange(tabs, &QTabWidget::currentChanged);
    }
    if (auto* tabs = tabWidgetOfPage(w)) {
        if (!strcmp(key, "Caption")) { tabs->setTabText(tabs->indexOf(w), QString::fromUtf8(luaL_checkstring(L, 3))); return true; }
    }
    if (auto* radio = dynamic_cast<LuaRadioGroup*>(w)) {
        if (!strcmp(key, "ItemIndex")) { radio->setIndex((int)luaL_checkinteger(L, 3)); return true; }
        if (!strcmp(key, "Columns")) { radio->setColumns((int)luaL_checkinteger(L, 3)); return true; }
        if (!strcmp(key, "OnClick") || !strcmp(key, "OnSelectionChanged"))
            return bindChange(radio->group(), &QButtonGroup::idClicked);
    }
    if (auto* tree = qobject_cast<QTreeWidget*>(w)) {
        if (!strcmp(key, "Selected")) {
            QTreeWidgetItem* item = optTreeNode(L, 3, tree);
            tree->setCurrentItem(item);
            return true;
        }
        if (!strcmp(key, "OnSelectionChanged") || !strcmp(key, "OnChange"))
            return bindChange(tree, &QTreeWidget::currentItemChanged);
        if (!strcmp(key, "OnDblClick")) return bindChange(tree, &QTreeWidget::itemDoubleClicked);
    }
    if (auto* dialog = qobject_cast<QColorDialog*>(w)) {
        if (!strcmp(key, "Color")) { dialog->setCurrentColor(parseLuaColor(L, 3)); return true; }
    }
    if (isFindDialog(w)) {
        if (!strcmp(key, "FindText")) {
            if (auto* text = w->findChild<QLineEdit*>("ceFindText")) text->setText(QString::fromUtf8(luaL_checkstring(L, 3)));
            return true;
        }
        if (!strcmp(key, "Options")) {
            if (auto* matchCase = w->findChild<QCheckBox*>("ceFindMatchCase"))
                matchCase->setChecked((luaL_checkinteger(L, 3) & 4) != 0);
            return true;
        }
        if (!strcmp(key, "OnFind")) {
            if (auto* find = w->findChild<QPushButton*>("ceFindButton")) return bindChange(find, &QPushButton::clicked);
            return true;
        }
        if (!strcmp(key, "OnHelp")) {
            // Kept on the Help button, so OnFind (kept on the dialog) stays.
            if (auto* help = w->findChild<QPushButton*>("ceFindHelp")) {
                clearCallback(help, changeCallbacks);
                help->setVisible(!lua_isnil(L, 3));
                if (lua_isnil(L, 3)) return true;
                luaL_checktype(L, 3, LUA_TFUNCTION);
                const int ref = storeCallback(L, 3);
                CallbackBinding binding;
                binding.ref = ref;
                QWidget* dialog = w;
                binding.connection = QObject::connect(help, &QPushButton::clicked, [ref, dialog]() { invokeLuaCallback(ref, dialog); });
                changeCallbacks[help] = binding;
            }
            return true;
        }
    }
    if (auto* dialog = qobject_cast<QFileDialog*>(w)) {
        if (!strcmp(key, "Filter")) { dialog->setNameFilter(qtFilter(QString::fromUtf8(luaL_checkstring(L, 3)))); return true; }
        if (!strcmp(key, "FileName")) { dialog->selectFile(QString::fromUtf8(luaL_checkstring(L, 3))); return true; }
        if (!strcmp(key, "FilterIndex")) {
            const auto filters = dialog->nameFilters();
            const lua_Integer i = luaL_checkinteger(L, 3);
            if (i >= 1 && i <= filters.size()) dialog->selectNameFilter(filters[static_cast<int>(i - 1)]);
            return true;
        }
        if (!strcmp(key, "InitialDir")) { dialog->setDirectory(QString::fromUtf8(luaL_checkstring(L, 3))); return true; }
        if (!strcmp(key, "DefaultExt")) { dialog->setDefaultSuffix(QString::fromUtf8(luaL_checkstring(L, 3)).remove('.')); return true; }
        // Options: kept as given; ofAllowMultiSelect lets an open dialog pick
        // several files, ofOverwritePrompt asks before a save replaces one.
        if (!strcmp(key, "Options")) {
            const QString options = QString::fromUtf8(luaL_checkstring(L, 3));
            dialog->setProperty("ceDialogOptions", options);
            if (dialog->acceptMode() == QFileDialog::AcceptOpen)
                dialog->setFileMode(options.contains("ofAllowMultiSelect") ? QFileDialog::ExistingFiles : QFileDialog::ExistingFile);
            else
                dialog->setOption(QFileDialog::DontConfirmOverwrite, !options.contains("ofOverwritePrompt"));
            return true;
        }
        if (!strcmp(key, "Title")) { dialog->setWindowTitle(QString::fromUtf8(luaL_checkstring(L, 3))); return true; }
    }
    if (!strcmp(key, "DefaultControl") || !strcmp(key, "CancelControl")) {
        const bool isDefault = key[0] == 'D';
        QWidget* control = lua_isnil(L, 3) ? nullptr : liveWidget(L, 3);
        const char* slot = isDefault ? "ceDefaultControl" : "ceCancelControl";
        if (auto* old = qobject_cast<QPushButton*>(w->property(slot).value<QObject*>()); old && isDefault) old->setDefault(false);
        w->setProperty(slot, QVariant::fromValue<QObject*>(control));
        if (auto* button = qobject_cast<QPushButton*>(control); button && isDefault) button->setDefault(true);
        // One shortcut per form and key, pressing whichever control is set now.
        const char* shortcutName = isDefault ? "ceDefaultShortcut" : "ceCancelShortcut";
        if (!w->findChild<QShortcut*>(QString::fromLatin1(shortcutName), Qt::FindDirectChildrenOnly)) {
            auto* shortcut = new QShortcut(QKeySequence(isDefault ? Qt::Key_Return : Qt::Key_Escape), w);
            shortcut->setObjectName(QString::fromLatin1(shortcutName));
            shortcut->setContext(Qt::WindowShortcut);
            QObject::connect(shortcut, &QShortcut::activated, w, [w, slot] {
                if (auto* button = qobject_cast<QAbstractButton*>(w->property(slot).value<QObject*>())) button->click();
            });
        }
        return true;
    }
    if (!strcmp(key, "PopupMenu")) {
        QMenu* menu = nullptr;
        if (!lua_isnil(L, 3)) menu = checkMenuItem(L, 3)->menu;
        w->setProperty("cePopupMenu", QVariant::fromValue(menu));
        w->setContextMenuPolicy(menu ? Qt::CustomContextMenu : Qt::DefaultContextMenu);
        QObject::disconnect(w, &QWidget::customContextMenuRequested, nullptr, nullptr);
        if (menu) {
            QPointer<QMenu> guard(menu);
            QObject::connect(w, &QWidget::customContextMenuRequested, [w, guard](const QPoint& at) {
                if (guard) guard->popup(w->mapToGlobal(at));
            });
        }
        return true;
    }
    return false;
}

static int l_createListBox(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* list = new QListWidget(parent);
    placeControl(parent, list, QSize(100, 80));
    trackDestroyed(list);
    pushWidget(L, list);
    return 1;
}
static int l_createComboBox(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* combo = new QComboBox(parent);
    placeControl(parent, combo, QSize(100, 23));
    trackDestroyed(combo);
    pushWidget(L, combo);
    return 1;
}
static int createFileDialog(lua_State* L, bool save) {
    auto* dialog = new QFileDialog(getParentWidget(L, 1));
    dialog->setAcceptMode(save ? QFileDialog::AcceptSave : QFileDialog::AcceptOpen);
    dialog->setFileMode(save ? QFileDialog::AnyFile : QFileDialog::ExistingFile);
    trackDestroyed(dialog);
    pushWidget(L, dialog);
    return 1;
}
static int l_createOpenDialog(lua_State* L) { return createFileDialog(L, false); }
static int l_createSaveDialog(lua_State* L) { return createFileDialog(L, true); }
// createSelectDirectoryDialog(owner): a file dialog that picks a folder; its
// FileName is the folder.
static int l_createSelectDirectoryDialog(lua_State* L) {
    auto* dialog = new QFileDialog(getParentWidget(L, 1));
    dialog->setFileMode(QFileDialog::Directory);
    dialog->setOption(QFileDialog::ShowDirsOnly, true);
    trackDestroyed(dialog);
    pushWidget(L, dialog);
    return 1;
}
// createColorDialog(owner): Execute() and Color (a CE TColor, 0x00BBGGRR).
static int l_createColorDialog(lua_State* L) {
    auto* dialog = new QColorDialog(getParentWidget(L, 1));
    trackDestroyed(dialog);
    pushWidget(L, dialog);
    return 1;
}
// createFindDialog(owner): CE's TFindDialog. Execute() shows it (it stays
// open), FindText is the text, OnFind runs on Find, and Options holds
// frMatchCase (4) when "Match case" is ticked.
static int l_createFindDialog(lua_State* L) {
    auto* dialog = new QDialog(getParentWidget(L, 1));
    dialog->setObjectName("ceFindDialog");
    dialog->setWindowTitle(QObject::tr("Find"));
    auto* row = new QHBoxLayout(dialog);
    auto* text = new QLineEdit(dialog);
    text->setObjectName("ceFindText");
    auto* matchCase = new QCheckBox(QObject::tr("Match case"), dialog);
    matchCase->setObjectName("ceFindMatchCase");
    auto* find = new QPushButton(QObject::tr("Find Next"), dialog);
    find->setObjectName("ceFindButton");
    find->setDefault(true);
    // Help, shown once OnHelp is set (CE shows it with frShowHelp).
    auto* help = new QPushButton(QObject::tr("Help"), dialog);
    help->setObjectName("ceFindHelp");
    help->hide();
    trackDestroyed(help);
    row->addWidget(text, 1);
    row->addWidget(matchCase);
    row->addWidget(find);
    row->addWidget(help);
    trackDestroyed(dialog);
    pushWidget(L, dialog);
    return 1;
}
// createFont(): a font object like a control's Font (Name, Size, Color,
// Style), set up from the main window's font; assign it to a control's Font.
static int l_createFont(lua_State* L) {
    static QPointer<QWidget> holder;
    if (!holder) {
        holder = new QWidget(guiMainForm ? guiMainForm.data() : nullptr);
        holder->setObjectName("ceFontHolders");
        holder->hide();
    }
    auto* fontWidget = new QWidget(holder);   // never shown: it only keeps the font
    fontWidget->setFont(guiMainForm ? guiMainForm->font() : QApplication::font());
    pushWidgetFont(L, fontWidget);
    return 1;
}

// Forms: getFormCount/getForm list the open windows; named forms of the GUI
// (the Memory Viewer, Settings) come from providers the main window sets.
static std::map<std::string, std::function<QWidget*()>>& formProviders() {
    static std::map<std::string, std::function<QWidget*()>> providers;
    return providers;
}
static QList<QWidget*> openForms() {
    QList<QWidget*> forms;
    for (auto* w : QApplication::topLevelWidgets())
        if (w->isWindow() && (w->windowType() == Qt::Window || w->windowType() == Qt::Dialog) &&
            !qobject_cast<QMenu*>(w) && !qobject_cast<QFileDialog*>(w))
            forms << w;
    return forms;
}
static int l_getFormCount(lua_State* L) { lua_pushinteger(L, openForms().size()); return 1; }
static int l_getForm(lua_State* L) {
    const auto forms = openForms();
    const lua_Integer i = luaL_checkinteger(L, 1);
    if (i < 0 || i >= forms.size()) { lua_pushnil(L); return 1; }
    pushWidget(L, forms[i]);
    return 1;
}
static int pushProvidedForm(lua_State* L, const char* name) {
    auto it = formProviders().find(name);
    QWidget* w = it == formProviders().end() || !it->second ? nullptr : it->second();
    if (w) pushWidget(L, w); else lua_pushnil(L);
    return 1;
}
static int l_getMemoryViewForm(lua_State* L) { return pushProvidedForm(L, "MemoryView"); }
// createMemoryView(): a new Memory Viewer window, hidden until shown.
static int l_createMemoryView(lua_State* L) { return pushProvidedForm(L, "NewMemoryView"); }

// setProgressState(state) and setProgressValue(current, max): CE's taskbar
// progress, shown on the main window's taskbar or dock entry.
static std::function<void(int, double)>& progressHandler() {
    static std::function<void(int, double)> handler;
    return handler;
}
static int progressState = 0;
static double progressFraction = 0;
static int l_setProgressState(lua_State* L) {
    progressState = static_cast<int>(luaL_checkinteger(L, 1));
    if (progressHandler()) progressHandler()(progressState, progressFraction);
    return 0;
}
static int l_setProgressValue(lua_State* L) {
    const double current = luaL_checknumber(L, 1), max = luaL_checknumber(L, 2);
    progressFraction = max > 0 ? std::clamp(current / max, 0.0, 1.0) : 0.0;
    if (progressState == 0) progressState = 2;   // a value shows the bar, as tbpsNormal
    if (progressHandler()) progressHandler()(progressState, progressFraction);
    return 0;
}

// closeCE() closes Wolf CE as the main window's close button does.
static int l_closeCE(lua_State*) {
    if (guiMainForm) QMetaObject::invokeMethod(guiMainForm.data(), "close", Qt::QueuedConnection);
    return 0;
}

// getApplication(): CE's Application object. Title is the main window's
// title; bringToFront, processMessages, terminate and minimize.
static int application_index(lua_State* L) {
    const char* key = luaL_checkstring(L, 2);
    if (!strcmp(key, "Title")) {
        lua_pushstring(L, guiMainForm ? guiMainForm->windowTitle().toUtf8().constData() : "");
        return 1;
    }
    if (!strcmp(key, "ModalLevel")) { lua_pushinteger(L, QApplication::activeModalWidget() ? 1 : 0); return 1; }
    if (!strcmp(key, "MainFormOnTaskBar")) { lua_pushboolean(L, true); return 1; }
    static const std::pair<const char*, lua_CFunction> methods[] = {
        {"bringToFront", [](lua_State*) -> int {
             if (guiMainForm) { guiMainForm->showNormal(); guiMainForm->raise(); guiMainForm->activateWindow(); }
             return 0;
         }},
        {"processMessages", [](lua_State*) -> int { QApplication::processEvents(); return 0; }},
        {"terminate", l_closeCE},
        {"minimize", [](lua_State*) -> int { if (guiMainForm) guiMainForm->showMinimized(); return 0; }},
        {"restore", [](lua_State*) -> int { if (guiMainForm) guiMainForm->showNormal(); return 0; }},
    };
    for (const auto& [name, fn] : methods)
        if (!strcmp(key, name)) { lua_pushcfunction(L, fn); return 1; }
    lua_pushnil(L);
    return 1;
}
static int application_newindex(lua_State* L) {
    const char* key = luaL_checkstring(L, 2);
    if (!strcmp(key, "Title") && guiMainForm) guiMainForm->setWindowTitle(QString::fromUtf8(luaL_checkstring(L, 3)));
    return 0;
}
static int l_getApplication(lua_State* L) {
    lua_newtable(L);
    if (luaL_newmetatable(L, "CEApplication")) {
        lua_pushcfunction(L, application_index); lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, application_newindex); lua_setfield(L, -2, "__newindex");
    }
    lua_setmetatable(L, -2);
    return 1;
}

// loadFontFromStream(stream): a font file (TTF, OTF) in a memory stream,
// usable by its family name in Font.Name until unloadLoadedFont(id).
static int l_loadFontFromStream(lua_State* L) {
    lua_getfield(L, 1, "DataString");
    size_t size = 0;
    const char* data = lua_tolstring(L, -1, &size);
    if (!data || !size) return luaL_error(L, "loadFontFromStream needs a memory stream holding a font file");
    const int id = QFontDatabase::addApplicationFontFromData(QByteArray(data, static_cast<qsizetype>(size)));
    lua_pop(L, 1);
    if (id < 0) { lua_pushnil(L); return 1; }
    lua_pushinteger(L, id);
    const QStringList families = QFontDatabase::applicationFontFamilies(id);
    lua_pushstring(L, families.value(0).toUtf8().constData());   // its family name, for Font.Name
    return 2;
}
static int l_unloadLoadedFont(lua_State* L) {
    lua_pushboolean(L, QFontDatabase::removeApplicationFont(static_cast<int>(luaL_checkinteger(L, 1))));
    return 1;
}
static int l_getSettingsForm(lua_State* L) { return pushProvidedForm(L, "Settings"); }

// registerFormAddNotification(function(form)): called when a new window
// is shown for the first time.
class FormAddWatcher : public QObject {
public:
    std::map<int, int> callbacks;   // id -> Lua ref
    int nextId = 1;
protected:
    bool eventFilter(QObject* object, QEvent* event) override {
        if (event->type() == QEvent::Show && !callbacks.empty()) {
            auto* w = qobject_cast<QWidget*>(object);
            if (w && w->isWindow() && !w->property("ceFormNotified").toBool() &&
                (w->windowType() == Qt::Window || w->windowType() == Qt::Dialog)) {
                w->setProperty("ceFormNotified", true);
                const auto copy = callbacks;
                for (const auto& [id, ref] : copy) invokeLuaCallback(ref, w);
            }
        }
        return false;
    }
};
static FormAddWatcher* formWatcher() {
    static QPointer<FormAddWatcher> watcher;
    if (!watcher) { watcher = new FormAddWatcher; watcher->setParent(qApp); qApp->installEventFilter(watcher); }
    return watcher;
}
static int l_registerFormAddNotification(lua_State* L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    auto* watcher = formWatcher();
    const int id = watcher->nextId++;
    watcher->callbacks[id] = storeCallback(L, 1);
    lua_pushinteger(L, id);
    return 1;
}
static int l_unregisterFormAddNotification(lua_State* L) {
    auto* watcher = formWatcher();
    auto it = watcher->callbacks.find((int)luaL_checkinteger(L, 1));
    if (it != watcher->callbacks.end()) { unrefCallback(it->second); watcher->callbacks.erase(it); }
    return 0;
}

// registerFormRemoveNotification(function(form)): called when a window
// closes. registerActiveFormChangeNotification(function(form)) and
// registerActiveControlChangeNotification(function(control)): called when
// another window or control gets the keyboard focus. Each register returns
// an id for its unregister function.
class FormChangeWatcher : public QObject {
public:
    std::map<int, int> removed, activeForm, activeControl;   // id -> Lua ref
    int nextId = 1;
    QPointer<QWidget> lastForm;
    FormChangeWatcher() {
        QObject::connect(qApp, &QApplication::focusChanged, this, [this](QWidget*, QWidget* now) {
            if (!now) return;
            const auto controls = activeControl;
            for (const auto& [id, ref] : controls) invokeLuaCallback(ref, now);
            QWidget* form = now->window();
            if (form == lastForm) return;
            lastForm = form;
            const auto forms = activeForm;
            for (const auto& [id, ref] : forms) invokeLuaCallback(ref, form);
        });
    }
protected:
    bool eventFilter(QObject* object, QEvent* event) override {
        if (event->type() == QEvent::Close && !removed.empty()) {
            auto* w = qobject_cast<QWidget*>(object);
            if (w && w->isWindow() && (w->windowType() == Qt::Window || w->windowType() == Qt::Dialog) &&
                !qobject_cast<QMenu*>(w)) {
                const auto copy = removed;
                for (const auto& [id, ref] : copy) invokeLuaCallback(ref, w);
            }
        }
        return false;
    }
};
static FormChangeWatcher* formChangeWatcher() {
    static QPointer<FormChangeWatcher> watcher;
    if (!watcher) { watcher = new FormChangeWatcher; watcher->setParent(qApp); qApp->installEventFilter(watcher); }
    return watcher;
}
static int registerFormChange(lua_State* L, std::map<int, int> FormChangeWatcher::*list) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    auto* watcher = formChangeWatcher();
    const int id = watcher->nextId++;
    (watcher->*list)[id] = storeCallback(L, 1);
    lua_pushinteger(L, id);
    return 1;
}
static int unregisterFormChange(lua_State* L, std::map<int, int> FormChangeWatcher::*list) {
    auto* watcher = formChangeWatcher();
    auto& callbacks = watcher->*list;
    auto it = callbacks.find((int)luaL_checkinteger(L, 1));
    if (it != callbacks.end()) { unrefCallback(it->second); callbacks.erase(it); }
    return 0;
}
static int l_registerFormRemoveNotification(lua_State* L) { return registerFormChange(L, &FormChangeWatcher::removed); }
static int l_unregisterFormRemoveNotification(lua_State* L) { return unregisterFormChange(L, &FormChangeWatcher::removed); }
static int l_registerActiveFormChangeNotification(lua_State* L) { return registerFormChange(L, &FormChangeWatcher::activeForm); }
static int l_unregisterActiveFormChangeNotification(lua_State* L) { return unregisterFormChange(L, &FormChangeWatcher::activeForm); }
static int l_registerActiveControlChangeNotification(lua_State* L) { return registerFormChange(L, &FormChangeWatcher::activeControl); }
static int l_unregisterActiveControlChangeNotification(lua_State* L) { return unregisterFormChange(L, &FormChangeWatcher::activeControl); }

// hideAllCEWindows() hides every open window (a trainer made from a table
// then shows only its own form); unhideMainCEwindow() shows the main window
// again.
static int l_hideAllCEWindows(lua_State*) {
    for (auto* w : openForms())
        if (w->isVisible()) w->hide();
    return 0;
}
static int l_unhideMainCEwindow(lua_State*) {
    if (guiMainForm) { guiMainForm->show(); guiMainForm->raise(); }
    return 0;
}

// ── LFM forms (createFormFromFile) ──
// Lazarus text form files, as CE's form designer saves them. Untrusted
// input: the file size, the nesting depth and list sizes are capped.
struct LfmValue {
    enum Kind { Text, Word, List, Other } kind = Other;
    std::string text;
    std::vector<std::string> items;
};
struct LfmObject {
    std::string name, cls;
    std::vector<std::pair<std::string, LfmValue>> props;
    std::vector<LfmObject> children;
};
class LfmParser {
public:
    explicit LfmParser(const std::string& s) : s_(s) {}
    bool parse(LfmObject& root, std::string& error) {
        if (!parseObject(root, 0)) { error = error_.empty() ? "not a form file" : error_; return false; }
        return true;
    }
private:
    const std::string& s_;
    size_t i_ = 0;
    std::string error_;
    void ws() { while (i_ < s_.size() && std::isspace((unsigned char)s_[i_])) ++i_; }
    std::string word() {
        ws();
        size_t start = i_;
        while (i_ < s_.size() && (std::isalnum((unsigned char)s_[i_]) || s_[i_] == '_' || s_[i_] == '.')) ++i_;
        return s_.substr(start, i_ - start);
    }
    bool peekWord(const char* w) {
        ws();
        const size_t n = std::strlen(w);
        if (s_.size() - i_ < n || strncasecmp(s_.c_str() + i_, w, n) != 0) return false;
        return i_ + n >= s_.size() || !(std::isalnum((unsigned char)s_[i_ + n]) || s_[i_ + n] == '_');
    }
    bool parseObject(LfmObject& obj, int depth) {
        if (depth > 64) { error_ = "the form is nested too deeply"; return false; }
        const std::string kind = word();
        if (strcasecmp(kind.c_str(), "object") && strcasecmp(kind.c_str(), "inherited") && strcasecmp(kind.c_str(), "inline"))
            return false;
        obj.name = word();
        ws();
        if (i_ < s_.size() && s_[i_] == ':') { ++i_; obj.cls = word(); } else { obj.cls = obj.name; obj.name.clear(); }
        ws();
        if (i_ < s_.size() && s_[i_] == '[') { while (i_ < s_.size() && s_[i_] != ']') ++i_; ++i_; }
        while (true) {
            ws();
            if (i_ >= s_.size()) { error_ = "the form file ends early"; return false; }
            if (peekWord("end")) { word(); return true; }
            if (peekWord("object") || peekWord("inherited") || peekWord("inline")) {
                if (obj.children.size() > 4096) { error_ = "too many controls"; return false; }
                obj.children.emplace_back();
                if (!parseObject(obj.children.back(), depth + 1)) return false;
                continue;
            }
            const std::string key = word();
            ws();
            if (key.empty() || i_ >= s_.size() || s_[i_] != '=') { error_ = "unexpected text near " + key; return false; }
            ++i_;
            LfmValue value;
            if (!parseValue(value, depth)) return false;
            obj.props.emplace_back(key, std::move(value));
        }
    }
    bool parseString(std::string& out) {   // 'text' #13#10 'more' + 'continued'
        while (true) {
            ws();
            if (i_ < s_.size() && s_[i_] == '\'') {
                ++i_;
                while (i_ < s_.size()) {
                    if (s_[i_] == '\'') { if (i_ + 1 < s_.size() && s_[i_ + 1] == '\'') { out += '\''; i_ += 2; continue; } ++i_; break; }
                    out += s_[i_++];
                }
            } else if (i_ < s_.size() && s_[i_] == '#') {
                ++i_;
                size_t start = i_;
                while (i_ < s_.size() && std::isdigit((unsigned char)s_[i_])) ++i_;
                const long code = std::strtol(s_.substr(start, i_ - start).c_str(), nullptr, 10);
                if (code > 0 && code < 0x110000) { const char32_t ch = (char32_t)code; out += QString::fromUcs4(&ch, 1).toUtf8().toStdString(); }
            } else break;
            // Pieces join when written together ('a'#13#10'b') or with '+'.
            if (i_ < s_.size() && (s_[i_] == '\'' || s_[i_] == '#')) continue;
            const size_t before = i_;
            ws();
            if (i_ < s_.size() && s_[i_] == '+') { ++i_; continue; }
            i_ = before;
            break;
        }
        return out.size() < (1u << 20);
    }
    bool parseValue(LfmValue& v, int depth) {
        ws();
        if (i_ >= s_.size()) return false;
        const char c = s_[i_];
        if (c == '\'' || c == '#') { v.kind = LfmValue::Text; return parseString(v.text); }
        if (c == '(') {
            ++i_;
            v.kind = LfmValue::List;
            while (true) {
                ws();
                if (i_ >= s_.size()) return false;
                if (s_[i_] == ')') { ++i_; return true; }
                LfmValue item;
                if (!parseValue(item, depth)) return false;
                if (v.items.size() < 100000) v.items.push_back(item.text);
            }
        }
        if (c == '[' || c == '{') {
            const char close = c == '[' ? ']' : '}';
            const size_t end = s_.find(close, i_);
            i_ = end == std::string::npos ? s_.size() : end + 1;
            return true;
        }
        if (c == '<') {   // a collection: item ... end blocks
            ++i_;
            while (true) {
                ws();
                if (i_ >= s_.size()) return false;
                if (s_[i_] == '>') { ++i_; return true; }
                if (!peekWord("item")) return false;
                word();
                LfmObject ignored;
                while (true) {
                    ws();
                    if (peekWord("end")) { word(); break; }
                    word();
                    ws();
                    if (i_ >= s_.size() || s_[i_] != '=') return false;
                    ++i_;
                    LfmValue skip;
                    if (!parseValue(skip, depth + 1)) return false;
                }
            }
        }
        size_t start = i_;
        while (i_ < s_.size() && !std::isspace((unsigned char)s_[i_]) && s_[i_] != ')') ++i_;
        v.kind = LfmValue::Word;
        v.text = s_.substr(start, i_ - start);
        return true;
    }
};

// "TCEButton" and "TButton" both give "button".
static QString lfmKind(const std::string& cls) {
    QString k = QString::fromStdString(cls).toLower();
    if (k.startsWith("tce")) k = k.mid(3); else if (k.startsWith('t')) k = k.mid(1);
    return k;
}
static void setEvent(lua_State* L, int objectIndex, const char* key, const std::string& function, lua_CFunction setter) {
    // Bound by name when it fires, so the table may define it later.
    luaL_loadstring(L, "local n = ... return function(...) local f = _G[n] if f then return f(...) end end");
    lua_pushstring(L, function.c_str());
    lua_call(L, 1, 1);
    const int fn = lua_gettop(L);
    lua_pushcfunction(L, setter);
    lua_pushvalue(L, objectIndex);
    lua_pushstring(L, key);
    lua_pushvalue(L, fn);
    lua_call(L, 3, 0);
    lua_pop(L, 1);
}
static void buildLfmMenu(lua_State* L, const LfmObject& obj, QWidget* target) {
    for (const auto& child : obj.children) {
        if (lfmKind(child.cls) != "menuitem") continue;
        auto* action = new QAction(target);
        action->setObjectName(QString::fromStdString(child.name));
        pushMenuItem(L, action, nullptr, nullptr);
        const int item = lua_gettop(L);
        for (const auto& [key, value] : child.props) {
            if (key == "Caption") action->setText(QString::fromStdString(value.text));
            else if (key == "Visible") action->setVisible(strcasecmp(value.text.c_str(), "false") != 0);
            else if (key == "Enabled") action->setEnabled(strcasecmp(value.text.c_str(), "false") != 0);
            else if (key == "Checked") { action->setCheckable(true); action->setChecked(strcasecmp(value.text.c_str(), "true") == 0); }
            else if (key == "OnClick" && value.kind == LfmValue::Word) setEvent(L, item, "OnClick", value.text, menuitem_newindex);
        }
        target->addAction(action);
        if (!child.children.empty()) {
            auto* sub = new QMenu(action->text(), target);
            action->setMenu(sub);
            buildLfmMenu(L, child, sub);
        }
        lua_pop(L, 1);
    }
}
static QWidget* buildLfm(lua_State* L, const LfmObject& obj, QWidget* parent) {
    const QString kind = lfmKind(obj.cls);
    QWidget* w = nullptr;
    QTimer* timer = nullptr;
    if (kind == "form" || (!parent && kind.endsWith("form"))) { w = new QWidget(nullptr); w->setWindowTitle(QString::fromStdString(obj.name)); }
    else if (kind == "button" || kind == "bitbtn" || kind == "speedbutton" || kind == "custombutton") w = new QPushButton(parent);
    else if (kind == "label") w = new QLabel(parent);
    else if (kind == "edit") w = new QLineEdit(parent);
    else if (kind == "memo") w = new QPlainTextEdit(parent);
    else if (kind == "checkbox" || kind == "togglebox") w = new QCheckBox(parent);
    else if (kind == "radiobutton") w = new QRadioButton(parent);
    else if (kind == "radiogroup") w = new LuaRadioGroup(parent);
    else if (kind == "groupbox") w = new QGroupBox(parent);
    else if (kind == "treeview") w = newTreeView(parent);
    else if (kind == "pagecontrol") w = new QTabWidget(parent);
    else if (kind == "splitter") w = newSplitter(parent);
    else if (kind == "listbox") w = new QListWidget(parent);
    else if (kind == "combobox") w = new QComboBox(parent);
    else if (kind == "progressbar") w = new QProgressBar(parent);
    else if (kind == "trackbar") w = new QSlider(Qt::Horizontal, parent);
    else if (kind == "image" || kind == "shape") w = new QLabel(parent);
    else if (kind == "timer") { w = new QWidget(parent); w->hide(); timer = new QTimer(w); timer->setInterval(1000); w->setProperty("ceTimer", QVariant::fromValue(timer)); }
    else if (kind == "mainmenu" || kind == "popupmenu") {
        if (!parent) return nullptr;
        if (kind == "mainmenu") buildLfmMenu(L, obj, menuBarOf(parent, true));
        else {
            auto* menu = new QMenu(parent);
            menu->setObjectName(QString::fromStdString(obj.name));
            buildLfmMenu(L, obj, menu);
        }
        return nullptr;
    }
    else { auto* frame = new QFrame(parent); if (kind == "panel") frame->setFrameShape(QFrame::StyledPanel); w = frame; }
    w->setObjectName(QString::fromStdString(obj.name));
    trackDestroyed(w);
    if (timer) trackDestroyed(timer);
    pushWidget(L, w, timer);
    const int self = lua_gettop(L);
    int left = w->x(), top = w->y(), width = w->width(), height = w->height();
    bool visible = parent != nullptr, timerEnabled = true;
    std::vector<std::pair<std::string, std::string>> events;
    for (const auto& [key, value] : obj.props) {
        const QString text = QString::fromStdString(value.text);
        const bool yes = strcasecmp(value.text.c_str(), "true") == 0;
        if (key == "Left") left = text.toInt();
        else if (key == "Top") top = text.toInt();
        else if (key == "Width" || key == "ClientWidth") width = text.toInt();
        else if (key == "Height" || key == "ClientHeight") height = text.toInt();
        else if (key == "Visible") visible = yes;
        else if (key == "Enabled") { if (timer) timerEnabled = yes; else w->setEnabled(yes); }
        else if (key == "Interval" && timer) timer->setInterval(text.toInt());
        else if (key == "Hint") w->setToolTip(text);
        else if (key == "Caption" || key == "Text") {
            if (!parent) w->setWindowTitle(text);
            else if (auto* b = qobject_cast<QAbstractButton*>(w)) b->setText(text);
            else if (auto* l = qobject_cast<QLabel*>(w)) l->setText(text);
            else if (auto* e = qobject_cast<QLineEdit*>(w)) e->setText(text);
            else if (auto* g = qobject_cast<QGroupBox*>(w)) g->setTitle(text);
            else if (auto* m = qobject_cast<QPlainTextEdit*>(w)) m->setPlainText(text);
            else if (auto* c = qobject_cast<QComboBox*>(w)) { c->setEditable(true); c->setEditText(text); }
        }
        else if (key == "Checked") { if (auto* b = qobject_cast<QAbstractButton*>(w)) b->setChecked(yes); }
        else if ((key == "Items.Strings" || key == "Lines.Strings") && value.kind == LfmValue::List) {
            QStringList items;
            for (const auto& item : value.items) items << QString::fromStdString(item);
            setStrings(w, items);
        }
        else if (key == "ItemIndex") {
            if (auto* c = qobject_cast<QComboBox*>(w)) c->setCurrentIndex(text.toInt());
            else if (auto* l = qobject_cast<QListWidget*>(w)) l->setCurrentRow(text.toInt());
            else if (auto* r = dynamic_cast<LuaRadioGroup*>(w)) r->setIndex(text.toInt());
        }
        else if (key == "Max") { if (auto* p = qobject_cast<QProgressBar*>(w)) p->setMaximum(text.toInt()); else if (auto* s = qobject_cast<QSlider*>(w)) s->setMaximum(text.toInt()); }
        else if (key == "Min") { if (auto* p = qobject_cast<QProgressBar*>(w)) p->setMinimum(text.toInt()); else if (auto* s = qobject_cast<QSlider*>(w)) s->setMinimum(text.toInt()); }
        else if (key == "Position") { if (auto* p = qobject_cast<QProgressBar*>(w)) p->setValue(text.toInt()); else if (auto* s = qobject_cast<QSlider*>(w)) s->setValue(text.toInt()); }
        else if (key.rfind("On", 0) == 0 && value.kind == LfmValue::Word) events.emplace_back(key, value.text);
    }
    if (parent) w->setGeometry(left, top, width, height);
    else { w->resize(std::max(width, 50), std::max(height, 30)); if (left || top) w->move(left, top); }
    for (const auto& child : obj.children) buildLfm(L, child, w);
    for (const auto& [key, function] : events) {
        setEvent(L, self, key.c_str(), function, widget_newindex);
        w->setProperty(("ceLfmEvent." + key).c_str(), QString::fromStdString(function));   // saveToFile writes it back
    }
    if (timer && timerEnabled && !events.empty()) timer->start();
    w->setVisible(visible && !timer);
    lua_pop(L, 1);
    return w;
}
// A form as Lazarus form text, which createFormFromFile reads back:
// CE's saveToFile and saveToStream. The controls Lua made or a form file
// named, with their place, text, lists, state and the handlers a form file
// named (a handler set from Lua is a function, not a name, and is not
// written).
static QString lfmQuoted(const QString& text) {
    QString out;
    bool open = false;
    for (const QChar c : text) {
        if (c.unicode() < 32) {
            if (open) { out += '\''; open = false; }
            out += '#' + QString::number(c.unicode());
            continue;
        }
        if (!open) { out += '\''; open = true; }
        out += c;
        if (c == '\'') out += '\'';
    }
    if (open) out += '\'';
    return out.isEmpty() ? QStringLiteral("''") : out;
}
static QString lfmClass(QWidget* w, bool top) {
    if (top) return "TCEForm";
    if (w->property("ceTimer").isValid()) return "TCETimer";
    if (dynamic_cast<LuaRadioGroup*>(w)) return "TCERadioGroup";
    if (qobject_cast<QPushButton*>(w)) return "TCEButton";
    if (qobject_cast<QCheckBox*>(w)) return "TCECheckbox";
    if (qobject_cast<QRadioButton*>(w)) return "TCERadioButton";
    if (qobject_cast<QLabel*>(w)) return "TCELabel";
    if (qobject_cast<QLineEdit*>(w)) return "TCEEdit";
    if (qobject_cast<QPlainTextEdit*>(w)) return "TCEMemo";
    if (qobject_cast<QGroupBox*>(w)) return "TCEGroupBox";
    if (qobject_cast<QListWidget*>(w)) return "TCEListBox";
    if (qobject_cast<QComboBox*>(w)) return "TCEComboBox";
    if (qobject_cast<QProgressBar*>(w)) return "TCEProgressBar";
    if (qobject_cast<QSlider*>(w)) return "TCETrackBar";
    if (qobject_cast<QTabWidget*>(w)) return "TCEPageControl";
    if (qobject_cast<QFrame*>(w) && !qobject_cast<QAbstractScrollArea*>(w)) return "TCEPanel";
    return {};
}
static void writeLfm(QWidget* w, int depth, QString& out) {
    const bool top = depth == 0;
    const QString cls = lfmClass(w, top);
    const QString indent(depth * 2, ' ');
    QString name = w->objectName();
    if (name.isEmpty() && top) name = "UDF1";
    out += indent + "object " + name + ": " + cls + "\n";
    auto line = [&](const QString& key, const QString& value) { out += indent + "  " + key + " = " + value + "\n"; };
    auto* timer = w->property("ceTimer").value<QTimer*>();
    if (timer) {
        line("Interval", QString::number(timer->interval()));
        line("Enabled", timer->isActive() ? "True" : "False");
    } else {
        line("Left", QString::number(w->x()));
        line("Top", QString::number(w->y()));
        line(top ? "ClientWidth" : "Width", QString::number(w->width()));
        line(top ? "ClientHeight" : "Height", QString::number(w->height()));
        if (!top && w->isHidden()) line("Visible", "False");
        if (!w->isEnabled()) line("Enabled", "False");
    }
    QString caption;
    if (top) caption = w->windowTitle();
    else if (auto* b = qobject_cast<QAbstractButton*>(w)) caption = b->text();
    else if (auto* l = qobject_cast<QLabel*>(w)) caption = l->text();
    else if (auto* g = qobject_cast<QGroupBox*>(w)) caption = g->title();
    if (!caption.isEmpty()) line("Caption", lfmQuoted(caption));
    if (auto* e = qobject_cast<QLineEdit*>(w)) line("Text", lfmQuoted(e->text()));
    if (auto* b = qobject_cast<QAbstractButton*>(w); b && b->isCheckable() && !qobject_cast<QPushButton*>(w))
        line("Checked", b->isChecked() ? "True" : "False");
    if (!w->toolTip().isEmpty()) line("Hint", lfmQuoted(w->toolTip()));
    const bool lines = qobject_cast<QPlainTextEdit*>(w) != nullptr;
    if (lines || qobject_cast<QListWidget*>(w) || qobject_cast<QComboBox*>(w) || dynamic_cast<LuaRadioGroup*>(w)) {
        const QStringList items = stringsOf(w);
        if (!items.isEmpty()) {
            out += indent + "  " + (lines ? "Lines.Strings" : "Items.Strings") + " = (\n";
            for (const auto& item : items) out += indent + "    " + lfmQuoted(item) + "\n";
            out += indent + "  )\n";
        }
    }
    if (auto* c = qobject_cast<QComboBox*>(w)) line("ItemIndex", QString::number(c->currentIndex()));
    else if (auto* l = qobject_cast<QListWidget*>(w)) line("ItemIndex", QString::number(l->currentRow()));
    else if (auto* r = dynamic_cast<LuaRadioGroup*>(w)) line("ItemIndex", QString::number(r->index()));
    if (auto* p = qobject_cast<QProgressBar*>(w)) {
        line("Min", QString::number(p->minimum())); line("Max", QString::number(p->maximum())); line("Position", QString::number(p->value()));
    } else if (auto* sl = qobject_cast<QSlider*>(w)) {
        line("Min", QString::number(sl->minimum())); line("Max", QString::number(sl->maximum())); line("Position", QString::number(sl->value()));
    }
    for (const QByteArray& key : w->dynamicPropertyNames())
        if (key.startsWith("ceLfmEvent.")) line(QString::fromUtf8(key.mid(11)), w->property(key).toString());
    // Children of a form, a panel or a group box, in the order they were made.
    const bool container = top || qobject_cast<QGroupBox*>(w) || cls == "TCEPanel";
    if (container && !dynamic_cast<LuaRadioGroup*>(w) && !timer)
        for (QObject* child : w->children()) {
            auto* cw = qobject_cast<QWidget*>(child);
            if (!cw || cw->isWindow() || cw->objectName().isEmpty() || cw->objectName().startsWith("qt_")) continue;
            if (lfmClass(cw, false).isEmpty() || depth > 60) continue;
            writeLfm(cw, depth + 1, out);
        }
    out += indent + "end\n";
}
static QByteArray formLfm(QWidget* form) {
    QString out;
    writeLfm(form, 0, out);
    return out.toUtf8();
}
static int l_form_saveToFile(lua_State* L) {
    auto* w = liveWidget(L, 1);
    QFile file(QString::fromUtf8(luaL_checkstring(L, 2)));
    const QByteArray text = formLfm(w);
    lua_pushboolean(L, file.open(QIODevice::WriteOnly | QIODevice::Truncate) && file.write(text) == text.size());
    return 1;
}
static int l_form_saveToStream(lua_State* L) {   // (form, stream): the text written at the stream's position
    auto* w = liveWidget(L, 1);
    luaL_checkany(L, 2);
    const QByteArray text = formLfm(w);
    lua_getfield(L, 2, "writeString");
    if (!lua_isfunction(L, -1)) return luaL_error(L, "saveToStream: not a stream");
    lua_pushvalue(L, 2);
    lua_pushlstring(L, text.constData(), static_cast<size_t>(text.size()));
    lua_call(L, 2, 0);
    return 0;
}

// form.saveCurrentStateAsDesign(): the form as it is now becomes the design
// the table keeps (its <Forms> entry of the form's name), saved with the
// table. What the state does not say (a font, a control Wolf CE does not
// model) is kept from the stored design (ce::withTableForm). True, or nil
// and why.
static int l_form_saveCurrentStateAsDesign(lua_State* L) {
    auto* w = liveWidget(L, 1);
    const std::string name = (w->objectName().isEmpty() ? QStringLiteral("UDF1") : w->objectName()).toStdString();
    const QByteArray text = formLfm(w);
    lua_getfield(L, LUA_REGISTRYINDEX, "cecore.tableForms");
    size_t length = 0;
    const char* forms = lua_tolstring(L, -1, &length);
    const std::string xml = forms ? std::string(forms, length) : std::string();
    lua_pop(L, 1);
    std::string error;
    auto changed = ce::withTableForm(xml, name, "TCEForm", text.toStdString(), &error);
    if (!changed) {
        lua_pushnil(L);
        lua_pushstring(L, ("saveCurrentStateAsDesign: " + error).c_str());
        return 2;
    }
    lua_pushlstring(L, changed->data(), changed->size());
    lua_setfield(L, LUA_REGISTRYINDEX, "cecore.tableForms");
    lua_pushboolean(L, 1);
    lua_setfield(L, LUA_REGISTRYINDEX, "cecore.tableFormsChanged");
    lua_pushboolean(L, 1);
    return 1;
}

// createFormFromFile(path): the form of a Lazarus .LFM text file, hidden
// until shown; its controls are found by Name (form.Button1) and its event
// handlers are the global Lua functions the file names.
static int l_createFormFromFile(lua_State* L) {
    ce::checkLuaFileRead(L, luaL_checkstring(L, 1));
    QFile file(QString::fromUtf8(luaL_checkstring(L, 1)));
    if (!file.open(QIODevice::ReadOnly)) return luaL_error(L, "createFormFromFile: cannot open %s", lua_tostring(L, 1));
    if (file.size() > (4 << 20)) return luaL_error(L, "createFormFromFile: the file is too large");
    const std::string text = file.readAll().toStdString();
    LfmObject root;
    std::string error;
    if (!LfmParser(text).parse(root, error))
        return luaL_error(L, "createFormFromFile: %s", error.c_str());
    QWidget* form = buildLfm(L, root, nullptr);
    if (!form) return luaL_error(L, "createFormFromFile: the file has no form");
    form->hide();
    pushWidget(L, form);
    return 1;
}

// createFormFromStream(stream): the same from a stream (createMemoryStream,
// createFileStream), read from its start, at most 4 MiB.
static int l_createFormFromStream(lua_State* L) {
    luaL_checkany(L, 1);
    auto call = [&](const char* method, int args, int results) {
        lua_getfield(L, 1, method);
        if (!lua_isfunction(L, -1)) luaL_error(L, "createFormFromStream: not a stream");
        lua_pushvalue(L, 1);
        for (int i = 0; i < args; ++i) lua_pushvalue(L, -2 - args);
        lua_call(L, args + 1, results);
    };
    call("getSize", 0, 1);
    const lua_Integer size = lua_tointeger(L, -1);
    lua_pop(L, 1);
    if (size <= 0) return luaL_error(L, "createFormFromStream: the stream is empty");
    if (size > (4 << 20)) return luaL_error(L, "createFormFromStream: the stream is too large");
    lua_pushinteger(L, 0);
    call("seek", 1, 0);
    lua_pop(L, 1);
    lua_pushinteger(L, size);
    call("readString", 1, 1);
    lua_remove(L, -2);
    size_t length = 0;
    const char* bytes = lua_tolstring(L, -1, &length);
    const std::string text(bytes ? bytes : "", length);
    lua_pop(L, 1);
    LfmObject root;
    std::string error;
    if (!LfmParser(text).parse(root, error)) return luaL_error(L, "createFormFromStream: %s", error.c_str());
    QWidget* form = buildLfm(L, root, nullptr);
    if (!form) return luaL_error(L, "createFormFromStream: the stream has no form");
    form->hide();
    pushWidget(L, form);
    return 1;
}

// A table's own forms (<Forms> in a .CT): each is built from its Lazarus
// form text, hidden, and set as the global of its name (UDF1, CETrainer)
// before the table's Lua runs, as Cheat Engine does. The forms of the
// previous table go when the next one's are made.
static std::vector<QPointer<QWidget>> tableForms;
static int l_buildTableForm(lua_State* L) {   // (name, text): run under lua_pcall
    const std::string text = luaL_checkstring(L, 2);
    LfmObject root;
    std::string error;
    if (!LfmParser(text).parse(root, error)) return luaL_error(L, "%s", error.c_str());
    QWidget* form = buildLfm(L, root, nullptr);
    if (!form) return luaL_error(L, "the form has no window");
    form->hide();
    tableForms.emplace_back(form);
    pushWidget(L, form);
    lua_setglobal(L, luaL_checkstring(L, 1));
    return 0;
}

int createTableForms(lua_State* L, const std::string& rawFormsXml, std::string* problems) {
    for (auto& form : tableForms) if (form) form->deleteLater();
    tableForms.clear();
    if (!L) return 0;
    int made = 0;
    for (const auto& form : ce::tableFormsFromXml(rawFormsXml)) {
        std::string error;
        const bool isName = !form.name.empty() && std::all_of(form.name.begin(), form.name.end(),
            [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; });
        auto text = isName ? ce::tableFormText(form, &error) : std::nullopt;
        if (!isName) error = "its name is not a Lua name";
        if (text) {
            lua_pushcfunction(L, l_buildTableForm);
            lua_pushstring(L, form.name.c_str());
            lua_pushlstring(L, text->data(), text->size());
            if (lua_pcall(L, 2, 0, 0) == LUA_OK) { ++made; continue; }
            error = lua_tostring(L, -1) ? lua_tostring(L, -1) : "error";
            lua_pop(L, 1);
        }
        if (problems) *problems += (problems->empty() ? "" : "\n") + form.name + ": " + error;
    }
    return made;
}

// ── Property get ──
static int widget_index_raw(lua_State* L);

// CE binds methods to their object, so tables call obj.destroy() as often as
// obj:destroy(). A C method read from a widget is returned bound: called
// without the object as its first argument, it gets the object put in front.
static int widget_bound_method(lua_State* L) {
    if (lua_gettop(L) == 0 || !lua_rawequal(L, 1, lua_upvalueindex(1))) {
        lua_pushvalue(L, lua_upvalueindex(1));
        lua_insert(L, 1);
    }
    lua_pushvalue(L, lua_upvalueindex(2));
    lua_insert(L, 1);
    lua_call(L, lua_gettop(L) - 1, LUA_MULTRET);
    return lua_gettop(L);
}

// CE's getX()/setX() methods for a property X: obj.getCaption(), t.setInterval(10).
// upvalue 1 is the property name, upvalue 2 true for the setter.
static int widget_accessor(lua_State* L) {
    const bool setter = lua_toboolean(L, lua_upvalueindex(2));
    lua_settop(L, setter ? 2 : 1);
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 2);   // self, name[, value]
    if (setter) { widget_newindex(L); return 0; }
    return widget_index_raw(L);
}

static void pushStoredCallback(lua_State* L, QObject* object, std::unordered_map<QObject*, CallbackBinding>& callbacks) {
    auto it = callbacks.find(object);
    if (it == callbacks.end() || it->second.ref == LUA_NOREF || it->second.ref == LUA_REFNIL) lua_pushnil(L);
    else lua_rawgeti(L, LUA_REGISTRYINDEX, it->second.ref);
}

static bool isControlWidget(QObject* o) {
    auto* w = qobject_cast<QWidget*>(o);
    return w && !w->isWindow() && !w->objectName().startsWith("qt_");
}

static QList<QWidget*> childControls(QWidget* w) {
    QList<QWidget*> out;
    for (QObject* o : w->children())
        if (isControlWidget(o)) out << static_cast<QWidget*>(o);
    return out;
}

// Control[i] / Component[i]: a read-only, 0-based view of the child controls.
static void pushChildList(lua_State* L, QWidget* w) {
    lua_newtable(L);
    const QList<QWidget*> children = childControls(w);
    for (int i = 0; i < children.size(); ++i) {
        pushWidget(L, children[i]);
        lua_rawseti(L, -2, i);
    }
}

// Close callbacks of forms (registerCloseCallback): token and Lua reference.
static std::unordered_map<QObject*, std::vector<std::pair<int, int>>>& formCloseCallbacks() {
    static std::unordered_map<QObject*, std::vector<std::pair<int, int>>> callbacks;
    return callbacks;
}

// Runs a form's close callbacks when it closes.
static QObject* closeCallbackFilter() {
    struct Filter : QObject {
        bool eventFilter(QObject* target, QEvent* event) override {
            if (event->type() != QEvent::Close) return false;
            auto it = formCloseCallbacks().find(target);
            if (it == formCloseCallbacks().end()) return false;
            const auto list = it->second;   // a callback may unregister itself
            for (const auto& [token, ref] : list) invokeLuaCallback(ref, qobject_cast<QWidget*>(target));
            return false;
        }
    };
    static Filter* filter = new Filter;
    return filter;
}

// Members every control has (CE's Control, WinControl and Component), tried
// after the type-specific ones. Returns -1 when the key is none of them.
#include "scripting/lua_gui_controls.inc"
#include "scripting/lua_gui_listview.inc"

static int widgetCommonIndex(lua_State* L, LuaWidget* lw, QWidget* w, const char* key) {
    if (!strcmp(key, "Tag")) { lua_pushinteger(L, w->property("ceTag").toLongLong()); return 1; }
    if (!strcmp(key, "ModalResult")) { lua_pushinteger(L, w->property("ceModalResult").toInt()); return 1; }
    if (!strcmp(key, "ClassName")) { lua_pushstring(L, w->metaObject()->className()); return 1; }
    // Object's fieldAddress, methodAddress and methodName give addresses in
    // CE's own memory, of its Pascal classes; Wolf CE's controls are Qt
    // objects with no such addresses: nil and why.
    if (!strcmp(key, "fieldAddress") || !strcmp(key, "methodAddress") || !strcmp(key, "methodName")) {
        lua_pushcfunction(L, [](lua_State* L) -> int {
            lua_pushnil(L);
            lua_pushliteral(L, "Wolf CE's controls are Qt objects: they have no Pascal field or method addresses");
            return 2;
        });
        return 1;
    }
    if (!strcmp(key, "Owner")) { if (auto* p = w->parentWidget()) pushWidget(L, p); else lua_pushnil(L); return 1; }
    if (!strcmp(key, "ControlCount") || !strcmp(key, "ComponentCount")) {
        lua_pushinteger(L, childControls(w).size());
        return 1;
    }
    if (!strcmp(key, "Control") || !strcmp(key, "Component")) { pushChildList(L, w); return 1; }
    // HorzScrollBar and VertScrollBar (CE's ControlScrollBar): Position,
    // Range, Page, Increment, Visible, Smooth, Tracking. A scrolling control
    // (memo, list, tree) answers with its own scroll bar; for the rest the
    // values are kept on the control.
    if (!strcmp(key, "HorzScrollBar") || !strcmp(key, "VertScrollBar")) {
        lua_newtable(L);
        lua_newtable(L);
        for (const char* meta : {"__index", "__newindex"}) {
            pushWidget(L, w);
            lua_pushboolean(L, key[0] == 'H');
            lua_pushboolean(L, meta[2] == 'n');
            lua_pushcclosure(L, [](lua_State* S) -> int {
                QWidget* control = liveWidget(S, lua_upvalueindex(1));
                const bool horizontal = lua_toboolean(S, lua_upvalueindex(2));
                const bool write = lua_toboolean(S, lua_upvalueindex(3));
                const QString name = QString::fromUtf8(luaL_checkstring(S, 2));
                auto* area = qobject_cast<QAbstractScrollArea*>(control);
                QScrollBar* bar = area ? (horizontal ? area->horizontalScrollBar() : area->verticalScrollBar()) : nullptr;
                const QByteArray slot = QByteArray("ceScroll") + (horizontal ? "H" : "V") + name.toUtf8();
                if (write) {
                    if (name == "Visible" || name == "Smooth" || name == "Tracking") {
                        const bool on = lua_toboolean(S, 3);
                        if (bar && name == "Visible")
                            (horizontal ? area->setHorizontalScrollBarPolicy(on ? Qt::ScrollBarAsNeeded : Qt::ScrollBarAlwaysOff)
                                        : area->setVerticalScrollBarPolicy(on ? Qt::ScrollBarAsNeeded : Qt::ScrollBarAlwaysOff));
                        if (control) control->setProperty(slot.constData(), on);
                        return 0;
                    }
                    const int value = static_cast<int>(luaL_checkinteger(S, 3));
                    if (bar && name == "Position") bar->setValue(value);
                    else if (bar && name == "Range") bar->setMaximum(std::max(0, value - bar->pageStep()));
                    else if (bar && name == "Page") bar->setPageStep(value);
                    else if (bar && name == "Increment") bar->setSingleStep(value);
                    if (control) control->setProperty(slot.constData(), value);
                    return 0;
                }
                if (bar) {
                    if (name == "Position") { lua_pushinteger(S, bar->value()); return 1; }
                    if (name == "Range") { lua_pushinteger(S, bar->maximum() + bar->pageStep()); return 1; }
                    if (name == "Page") { lua_pushinteger(S, bar->pageStep()); return 1; }
                    if (name == "Increment") { lua_pushinteger(S, bar->singleStep()); return 1; }
                    if (name == "Visible") { lua_pushboolean(S, bar->isVisible()); return 1; }
                }
                const QVariant kept = control ? control->property(slot.constData()) : QVariant();
                if (name == "Visible" || name == "Smooth" || name == "Tracking") {
                    lua_pushboolean(S, kept.isValid() ? kept.toBool() : name == "Tracking");
                    return 1;
                }
                if (name == "Position" || name == "Range" || name == "Page" || name == "Increment") {
                    lua_pushinteger(S, kept.isValid() ? kept.toInt() : name == "Increment" ? 8 : 0);
                    return 1;
                }
                lua_pushnil(S);
                return 1;
            }, 3);
            lua_setfield(L, -2, meta);
        }
        lua_setmetatable(L, -2);
        return 1;
    }
    // ComponentByName[name]: the child control with that Name, or nil.
    if (!strcmp(key, "ComponentByName")) {
        lua_newtable(L);
        lua_newtable(L);
        pushWidget(L, w);
        lua_pushcclosure(L, [](lua_State* S) -> int {
            auto* owner = liveWidget(S, lua_upvalueindex(1));
            const QString name = QString::fromUtf8(luaL_checkstring(S, 2));
            if (auto* found = owner ? owner->findChild<QWidget*>(name) : nullptr) pushWidget(S, found);
            else lua_pushnil(S);
            return 1;
        }, 1);
        lua_setfield(L, -2, "__index");
        lua_setmetatable(L, -2);
        return 1;
    }
    if (!strcmp(key, "Focused")) { lua_pushboolean(L, w->hasFocus()); return 1; }
    if (!strcmp(key, "OnClick")) { pushStoredCallback(L, w, clickCallbacks); return 1; }
    if (!strcmp(key, "OnChange")) { pushStoredCallback(L, w, changeCallbacks); return 1; }
    if (!strcmp(key, "OnClose")) { pushStoredCallback(L, w, closeCallbacks); return 1; }
    if (!strcmp(key, "OnTimer") && lw->timer) { pushStoredCallback(L, lw->timer.data(), timerCallbacks); return 1; }

    struct Method { const char* name; lua_CFunction f; };
    static const Method methods[] = {
        {"setFocus", [](lua_State* L) -> int { liveWidget(L, 1)->setFocus(); return 0; }},
        {"focused", [](lua_State* L) -> int { lua_pushboolean(L, liveWidget(L, 1)->hasFocus()); return 1; }},
        {"canFocus", [](lua_State* L) -> int {
             auto* w = liveWidget(L, 1);
             lua_pushboolean(L, w->isEnabled() && w->isVisible() && w->focusPolicy() != Qt::NoFocus);
             return 1;
         }},
        {"bringToFront", [](lua_State* L) -> int {
             auto* w = liveWidget(L, 1);
             w->raise();
             if (w->isWindow()) w->activateWindow();
             return 0;
         }},
        {"sendToBack", [](lua_State* L) -> int { liveWidget(L, 1)->lower(); return 0; }},
        {"refresh", [](lua_State* L) -> int { liveWidget(L, 1)->update(); return 0; }},
        {"repaint", [](lua_State* L) -> int { liveWidget(L, 1)->repaint(); return 0; }},
        {"update", [](lua_State* L) -> int { liveWidget(L, 1)->update(); return 0; }},
        {"isForegroundWindow", [](lua_State* L) -> int {
             lua_pushboolean(L, liveWidget(L, 1)->window()->isActiveWindow());
             return 1;
         }},
        {"getControlCount", [](lua_State* L) -> int { lua_pushinteger(L, childControls(liveWidget(L, 1)).size()); return 1; }},
        {"getComponentCount", [](lua_State* L) -> int { lua_pushinteger(L, childControls(liveWidget(L, 1)).size()); return 1; }},
        {"getControl", [](lua_State* L) -> int {
             const QList<QWidget*> children = childControls(liveWidget(L, 1));
             const lua_Integer i = luaL_checkinteger(L, 2);
             if (i < 0 || i >= children.size()) lua_pushnil(L); else pushWidget(L, children[static_cast<int>(i)]);
             return 1;
         }},
        {"getComponent", [](lua_State* L) -> int {
             const QList<QWidget*> children = childControls(liveWidget(L, 1));
             const lua_Integer i = luaL_checkinteger(L, 2);
             if (i < 0 || i >= children.size()) lua_pushnil(L); else pushWidget(L, children[static_cast<int>(i)]);
             return 1;
         }},
        {"findComponentByName", [](lua_State* L) -> int {
             auto* w = liveWidget(L, 1);
             const QString name = QString::fromUtf8(luaL_checkstring(L, 2));
             if (auto* found = w->findChild<QWidget*>(name)) pushWidget(L, found); else lua_pushnil(L);
             return 1;
         }},
        // registerCloseCallback(f) -> token: f(sender) runs when the form closes;
        // unregisterCloseCallback(token or f) removes it.
        {"registerCloseCallback", [](lua_State* L) -> int {
             auto* w = liveWidget(L, 1);
             luaL_checktype(L, 2, LUA_TFUNCTION);
             auto& list = formCloseCallbacks()[w];
             if (!w->property("ceCloseWatch").toBool()) {
                 w->setProperty("ceCloseWatch", true);
                 w->installEventFilter(closeCallbackFilter());
                 QObject::connect(w, &QObject::destroyed, [w]() {
                     auto it = formCloseCallbacks().find(w);
                     if (it == formCloseCallbacks().end()) return;
                     for (const auto& [token, ref] : it->second) unrefCallback(ref);
                     formCloseCallbacks().erase(it);
                 });
             }
             static int nextToken = 1;
             const int token = nextToken++;
             list.emplace_back(token, storeCallback(L, 2));
             lua_pushinteger(L, token);
             return 1;
         }},
        {"unregisterCloseCallback", [](lua_State* L) -> int {
             auto* w = liveWidget(L, 1);
             auto it = formCloseCallbacks().find(w);
             if (it == formCloseCallbacks().end()) return 0;
             auto& list = it->second;
             for (size_t i = 0; i < list.size(); ++i) {
                 bool match = false;
                 if (lua_isinteger(L, 2)) match = lua_tointeger(L, 2) == list[i].first;
                 else if (lua_isfunction(L, 2)) {
                     lua_rawgeti(L, LUA_REGISTRYINDEX, list[i].second);
                     match = lua_rawequal(L, -1, 2);
                     lua_pop(L, 1);
                 }
                 if (match) { unrefCallback(list[i].second); list.erase(list.begin() + static_cast<long>(i)); break; }
             }
             return 0;
         }},
        {"doClick", [](lua_State* L) -> int {
             if (auto* b = qobject_cast<QAbstractButton*>(liveWidget(L, 1))) b->click();
             return 0;
         }},
    };
    for (const auto& m : methods)
        if (!strcmp(key, m.name)) { lua_pushcfunction(L, m.f); return 1; }

    // getX() / setX(v) for a property X this object answers (or an event it takes).
    if ((!strncmp(key, "get", 3) || !strncmp(key, "set", 3)) && key[3] >= 'A' && key[3] <= 'Z') {
        const char* property = key + 3;
        static const char* const events[] = {"OnClick", "OnChange", "OnClose", "OnTimer"};
        bool known = false;
        for (const char* e : events) known = known || !strcmp(property, e);
        known = known || isFilterEvent(property) || !strcmp(property, "PopupMenu");
        if (!known) {
            lua_pushcfunction(L, widget_index_raw);
            lua_pushvalue(L, 1);
            lua_pushstring(L, property);
            known = lua_pcall(L, 2, 1, 0) == LUA_OK && !lua_isnil(L, -1) && !lua_isfunction(L, -1);
            lua_pop(L, 1);
        }
        if (known) {
            lua_pushstring(L, property);
            lua_pushboolean(L, key[0] == 's');
            lua_pushcclosure(L, widget_accessor, 2);
            return 1;
        }
    }
    return -1;
}

static int widget_index(lua_State* L) {
    const int n = widget_index_raw(L);
    if (n == 1 && lua_iscfunction(L, -1)) {
        lua_pushvalue(L, 1);       // the object
        lua_insert(L, -2);         // object, method
        lua_pushcclosure(L, widget_bound_method, 2);
    }
    return n;
}

static int widget_index_raw(lua_State* L) {
    auto* lw = checkWidget(L, 1);
    const char* key = luaL_checkstring(L, 2);
    auto* w = liveWidget(L, 1);
    // A list box's OnSelectionChange is its change of row, as OnChange is here.
    if (!strcmp(key, "OnSelectionChange") && qobject_cast<QListWidget*>(w)) key = "OnChange";
    // MainForm.OnProcessOpened: kept for the engine, which calls it when a process is opened.
    if (w == guiMainForm.data() && !strcmp(key, "OnProcessOpened")) {
        lua_getfield(L, LUA_REGISTRYINDEX, "wolfce.OnProcessOpened");
        return 1;
    }
    // Type-specific properties of lists, combo boxes and dialogs come first.
    if (int pushed = listViewIndex(L, w, key); pushed >= 0) return pushed;
    if (int pushed = tier2Index(L, w, key, false); pushed >= 0) return pushed;
    if (int pushed = imageCalendarIndex(L, w, key); pushed >= 0) return pushed;
    if (int pushed = memoryViewerIndex(L, w, key); pushed >= 0) return pushed;
    if (int pushed = controlMemberIndex(L, w, key); pushed >= 0) return pushed;

    if (!strcmp(key, "Caption") || !strcmp(key, "Text")) {
        if (auto* btn = qobject_cast<QPushButton*>(w)) { lua_pushstring(L, btn->text().toUtf8()); return 1; }
        if (auto* lbl = qobject_cast<QLabel*>(w)) { lua_pushstring(L, lbl->text().toUtf8()); return 1; }
        if (auto* ed = qobject_cast<QLineEdit*>(w)) { lua_pushstring(L, ed->text().toUtf8()); return 1; }
        if (auto* memo = qobject_cast<QPlainTextEdit*>(w)) { lua_pushstring(L, memo->toPlainText().toUtf8()); return 1; }
        if (auto* gb = qobject_cast<QGroupBox*>(w)) { lua_pushstring(L, gb->title().toUtf8()); return 1; }
        if (auto* list = qobject_cast<QListWidget*>(w)) {
            auto* item = list->currentItem();
            lua_pushstring(L, item ? item->text().toUtf8().constData() : "");
            return 1;
        }
        lua_pushstring(L, w->windowTitle().toUtf8()); return 1;
    }
    if (!strcmp(key, "Title")) {
        if (auto* gb = qobject_cast<QGroupBox*>(w)) { lua_pushstring(L, gb->title().toUtf8()); return 1; }
        lua_pushstring(L, w->windowTitle().toUtf8()); return 1;
    }
    if (!strcmp(key, "Width"))  { lua_pushinteger(L, w->width());  return 1; }
    if (!strcmp(key, "Height")) { lua_pushinteger(L, w->height()); return 1; }
    if (!strcmp(key, "Top"))    { lua_pushinteger(L, w->y()); return 1; }
    if (!strcmp(key, "Left"))   { lua_pushinteger(L, w->x()); return 1; }
    if (!strcmp(key, "Align"))  { lua_pushinteger(L, w->property("ceAlign").toInt()); return 1; }
    if (!strcmp(key, "Parent")) { if (auto* p = w->parentWidget()) pushWidget(L, p); else lua_pushnil(L); return 1; }
    if (!strcmp(key, "AutoSize")) { lua_pushboolean(L, w->property("ceAutoSize").toBool()); return 1; }
    if (!strcmp(key, "ClientWidth"))  { lua_pushinteger(L, w->contentsRect().width()); return 1; }
    if (!strcmp(key, "ClientHeight")) { lua_pushinteger(L, w->contentsRect().height()); return 1; }
    if (!strcmp(key, "Name"))   { lua_pushstring(L, w->objectName().toUtf8().constData()); return 1; }
    if (!strcmp(key, "Visible")) { lua_pushboolean(L, w->isVisible()); return 1; }
    if (!strcmp(key, "Enabled")) {
        lua_pushboolean(L, lw->timer ? lw->timer->isActive() : w->isEnabled());
        return 1;
    }
    if (!strcmp(key, "Hint"))   { lua_pushstring(L, w->toolTip().toUtf8()); return 1; }
    if (!strcmp(key, "Color"))  {
        QColor c = w->palette().color(QPalette::Window);
        lua_pushinteger(L, colorToTColor(c)); return 1;
    }
    if (!strcmp(key, "Font"))   { pushWidgetFont(L, w); return 1; }
    if (!strcmp(key, "Checked")) {
        if (auto* cb = qobject_cast<QCheckBox*>(w)) { lua_pushboolean(L, cb->isChecked()); return 1; }
    }
    // TTrackBar / TProgressBar: Position, Min, Max.
    if (!strcmp(key, "Position") || !strcmp(key, "Min") || !strcmp(key, "Max")) {
        const bool pos = !strcmp(key, "Position"), min = !strcmp(key, "Min");
        if (auto* sl = qobject_cast<QSlider*>(w)) { lua_pushinteger(L, pos ? sl->value() : min ? sl->minimum() : sl->maximum()); return 1; }
        if (auto* pb = qobject_cast<QProgressBar*>(w)) { lua_pushinteger(L, pos ? pb->value() : min ? pb->minimum() : pb->maximum()); return 1; }
    }
    if (!strcmp(key, "Count")) {
        if (auto* list = qobject_cast<QListWidget*>(w)) { lua_pushinteger(L, list->count()); return 1; }
    }
    if (!strcmp(key, "Interval") && lw->timer) { lua_pushinteger(L, lw->timer->interval()); return 1; }

    // Lines: a Strings object over the editor's text, as CE's TStrings
    // (memo.Lines.Text, memo.Lines.add(...), memo.Lines[0], #memo.Lines).
    if (!strcmp(key, "Lines")) {
        if (qobject_cast<QPlainTextEdit*>(w) || qobject_cast<QTextBrowser*>(w)) { pushStrings(L, w); return 1; }
    }

    // Method: show, close
    if (!strcmp(key, "show")) {
        lua_pushcfunction(L, [](lua_State* L) -> int { liveWidget(L, 1)->show(); return 0; });
        return 1;
    }
    if (!strcmp(key, "hide")) {
        lua_pushcfunction(L, [](lua_State* L) -> int { liveWidget(L, 1)->hide(); return 0; });
        return 1;
    }
    if (!strcmp(key, "close")) {
        lua_pushcfunction(L, [](lua_State* L) -> int { liveWidget(L, 1)->close(); return 0; });
        return 1;
    }
    if (!strcmp(key, "destroy")) {
        // CE's TObject.destroy. Without it a parentless form or createTimer(nil)
        // lives until exit. Deferred, so a handler can destroy its own object.
        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* lw = checkWidget(L, 1);
            if (lw->timer && lw->timer->property("ceMainTimer").toBool())
                return luaL_error(L, "the main window's timers cannot be destroyed (set Enabled instead)");
            if (lw->timer) {
                lw->timer->stop();
                lw->timer->deleteLater();
            }
            if (lw->widget) {
                lw->widget->hide();
                lw->widget->deleteLater();
            }
            return 0;
        });
        return 1;
    }
    if (w->isWindow() && !lw->timer && !strcmp(key, "printToRasterImage")) {
        // printToRasterImage(bitmap): the form as it looks, drawn into a
        // Bitmap or Picture (sized to the form).
        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* form = liveWidget(L, 1);
            auto image = pictureImageAt(L, 2);
            if (!image) return luaL_error(L, "printToRasterImage: give it a bitmap (createBitmap)");
            *image = form->grab().toImage().convertToFormat(QImage::Format_ARGB32);
            return 0;
        });
        return 1;
    }
    if (w->isWindow() && !lw->timer && (!strcmp(key, "saveToFile") || !strcmp(key, "saveToStream"))) {
        if (!strcmp(key, "saveToFile")) lua_pushcfunction(L, ce::guardFileWrite<l_form_saveToFile>);
        else lua_pushcfunction(L, l_form_saveToStream);
        return 1;
    }
    if (w->isWindow() && !lw->timer && !strcmp(key, "saveCurrentStateAsDesign")) {
        lua_pushcfunction(L, l_form_saveCurrentStateAsDesign);
        return 1;
    }
    if (!strcmp(key, "centerScreen") || !strcmp(key, "Centered")) {
        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* w = liveWidget(L, 1);
            if (auto* screen = w->screen()) {
                QRect avail = screen->availableGeometry();
                w->move(avail.center() - w->rect().center());
            }
            return 0;
        });
        return 1;
    }
    if (!strcmp(key, "showModal")) {
        // CE's showModal: the form is modal and the call returns when it closes,
        // with its ModalResult (a button's ModalResult, or mrCancel when the
        // form was just closed). Wolf CE keeps running meanwhile: timers and
        // the form's own handlers run.
        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* w = liveWidget(L, 1);
            if (auto* dlg = qobject_cast<QDialog*>(w)) { lua_pushinteger(L, dlg->exec()); return 1; }
            struct CloseWatch : QObject {
                QEventLoop* loop = nullptr;
                int result = 2;   // mrCancel
                bool eventFilter(QObject* target, QEvent* event) override {
                    if (event->type() == QEvent::Close || event->type() == QEvent::Hide) {
                        const int r = target->property("ceModalResult").toInt();
                        result = r ? r : 2;
                        loop->quit();
                    }
                    return false;
                }
            };
            QEventLoop loop;
            CloseWatch watch;
            watch.loop = &loop;
            QPointer<QWidget> guard(w);
            w->setProperty("ceModalResult", 0);
            w->setWindowModality(Qt::ApplicationModal);
            w->installEventFilter(&watch);
            QObject::connect(w, &QObject::destroyed, &loop, &QEventLoop::quit);
            w->show();
            w->raise();
            w->activateWindow();
            if (guard && guard->isVisible()) loop.exec();
            if (guard) {
                guard->removeEventFilter(&watch);
                guard->setWindowModality(Qt::NonModal);
            }
            lua_pushinteger(L, watch.result);
            return 1;
        });
        return 1;
    }
    if (!strcmp(key, "addItem")) {
        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* w = liveWidget(L, 1);
            auto* list = qobject_cast<QListWidget*>(w);
            if (list) list->addItem(luaL_checkstring(L, 2));
            return 0;
        });
        return 1;
    }
    if (!strcmp(key, "addLine")) {
        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* w = liveWidget(L, 1);
            const char* line = luaL_checkstring(L, 2);
            if (auto* memo = qobject_cast<QPlainTextEdit*>(w)) memo->appendPlainText(line);
            return 0;
        });
        return 1;
    }
    if (!strcmp(key, "clear")) {
        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* w = liveWidget(L, 1);
            if (auto* list = qobject_cast<QListWidget*>(w)) list->clear();
            else if (auto* memo = qobject_cast<QPlainTextEdit*>(w)) memo->clear();
            else if (auto* ed = qobject_cast<QLineEdit*>(w)) ed->clear();
            return 0;
        });
        return 1;
    }

    if (int pushed = tier2Index(L, w, key, true); pushed >= 0) return pushed;
    if (int pushed = widgetCommonIndex(L, lw, w, key); pushed >= 0) return pushed;
    lua_pushnil(L);
    return 1;
}

// ── Property set ──
static int widget_newindex(lua_State* L) {
    auto* lw = checkWidget(L, 1);
    const char* key = luaL_checkstring(L, 2);
    auto* w = liveWidget(L, 1);
    if (!strcmp(key, "OnSelectionChange") && qobject_cast<QListWidget*>(w)) key = "OnChange";
    if (w == guiMainForm.data() && !strcmp(key, "OnProcessOpened")) {
        if (!lua_isnil(L, 3)) luaL_checktype(L, 3, LUA_TFUNCTION);
        lua_pushvalue(L, 3);
        lua_setfield(L, LUA_REGISTRYINDEX, "wolfce.OnProcessOpened");
        return 0;
    }
    if (listViewNewIndex(L, w, key)) return 0;
    if (tier2NewIndex(L, w, key)) return 0;
    if (imageCalendarNewIndex(L, w, key)) return 0;
    if (memoryViewerNewIndex(L, w, key)) return 0;
    if (controlMemberNewIndex(L, w, key)) return 0;

    // control.Font = font (from createFont or another control): copies the
    // typeface, size, style and color.
    if (!strcmp(key, "Font") && luaL_testudata(L, 3, WIDGETFONT_MT)) {
        auto* font = checkWidgetFont(L, 3);
        if (font->widget && w) {
            w->setFont(font->widget->font());
            QPalette palette = w->palette();
            palette.setColor(QPalette::WindowText, font->widget->palette().color(QPalette::WindowText));
            palette.setColor(QPalette::Text, font->widget->palette().color(QPalette::WindowText));
            w->setPalette(palette);
        }
        return 0;
    }
    if (!strcmp(key, "Tag")) { w->setProperty("ceTag", static_cast<qlonglong>(luaL_checkinteger(L, 3))); return 0; }
    // ModalResult: on a button, clicking it closes its form with that result;
    // on a form, a result other than 0 closes it (as in CE's modal forms).
    if (!strcmp(key, "ModalResult")) {
        const int result = static_cast<int>(luaL_checkinteger(L, 3));
        w->setProperty("ceModalResult", result);
        if (auto* button = qobject_cast<QAbstractButton*>(w)) {
            if (!button->property("ceModalHooked").toBool()) {
                button->setProperty("ceModalHooked", true);
                QObject::connect(button, &QAbstractButton::clicked, button, [button]() {
                    const int r = button->property("ceModalResult").toInt();
                    if (r == 0) return;
                    QWidget* form = button->window();
                    form->setProperty("ceModalResult", r);
                    form->close();
                });
            }
        } else if (w->isWindow() && result != 0) {
            w->close();
        }
        return 0;
    }

    if (!strcmp(key, "Caption") || !strcmp(key, "Text")) {
        const char* val = luaL_checkstring(L, 3);
        if (auto* btn = qobject_cast<QPushButton*>(w)) btn->setText(val);
        else if (auto* lbl = qobject_cast<QLabel*>(w)) lbl->setText(val);
        else if (auto* ed = qobject_cast<QLineEdit*>(w)) ed->setText(val);
        else if (auto* memo = qobject_cast<QPlainTextEdit*>(w)) memo->setPlainText(val);
        else if (auto* gb = qobject_cast<QGroupBox*>(w)) gb->setTitle(val);
        else if (auto* list = qobject_cast<QListWidget*>(w)) {
            if (auto* item = list->currentItem()) item->setText(val);
        }
        else if (auto* b = qobject_cast<QAbstractButton*>(w)) b->setText(val);
        else w->setWindowTitle(val);
        autoSizeToText(w);
        return 0;
    }
    if (!strcmp(key, "AutoSize")) {
        w->setProperty("ceAutoSize", lua_toboolean(L, 3) != 0);
        autoSizeToText(w);
        return 0;
    }
    if (!strcmp(key, "Align")) {
        w->setProperty("ceAlign", ceAlignValue(L, 3));
        if (auto* parent = w->parentWidget(); placesByPosition(parent)) {
            CeAligner::ensure(parent);
            CeAligner::relayout(parent);
        }
        return 0;
    }
    // Parent: move the control into another form, panel or page (CE tables
    // make controls with no owner and set Parent afterwards).
    if (!strcmp(key, "Parent")) {
        QWidget* parent = lua_isnil(L, 3) ? nullptr : liveWidget(L, 3);
        if (parent == w) return luaL_error(L, "a control cannot be its own parent");
        for (QWidget* up = parent; up; up = up->parentWidget())
            if (up == w) return luaL_error(L, "a control cannot be put inside itself");
        const QRect geometry = w->geometry();
        w->setParent(parent);
        if (parent) {
            if (placesByPosition(parent)) { w->setGeometry(geometry); w->show(); }
            else parent->layout()->addWidget(w);
            if (w->property("ceAlign").toInt()) { CeAligner::ensure(parent); CeAligner::relayout(parent); }
        }
        return 0;
    }
    if (!strcmp(key, "Title")) {
        const char* val = luaL_checkstring(L, 3);
        if (auto* gb = qobject_cast<QGroupBox*>(w)) gb->setTitle(val);
        else w->setWindowTitle(val);
        return 0;
    }
    if (!strcmp(key, "Width") || !strcmp(key, "Height") || !strcmp(key, "ClientWidth") || !strcmp(key, "ClientHeight")) {
        const int v = (int)luaL_checkinteger(L, 3);
        if (key[0] == 'W' || key[6] == 'W') w->resize(v, w->height()); else w->resize(w->width(), v);
        if (w->property("ceAlign").toInt()) CeAligner::relayout(w->parentWidget());
        return 0;
    }
    if (!strcmp(key, "Top"))    { w->move(w->x(), (int)luaL_checkinteger(L, 3)); return 0; }
    if (!strcmp(key, "Left"))   { w->move((int)luaL_checkinteger(L, 3), w->y()); return 0; }
    if (!strcmp(key, "Hint"))   { w->setToolTip(luaL_checkstring(L, 3)); return 0; }
    // Name: what form.<Name> finds the control by, as in CE.
    if (!strcmp(key, "Name"))   { w->setObjectName(QString::fromUtf8(luaL_checkstring(L, 3))); return 0; }
    if (!strcmp(key, "Color"))  {
        const QColor color = parseLuaColor(L, 3);   // may raise: before the palette exists
        QPalette pal = w->palette();
        pal.setColor(QPalette::Window, color);
        pal.setColor(QPalette::Base,   color);
        w->setAutoFillBackground(true);
        w->setPalette(pal);
        return 0;
    }
    if (!strcmp(key, "Lines")) {
        if (auto* memo = qobject_cast<QPlainTextEdit*>(w)) {
            luaL_checktype(L, 3, LUA_TTABLE);
            // Join on the Lua side: a non-string element raises, and a Lua error
            // would longjmp past a QStringList's destructor.
            luaL_Buffer b;
            luaL_buffinit(L, &b);
            const lua_Integer n = (lua_Integer)lua_rawlen(L, 3);
            for (lua_Integer i = 1; i <= n; ++i) {
                if (i > 1) luaL_addchar(&b, '\n');
                lua_rawgeti(L, 3, i);
                if (lua_isnil(L, -1)) lua_pop(L, 1);
                else if (lua_type(L, -1) == LUA_TSTRING || lua_type(L, -1) == LUA_TNUMBER) {
                    lua_tostring(L, -1);
                    luaL_addvalue(&b);
                } else return luaL_error(L, "Lines[%d] is not a string", (int)i);
            }
            luaL_pushresult(&b);
            memo->setPlainText(QString::fromUtf8(lua_tostring(L, -1)));
            return 0;
        }
        return 0;
    }
    if (!strcmp(key, "Visible")) { w->setVisible(lua_toboolean(L, 3)); return 0; }
    if (!strcmp(key, "Enabled")) {
        if (lw->timer) {
            if (lua_toboolean(L, 3)) lw->timer->start();
            else lw->timer->stop();
        } else {
            w->setEnabled(lua_toboolean(L, 3));
        }
        return 0;
    }
    if (!strcmp(key, "Checked")) {
        if (auto* cb = qobject_cast<QCheckBox*>(w)) cb->setChecked(lua_toboolean(L, 3));
        return 0;
    }
    if (!strcmp(key, "Position") || !strcmp(key, "Min") || !strcmp(key, "Max")) {
        const int value = static_cast<int>(luaL_checkinteger(L, 3));
        const bool pos = !strcmp(key, "Position"), min = !strcmp(key, "Min");
        if (auto* sl = qobject_cast<QSlider*>(w)) { if (pos) sl->setValue(value); else if (min) sl->setMinimum(value); else sl->setMaximum(value); }
        else if (auto* pb = qobject_cast<QProgressBar*>(w)) { if (pos) pb->setValue(value); else if (min) pb->setMinimum(value); else pb->setMaximum(value); }
        return 0;
    }
    if (!strcmp(key, "Interval") && lw->timer) { lw->timer->setInterval(luaL_checkinteger(L, 3)); return 0; }

    // Event handlers
    if (!strcmp(key, "OnClick")) {
        clearCallback(w, clickCallbacks);
        if (lua_isnil(L, 3))
            return 0;
        luaL_checktype(L, 3, LUA_TFUNCTION);
        int ref = storeCallback(L, 3);
        CallbackBinding binding;
        binding.ref = ref;
        if (auto* btn = qobject_cast<QPushButton*>(w)) {
            binding.connection = QObject::connect(btn, &QPushButton::clicked, [ref, w]() {
                invokeLuaCallback(ref, w);
            });
            clickCallbacks[w] = binding;
            return 0;
        } else if (auto* cb = qobject_cast<QCheckBox*>(w)) {
            binding.connection = QObject::connect(cb, &QCheckBox::toggled, [ref, w]() {
                invokeLuaCallback(ref, w);
            });
            clickCallbacks[w] = binding;
            return 0;
        }
        unrefCallback(ref);
        return 0;
    }
    if (!strcmp(key, "OnChange")) {
        clearCallback(w, changeCallbacks);
        if (lua_isnil(L, 3))
            return 0;
        luaL_checktype(L, 3, LUA_TFUNCTION);
        int ref = storeCallback(L, 3);
        CallbackBinding binding;
        binding.ref = ref;
        if (auto* ed = qobject_cast<QLineEdit*>(w)) {
            binding.connection = QObject::connect(ed, &QLineEdit::textChanged, [ref, w]() {
                invokeLuaCallback(ref, w);
            });
            changeCallbacks[w] = binding;
            return 0;
        } else if (auto* cb = qobject_cast<QCheckBox*>(w)) {
            binding.connection = QObject::connect(cb, &QCheckBox::toggled, [ref, w]() {
                invokeLuaCallback(ref, w);
            });
            changeCallbacks[w] = binding;
            return 0;
        } else if (auto* sl = qobject_cast<QSlider*>(w)) {
            binding.connection = QObject::connect(sl, &QSlider::valueChanged, [ref, w]() {
                invokeLuaCallback(ref, w);
            });
            changeCallbacks[w] = binding;
            return 0;
        } else if (auto* list = qobject_cast<QListWidget*>(w)) {
            binding.connection = QObject::connect(list, &QListWidget::currentRowChanged, [ref, w]() {
                invokeLuaCallback(ref, w);
            });
            changeCallbacks[w] = binding;
            return 0;
        }
        unrefCallback(ref);
        return 0;
    }
    if (!strcmp(key, "OnClose")) {
        clearCallback(w, closeCallbacks);
        if (lua_isnil(L, 3))
            return 0;
        luaL_checktype(L, 3, LUA_TFUNCTION);
        int ref = storeCallback(L, 3);
        CallbackBinding binding;
        binding.ref = ref;
        binding.connection = QObject::connect(w, &QObject::destroyed, [ref, w]() {
            invokeLuaCallback(ref, nullptr);
            unrefCallback(ref);
            closeCallbacks.erase(w);
        });
        closeCallbacks[w] = binding;
        return 0;
    }
    if (!strcmp(key, "OnTimer") && lw->timer) {
        QTimer* tmr = lw->timer.data();
        clearCallback(tmr, timerCallbacks);
        if (lua_isnil(L, 3))
            return 0;
        luaL_checktype(L, 3, LUA_TFUNCTION);
        int ref = storeCallback(L, 3);
        CallbackBinding binding;
        binding.ref = ref;
        binding.connection = QObject::connect(tmr, &QTimer::timeout, [ref, w, timer = tmr]() {
            invokeLuaCallback(ref, w, timer);
        });
        timerCallbacks[tmr] = binding;
        return 0;
    }

    return 0;
}

// ── Widget creation functions ──

static QWidget* getParentWidget(lua_State* L, int idx) {
    if (lua_isuserdata(L, idx)) {
        auto* ref = (LuaWidgetRef*)luaL_testudata(L, idx, WIDGET_MT);
        if (ref) return checkWidget(L, idx)->widget;
    }
    return nullptr;
}

static int l_createForm(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* w = new QWidget(parent);
    w->setWindowTitle("Form");
    w->resize(400, 300);
    w->setAttribute(Qt::WA_DeleteOnClose);
    w->setProperty("ceForm", true);
    markAbsolute(w);   // controls by position, as in CE
    trackDestroyed(w);
    pushWidget(L, w);
    return 1;
}

static int l_createButton(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* btn = new QPushButton("Button", parent);
    placeControl(parent, btn, QSize(75, 25));
    trackDestroyed(btn);
    pushWidget(L, btn);
    return 1;
}

static int l_createLabel(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* lbl = new QLabel("Label", parent);
    lbl->setProperty("ceAutoSize", true);
    placeControl(parent, lbl, QSize());
    trackDestroyed(lbl);
    pushWidget(L, lbl);
    return 1;
}

static int l_createEdit(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* ed = new QLineEdit(parent);
    placeControl(parent, ed, QSize(80, 23));
    trackDestroyed(ed);
    pushWidget(L, ed);
    return 1;
}

static int l_createCheckBox(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* cb = new QCheckBox("CheckBox", parent);
    cb->setProperty("ceAutoSize", true);
    placeControl(parent, cb, QSize());
    trackDestroyed(cb);
    pushWidget(L, cb);
    return 1;
}

// createTrackBar(owner) / createProgressBar(owner) / createToggleBox(owner):
// CE's TTrackBar, TProgressBar and TToggleBox (a two-state control).
static int l_createTrackBar(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* slider = new QSlider(Qt::Horizontal, parent);
    slider->setRange(0, 10);
    placeControl(parent, slider, QSize(100, 25));
    trackDestroyed(slider);
    pushWidget(L, slider);
    return 1;
}

static int l_createProgressBar(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* bar = new QProgressBar(parent);
    bar->setRange(0, 100);
    bar->setValue(0);
    placeControl(parent, bar, QSize(100, 20));
    trackDestroyed(bar);
    pushWidget(L, bar);
    return 1;
}

static int l_createToggleBox(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* box = new QCheckBox("ToggleBox", parent);
    placeControl(parent, box, QSize(90, 25));
    trackDestroyed(box);
    pushWidget(L, box);
    return 1;
}

// createPageControl(owner): CE's TPageControl; addTab() adds a page whose
// Caption is its tab text (ActivePageIndex, ActivePage, PageCount, OnChange).
static int l_createPageControl(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* tabs = new QTabWidget(parent);
    placeControl(parent, tabs, QSize(200, 200));
    trackDestroyed(tabs);
    pushWidget(L, tabs);
    return 1;
}

// createRadioGroup(owner): CE's TRadioGroup (Items, ItemIndex, OnClick).
static int l_createRadioGroup(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* radio = new LuaRadioGroup(parent);
    placeControl(parent, radio, QSize(185, 105));
    trackDestroyed(radio);
    pushWidget(L, radio);
    return 1;
}

static QTreeWidget* newTreeView(QWidget* parent) {
    auto* tree = new QTreeWidget(parent);
    tree->setHeaderHidden(true);
    tree->setColumnCount(1);
    return tree;
}
// createTreeView(owner): CE's TTreeView (Items.add/addChild, Selected,
// OnSelectionChanged, OnDblClick; nodes with Text, Data, Expanded, Count...).
static int l_createTreeView(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* tree = newTreeView(parent);
    placeControl(parent, tree, QSize(121, 97));
    trackDestroyed(tree);
    pushWidget(L, tree);
    return 1;
}

// createSplitter(owner): CE's TSplitter, a bar between controls placed side
// by side (or one above the other when the bar is wider than tall).
// Dragging it moves the bar and resizes the controls that touch it: the
// one before grows or shrinks, the one after moves and keeps its far edge.
class LuaSplitterBar : public QFrame {
public:
    explicit LuaSplitterBar(QWidget* parent) : QFrame(parent) {
        setFrameShape(QFrame::VLine);
        setCursor(Qt::SplitHCursor);
    }
    bool vertical() const { return width() > height(); }   // a horizontal bar: drag up and down
protected:
    void resizeEvent(QResizeEvent* e) override {
        QFrame::resizeEvent(e);
        setFrameShape(vertical() ? QFrame::HLine : QFrame::VLine);
        setCursor(vertical() ? Qt::SplitVCursor : Qt::SplitHCursor);
    }
    void mousePressEvent(QMouseEvent* e) override {
        if (e->button() == Qt::LeftButton) last_ = e->globalPosition().toPoint();
    }
    void mouseMoveEvent(QMouseEvent* e) override {
        if (!(e->buttons() & Qt::LeftButton) || !parentWidget()) return;
        const QPoint now = e->globalPosition().toPoint();
        int delta = vertical() ? now.y() - last_.y() : now.x() - last_.x();
        if (!delta) return;
        const QRect bar = geometry();
        const int kMin = 8;
        QWidget* before = nullptr;
        QWidget* after = nullptr;
        for (auto* w : parentWidget()->findChildren<QWidget*>(QString(), Qt::FindDirectChildrenOnly)) {
            if (w == this || !w->isVisible()) continue;
            const QRect g = w->geometry();
            if (!vertical()) {
                if (g.bottom() < bar.top() || g.top() > bar.bottom()) continue;
                if (std::abs(g.right() + 1 - bar.left()) <= 3) before = w;
                else if (std::abs(g.left() - bar.right() - 1) <= 3) after = w;
            } else {
                if (g.right() < bar.left() || g.left() > bar.right()) continue;
                if (std::abs(g.bottom() + 1 - bar.top()) <= 3) before = w;
                else if (std::abs(g.top() - bar.bottom() - 1) <= 3) after = w;
            }
        }
        // Keep both neighbours at least kMin wide (or tall).
        if (before) delta = std::max(delta, kMin - (vertical() ? before->height() : before->width()));
        if (after) delta = std::min(delta, (vertical() ? after->height() : after->width()) - kMin);
        if (!delta) return;
        if (!vertical()) {
            if (before) before->resize(before->width() + delta, before->height());
            if (after) after->setGeometry(after->x() + delta, after->y(), after->width() - delta, after->height());
            move(x() + delta, y());
            last_.rx() += delta;
        } else {
            if (before) before->resize(before->width(), before->height() + delta);
            if (after) after->setGeometry(after->x(), after->y() + delta, after->width(), after->height() - delta);
            move(x(), y() + delta);
            last_.ry() += delta;
        }
    }
private:
    QPoint last_;
};
static QFrame* newSplitter(QWidget* parent) {
    auto* bar = new LuaSplitterBar(parent);
    bar->resize(5, parent ? parent->height() : 100);
    return bar;
}
static int l_createSplitter(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* bar = newSplitter(parent);
    placeControl(parent, bar, bar->size());
    trackDestroyed(bar);
    pushWidget(L, bar);
    return 1;
}

static int l_createListView(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* list = makeListView(parent);
    placeControl(parent, list, QSize(121, 97));
    trackDestroyed(list);
    pushWidget(L, list);
    return 1;
}

// createImage(owner): CE's TImage, showing its Picture.
static int l_createImage(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* image = new ce::LuaImageWidget(parent);
    placeControl(parent, image, QSize(90, 90));
    trackDestroyed(image);
    pushWidget(L, image);
    return 1;
}

// createCalendar(owner): Date (yyyy-mm-dd) and DateTime (days since 1899-12-30).
static int l_createCalendar(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* calendar = new QCalendarWidget(parent);
    calendar->setMinimumDate(QDate(1752, 9, 14));
    calendar->setMaximumDate(QDate(9999, 12, 31));
    placeControl(parent, calendar, QSize(220, 160));
    trackDestroyed(calendar);
    pushWidget(L, calendar);
    return 1;
}

// createSynEdit(owner, mode OPTIONAL): a code editor with line numbers, the
// same as a Memo to scripts (Lines, Text). mode 0 Lua, 1 Auto Assembler, 2 C
// is kept in Mode; the text is not colored yet.
static int l_createSynEdit(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    const int mode = static_cast<int>(luaL_optinteger(L, 2, 0));
    auto* editor = new ce::gui::CodeEditor(parent);
    editor->setProperty("ceSynEdit", mode);
    editor->setProperty("monospace", true);
    placeControl(parent, editor, QSize(200, 150));
    trackDestroyed(editor);
    pushWidget(L, editor);
    return 1;
}

// createMarkDownViewer(owner): Lines (a Strings object) shown as Markdown;
// links open in the desktop's browser only when clicked.
static int l_createMarkDownViewer(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* viewer = new QTextBrowser(parent);
    viewer->setOpenExternalLinks(true);
    viewer->setReadOnly(true);
    placeControl(parent, viewer, QSize(300, 200));
    trackDestroyed(viewer);
    pushWidget(L, viewer);
    return 1;
}

static int l_createMemo(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* memo = new QPlainTextEdit(parent);
    placeControl(parent, memo, QSize(150, 90));
    trackDestroyed(memo);
    pushWidget(L, memo);
    return 1;
}

static int l_createPanel(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* panel = new QFrame(parent);
    panel->setFrameShape(QFrame::StyledPanel);
    panel->setProperty("cePanel", true);
    markAbsolute(panel);
    placeControl(parent, panel, QSize(170, 50));
    trackDestroyed(panel);
    pushWidget(L, panel);
    return 1;
}

static int l_createGroupBox(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* gb = new QGroupBox(parent);
    gb->setTitle("Group");
    markAbsolute(gb);
    placeControl(parent, gb, QSize(185, 105));
    trackDestroyed(gb);
    pushWidget(L, gb);
    return 1;
}

static int l_getMainForm(lua_State* L) {
    if (!guiMainForm) { lua_pushnil(L); return 1; }
    pushWidget(L, guiMainForm.data());
    return 1;
}

// A "Scripts" menu on the main form, created lazily, that Lua (typically an autorun
// script) populates with tools.
static QPointer<QMenu> guiScriptsMenu;

// addMainMenuItem(caption, onclick) -> boolean. Adds an item to the main window's
// "Scripts" menu that calls the Lua function `onclick` when clicked. Lets an autorun /
// extension script surface a tool in the UI. Returns false if there is no main form.
static int l_addMainMenuItem(lua_State* L) {
    const char* caption = luaL_checkstring(L, 1);
    luaL_checktype(L, 2, LUA_TFUNCTION);
    if (!guiMainForm) { lua_pushboolean(L, false); return 1; }
    if (!guiScriptsMenu)
        guiScriptsMenu = guiMainForm->menuBar()->addMenu(QStringLiteral("Scripts"));
    int ref = storeCallback(L, 2);   // the menu item lives for the session; ref persists
    QAction* act = guiScriptsMenu->addAction(QString::fromUtf8(caption));
    QObject::connect(act, &QAction::triggered, act, [ref]() { invokeLuaCallback(ref, nullptr); });
    lua_pushboolean(L, true);
    return 1;
}

// ── Canvas — drawing surface backed by CanvasWidget (QImage) ──

static const char* CANVAS_MT = "CECanvas";

struct LuaCanvas {
    QPointer<ce::gui::CanvasWidget> widget;
};
struct LuaCanvasRef { LuaCanvas* data; };

static LuaCanvas* checkCanvas(lua_State* L, int idx) {
    auto* ref = (LuaCanvasRef*)luaL_checkudata(L, idx, CANVAS_MT);
    if (!ref->data) luaL_error(L, "canvas userdata has been collected");
    return ref->data;
}

// Fetch the live CanvasWidget*, raising a Lua error if it was destroyed.
static ce::gui::CanvasWidget* liveCanvas(lua_State* L, int idx) {
    auto* c = checkCanvas(L, idx);
    if (!c->widget) {
        luaL_error(L, "canvas has been destroyed");
        return nullptr; // unreachable; luaL_error does a longjmp
    }
    return c->widget.data();
}

static int canvas_gc(lua_State* L) {
    auto* ref = (LuaCanvasRef*)luaL_checkudata(L, 1, CANVAS_MT);
    delete ref->data;
    ref->data = nullptr;
    return 0;
}

static QColor parseCanvasColor(lua_State* L, int idx) {
    if (lua_type(L, idx) == LUA_TNUMBER) {
        unsigned int v = (unsigned int)lua_tointeger(L, idx);
        if (QColor system; systemColor(v, system)) return system;
        // CE TColor: 0x00BBGGRR. Match the rest of our bindings.
        return QColor(v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF);
    }
    return QColor(QString::fromUtf8(luaL_checkstring(L, idx)));
}

static int l_canvas_setPenColor(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    cw->setPenColor(parseCanvasColor(L, 2));
    return 0;
}
static int l_canvas_setPenWidth(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    cw->setPenWidth((int)luaL_checkinteger(L, 2));
    return 0;
}
static int l_canvas_setBrushColor(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    cw->setBrushColor(parseCanvasColor(L, 2));
    return 0;
}
static int l_canvas_setFontSize(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    cw->setFontPointSize((int)luaL_checkinteger(L, 2));
    return 0;
}
static int l_canvas_setFontFamily(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    cw->setFontFamily(QString::fromUtf8(luaL_checkstring(L, 2)));
    return 0;
}
static int l_canvas_line(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    cw->drawLine((int)luaL_checkinteger(L, 2),
                        (int)luaL_checkinteger(L, 3),
                        (int)luaL_checkinteger(L, 4),
                        (int)luaL_checkinteger(L, 5));
    return 0;
}
static int l_canvas_rect(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    cw->drawRect((int)luaL_checkinteger(L, 2),
                        (int)luaL_checkinteger(L, 3),
                        (int)luaL_checkinteger(L, 4),
                        (int)luaL_checkinteger(L, 5));
    return 0;
}
static int l_canvas_fillRect(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    cw->fillRect((int)luaL_checkinteger(L, 2),
                        (int)luaL_checkinteger(L, 3),
                        (int)luaL_checkinteger(L, 4),
                        (int)luaL_checkinteger(L, 5));
    return 0;
}
static int l_canvas_text(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    cw->drawText((int)luaL_checkinteger(L, 2),
                        (int)luaL_checkinteger(L, 3),
                        QString::fromUtf8(luaL_checkstring(L, 4)));
    return 0;
}
static int l_canvas_pixel(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    cw->drawPixel((int)luaL_checkinteger(L, 2),
                         (int)luaL_checkinteger(L, 3),
                         parseCanvasColor(L, 4));
    return 0;
}
static int l_canvas_ellipse(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    cw->drawEllipse((int)luaL_checkinteger(L, 2),
                           (int)luaL_checkinteger(L, 3),
                           (int)luaL_checkinteger(L, 4),
                           (int)luaL_checkinteger(L, 5));
    return 0;
}
static int l_canvas_clear(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    cw->clear();
    return 0;
}

#include "scripting/lua_gui_canvas.inc"

// canvas.method(...) as well as canvas:method(...), as CE binds methods.
static int canvas_bound(lua_State* L) {
    if (lua_gettop(L) == 0 || !lua_rawequal(L, 1, lua_upvalueindex(1))) {
        lua_pushvalue(L, lua_upvalueindex(1));
        lua_insert(L, 1);
    }
    lua_pushvalue(L, lua_upvalueindex(2));
    lua_insert(L, 1);
    lua_call(L, lua_gettop(L) - 1, LUA_MULTRET);
    return lua_gettop(L);
}

static int l_canvas__index(lua_State* L) {
    checkCanvas(L, 1);
    luaL_getmetatable(L, CANVAS_MT);
    lua_pushvalue(L, 2);
    lua_rawget(L, -2);
    if (lua_iscfunction(L, -1) && lua_type(L, 2) == LUA_TSTRING && strncmp(lua_tostring(L, 2), "__", 2)) {
        lua_pushvalue(L, 1);
        lua_insert(L, -2);
        lua_pushcclosure(L, canvas_bound, 2);
        return 1;
    }
    if (!lua_isnil(L, -1) || lua_type(L, 2) != LUA_TSTRING) return 1;
    lua_pop(L, 2);
    if (int pushed = canvasPropertyIndex(L, liveCanvas(L, 1), lua_tostring(L, 2)); pushed >= 0) return pushed;
    lua_pushnil(L);
    return 1;
}

static int l_createCanvas(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* canvas = new ce::gui::CanvasWidget(parent);
    if (parent) {
        canvas->setGeometry(0, 0, parent->width(), parent->height());
        if (parent->layout()) parent->layout()->addWidget(canvas);
        canvas->show();
        canvas->raise();
    }
    trackDestroyed(canvas);
    auto* ref = (LuaCanvasRef*)lua_newuserdata(L, sizeof(LuaCanvasRef));
    ref->data = nullptr;
    luaL_setmetatable(L, CANVAS_MT);
    ref->data = new LuaCanvas{canvas};
    return 1;
}

static void pushCanvasFor(lua_State* L, ce::gui::CanvasWidget* canvas) {
    auto* ref = (LuaCanvasRef*)lua_newuserdata(L, sizeof(LuaCanvasRef));
    ref->data = nullptr;
    luaL_setmetatable(L, CANVAS_MT);
    ref->data = new LuaCanvas{canvas};
}

void pushLuaCanvas(lua_State* L, gui::CanvasWidget* canvas) { pushCanvasFor(L, canvas); }

static QObject* paintBoxFilter() {
    struct Filter : QObject {
        bool eventFilter(QObject* target, QEvent* event) override {
            auto* w = qobject_cast<QWidget*>(target);
            if (!w) return false;
            if (event->type() == QEvent::Show || event->type() == QEvent::Resize) w->setProperty("cePaintDirty", true);
            if (event->type() == QEvent::Paint && w->property("cePaintDirty").toBool() && w->property("ceOnPaintRef").isValid()) {
                w->setProperty("cePaintDirty", false);
                invokeLuaCallback(w->property("ceOnPaintRef").toInt(), w);
            }
            return false;
        }
    };
    static Filter* filter = new Filter;
    return filter;
}

// createPaintBox(owner): a control to draw on: Canvas (the same methods as
// createCanvas's), OnPaint(sender) when it needs painting, Repaint.
static int l_createPaintBox(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* box = new ce::gui::CanvasWidget(parent);
    box->setProperty("cePaintBox", true);
    box->installEventFilter(paintBoxFilter());
    placeControl(parent, box, QSize(105, 105));
    trackDestroyed(box);
    pushWidget(L, box);
    return 1;
}

// createColorBox(owner): the standard colors with swatches; Selected (a
// TColor), Items, ItemIndex and OnChange as a ComboBox's.
static int l_createColorBox(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    auto* box = new LuaColorBox(parent);
    placeControl(parent, box, QSize(100, 24));
    trackDestroyed(box);
    pushWidget(L, box);
    return 1;
}

static int l_createTimer(lua_State* L) {
    auto* parent = getParentWidget(L, 1);
    int enabledIndex = 1;
    if (lua_isuserdata(L, 1) || lua_isnil(L, 1))
        enabledIndex = 2;
    // CE defaults a created timer to enabled=true; only an explicit false disables
    // it. (Previously defaulted to false, so createTimer() never ticked.)
    bool enabled = lua_isnoneornil(L, enabledIndex) ? true : lua_toboolean(L, enabledIndex);

    auto* timer = new QTimer(parent);
    timer->setInterval(1000);
    // Timer doesn't have a visual widget, but we wrap it as one for property access
    auto* dummy = new QWidget(parent); // Hidden
    dummy->hide();
    trackDestroyed(dummy);
    trackDestroyed(timer);
    if (enabled)
        timer->start();
    pushWidget(L, dummy, timer);
    return 1;
}

// getFreezeTimer() and getUpdateTimer(): the main window's timers that write
// frozen values and refresh the shown values, as timer objects (Interval,
// Enabled, OnTimer).
static int pushMainTimer(lua_State* L, const char* name) {
    QTimer* timer = guiMainForm ? guiMainForm->findChild<QTimer*>(QString::fromUtf8(name)) : nullptr;
    if (!timer) { lua_pushnil(L); return 1; }
    auto* dummy = timer->property("ceLuaHolder").value<QWidget*>();
    if (!dummy) {
        dummy = new QWidget(guiMainForm.data());
        dummy->hide();
        timer->setProperty("ceLuaHolder", QVariant::fromValue(dummy));
        timer->setProperty("ceMainTimer", true);
    }
    pushWidget(L, dummy, timer);
    return 1;
}
static int l_getFreezeTimer(lua_State* L) { return pushMainTimer(L, "ceFreezeTimer"); }
static int l_getUpdateTimer(lua_State* L) { return pushMainTimer(L, "ceUpdateTimer"); }

static int l_getProperty(lua_State* L) {
    return widget_index(L);
}

static int l_setProperty(lua_State* L) {
    return widget_newindex(L);
}

// ── Registration ──

void shutdownLuaGuiBindings() {
    // Null the state FIRST so any Qt callback firing during teardown early-outs
    // in invokeLuaCallback (which checks guiLuaState) instead of touching the
    // about-to-be-freed lua_State; then drop the binding maps. The registry refs
    // they hold are released by the imminent lua_close, so no explicit unref here.
    guiLuaState = nullptr;
    // Widgets made by scripts can outlive the state; cut their connections so a
    // later state never sees registry refs that belonged to this one.
    for (auto* callbacks : {&clickCallbacks, &changeCallbacks, &closeCallbacks, &timerCallbacks}) {
        for (auto& [object, binding] : *callbacks) QObject::disconnect(binding.connection);
        callbacks->clear();
    }
}

// Controls written in Lua over the ones above.
//
// createDiagram(owner): CE's Diagram, blocks joined by lines, drawn on a
// PaintBox. Blocks (createBlock) have Caption, X, Y, Width, Height,
// BackgroundColor, Strings and Data; links (addConnection) join two blocks
// or two {Block, Side, Position} sides. saveToFile and loadFromFile keep the
// blocks and links as Lua text. The user cannot drag blocks yet.
//
// createVirtualStringTree(owner): CE's VirtualStringTree over a TreeView:
// addChild(parent) makes a node whose text comes from OnGetText(sender,
// index, column, node, texttype), OnInitNode is called for a new node,
// RootNodeCount adds that many root nodes, and NodeParent, Expanded,
// Selected, HasChildren, NodeChildCount and NodeIndex answer per node.
static const char* kGuiLuaPrelude = R"lua(
local function proxy(control, own)
  return setmetatable(own, {
    __index = function(_, k)
      local v = control[k]
      if type(v) == "function" then return function(self, ...) return v(control, ...) end end
      return v
    end,
    __newindex = function(t, k, v)
      if rawget(t, "__fields") and t.__fields[k] ~= nil then t.__fields[k] = v return end
      local ok = pcall(function() control[k] = v end)
      if not ok then rawset(t, k, v) end
    end})
end

function createDiagram(owner)
  local box = createPaintBox(owner)
  local blocks, links = {}, {}
  local d = {__control = box}
  d.__fields = {LineThickness = 1, LineColor = 0x000000, PlotPointColor = 0x0000FF, BlockBackground = 0xFFFFFF,
                BackgroundColor = 0xFFFFFF, ArrowStyles = "[asDestination]", DrawPlotPoints = false, ScrollX = 0,
                ScrollY = 0, Zoom = 1, AllowUserToCreatePlotPoints = true, AllowUserToMovePlotPoints = true,
                AllowUserToResizeBlocks = true, AllowUserToMoveBlocks = true, AllowUserToChangeAttachPoints = true}
  local function side(block, which)
    local x, y, w, h = block.X, block.Y, block.Width, block.Height
    if which == 0 then return x + w // 2, y elseif which == 1 then return x, y + h // 2
    elseif which == 2 then return x + w, y + h // 2 elseif which == 3 then return x + w // 2, y + h
    elseif which == 4 then return x, y elseif which == 5 then return x + w, y
    elseif which == 6 then return x, y + h else return x + w, y + h end
  end
  local function paint(sender)
    local f = d.__fields
    local c = box.Canvas
    local z = f.Zoom or 1
    local function px(v, scroll) return math.floor((v - scroll) * z) end
    c.Brush.Color = f.BackgroundColor
    c.fillRect(0, 0, box.Width, box.Height)
    c.Pen.Color = f.LineColor
    c.Pen.Width = f.LineThickness
    for _, l in ipairs(links) do
      if l.Visible ~= false and l.Source.Block.Visible ~= false and l.Destination.Block.Visible ~= false then
        local x1, y1 = side(l.Source.Block, l.Source.Side)
        local x2, y2 = side(l.Destination.Block, l.Destination.Side)
        c.Pen.Color = l.LineColor or f.LineColor
        c.line(px(x1, f.ScrollX), px(y1, f.ScrollY), px(x2, f.ScrollX), px(y2, f.ScrollY))
      end
    end
    for _, b in ipairs(blocks) do
      if b.Visible ~= false then
        c.Brush.Color = b.BackgroundColor or f.BlockBackground
        c.Pen.Color = f.LineColor
        c.rectangle(px(b.X, f.ScrollX), px(b.Y, f.ScrollY), px(b.X + b.Width, f.ScrollX), px(b.Y + b.Height, f.ScrollY))
        local y = px(b.Y, f.ScrollY) + 2
        c.textOut(px(b.X, f.ScrollX) + 4, y, b.Caption or "")
        for _, line in ipairs(b.Strings or {}) do y = y + 14 c.textOut(px(b.X, f.ScrollX) + 4, y, line) end
      end
    end
  end
  box.OnPaint = paint
  -- A method callable as o.f(...) and o:f(...).
  local function method(o, fn)
    return function(first, ...)
      if first == o then return fn(...) end
      return fn(first, ...)
    end
  end
  local function segmentsCross(ax, ay, bx, by, cx, cy, dx, dy)
    local function orient(px, py, qx, qy, rx, ry) local v = (qx - px) * (ry - py) - (qy - py) * (rx - px) return v > 0 and 1 or v < 0 and -1 or 0 end
    local o1, o2 = orient(ax, ay, bx, by, cx, cy), orient(ax, ay, bx, by, dx, dy)
    local o3, o4 = orient(cx, cy, dx, dy, ax, ay), orient(cx, cy, dx, dy, bx, by)
    return o1 ~= o2 and o3 ~= o4
  end
  d.createBlock = function()
    local b = {Caption = "", X = 10 + 20 * #blocks, Y = 10 + 20 * #blocks, Width = 120, Height = 60, Visible = true, Strings = {}, Data = nil,
               AutoSide = false, AutoSideDistance = 1, AutoSize = false, DragBody = true, Name = "", ShowHeader = true, Tag = 0,
               TextColor = 0x000000}
    -- BackgroundColor follows the diagram's BlockBackground until set; Owner is the diagram.
    setmetatable(b, {__index = function(_, k)
      if k == "BackgroundColor" then return d.__fields.BlockBackground end
      if k == "Owner" then return d end
    end})
    b.getLinks = method(b, function()
      local own = {}
      for _, l in ipairs(links) do if l.Source.Block == b or l.Destination.Block == b then own[#own + 1] = l end end
      return own
    end)
    b.overlapsWith = method(b, function(other)
      return b.X < other.X + other.Width and other.X < b.X + b.Width and b.Y < other.Y + other.Height and other.Y < b.Y + b.Height
    end)
    b.intersectsWithLine = method(b, function(x1, y1, x2, y2)
      local l, t, r, bo = b.X, b.Y, b.X + b.Width, b.Y + b.Height
      local function inside(x, y) return x >= l and x <= r and y >= t and y <= bo end
      if inside(x1, y1) or inside(x2, y2) then return true end
      return segmentsCross(x1, y1, x2, y2, l, t, r, t) or segmentsCross(x1, y1, x2, y2, r, t, r, bo) or
             segmentsCross(x1, y1, x2, y2, l, bo, r, bo) or segmentsCross(x1, y1, x2, y2, l, t, l, bo)
    end)
    b.destroy = function()
      for i, o in ipairs(blocks) do if o == b then table.remove(blocks, i) break end end
      for i = #links, 1, -1 do if links[i].Source.Block == b or links[i].Destination.Block == b then table.remove(links, i) end end
      box.repaint()
    end
    table.insert(blocks, b)
    box.repaint()
    return b
  end
  d.addConnection = function(_, source, destination)
    if destination == nil then source, destination = _, source end
    local function described(x, default)
      if type(x) == "table" and x.Block then return {Block = x.Block, Side = x.Side or default, Position = x.Position or 0} end
      return {Block = x, Side = default, Position = 0}
    end
    local l = {Source = described(source, 2), Destination = described(destination, 1), Visible = true,
               ArrowStyles = "[asDestination]", Linethickness = 1, Name = "", Tag = 0, Points = {}}
    -- CE's names for the two ends, and the bend points the line passes.
    setmetatable(l, {__index = function(_, k)
      if k == "OriginBlock" then return l.Source.Block elseif k == "DestinationBlock" then return l.Destination.Block
      elseif k == "OriginDescriptor" then return l.Source elseif k == "DestinationDescriptor" then return l.Destination
      elseif k == "PointCount" then return #l.Points elseif k == "LineColor" then return d.__fields.LineColor end
    end})
    l.addPoint = method(l, function(x, y, index)
      local point = {x = x, y = y, X = x, Y = y}
      if index and index >= 0 and index <= #l.Points then table.insert(l.Points, index + 1, point) else table.insert(l.Points, point) end
      box.repaint()
      return #l.Points - 1
    end)
    l.getPointIndexAt = method(l, function(x, y)
      for i, p in ipairs(l.Points) do if math.abs(p.x - x) <= 3 and math.abs(p.y - y) <= 3 then return i - 1 end end
      return -1
    end)
    l.removeAllPoints = method(l, function() l.Points = {} box.repaint() end)
    l.reset = method(l, function() l.Points = {} box.repaint() end)
    l.hasLinkToBlock = method(l, function(block) return l.Source.Block == block or l.Destination.Block == block end)
    l.updateSide = method(l, function() box.repaint() end)   -- the sides are kept as given; nothing to recompute
    l.destroy = function() for i, o in ipairs(links) do if o == l then table.remove(links, i) break end end box.repaint() end
    table.insert(links, l)
    box.repaint()
    return l
  end
  local function diagramText()
    local out = {"return {blocks = {"}
    local index = {}
    for i, b in ipairs(blocks) do
      index[b] = i
      local strings = {}
      for j, s in ipairs(b.Strings or {}) do strings[j] = string.format("%q", s) end
      out[#out + 1] = string.format("{Caption = %q, X = %d, Y = %d, Width = %d, Height = %d, Strings = {%s}},",
                                    b.Caption or "", b.X, b.Y, b.Width, b.Height, table.concat(strings, ", "))
    end
    out[#out + 1] = "}, links = {"
    for _, l in ipairs(links) do
      out[#out + 1] = string.format("{%d, %d, %d, %d},", index[l.Source.Block], l.Source.Side, index[l.Destination.Block], l.Destination.Side)
    end
    out[#out + 1] = "}}"
    return table.concat(out, "\n")
  end
  d.saveToFile = function(_, path)
    if path == nil then path = _ end
    -- A table's Lua may not write files unless the user allows it: then false and why.
    local opened, f = pcall(io.open, path, "w")
    if not opened or not f then return false, opened and "cannot write " .. tostring(path) or f end
    f:write(diagramText()) f:close()
    return true
  end
  -- saveToStream(stream) and loadFromStream(stream): the same text, written
  -- at the stream's position and read from there to its end.
  d.saveToStream = function(_, stream)
    if stream == nil then stream = _ end
    stream.writeString(diagramText())
    return true
  end
  local loadText
  d.loadFromStream = function(_, stream)
    if stream == nil then stream = _ end
    local left = (stream.Size or 0) - (stream.Position or 0)
    if left <= 0 or left > 16 * 1024 * 1024 then return false end
    return loadText(stream.readString(left))
  end
  d.loadFromFile = function(_, path)
    if path == nil then path = _ end
    local opened, f = pcall(io.open, path, "r")
    if not opened or not f then return false, opened and "cannot read " .. tostring(path) or f end
    local text = f:read("a") f:close()
    return loadText(text)
  end
  loadText = function(text)
    local chunk = load(text, "=diagram", "t", {})
    if not chunk then return false end
    local ok, state = pcall(chunk)
    if not ok or type(state) ~= "table" then return false end
    blocks, links = {}, {}
    for _, s in ipairs(state.blocks or {}) do
      local b = d.createBlock()
      b.Caption, b.X, b.Y, b.Width, b.Height, b.Strings = s.Caption, s.X, s.Y, s.Width, s.Height, s.Strings or {}
    end
    for _, s in ipairs(state.links or {}) do
      if blocks[s[1]] and blocks[s[3]] then d.addConnection({Block = blocks[s[1]], Side = s[2]}, {Block = blocks[s[3]], Side = s[4]}) end
    end
    box.repaint()
    return true
  end
  -- getObjectAt({x, y}) (or x, y): the topmost block there, in the
  -- diagram's own units, or nil.
  d.getObjectAt = function(...)
    local args = {...}
    if args[1] == d then table.remove(args, 1) end
    local x, y = args[1], args[2]
    if type(x) == "table" then x, y = x.x or x.X or x[1], x.y or x.Y or x[2] end
    if type(x) ~= "number" or type(y) ~= "number" then return nil end
    for i = #blocks, 1, -1 do
      local b = blocks[i]
      if b.Visible ~= false and x >= b.X and x < b.X + b.Width and y >= b.Y and y < b.Y + b.Height then return b end
    end
    return nil
  end
  d.saveAsImage = function() return false, "not available in Wolf CE" end
  local diagram = proxy(box, d)
  getmetatable(diagram).__index = function(_, k)
    if d.__fields[k] ~= nil then return d.__fields[k] end
    if k == "BlockCount" then return #blocks end
    if k == "LinkCount" then return #links end
    if k == "Block" then return setmetatable({}, {__index = function(_, i) return blocks[i + 1] end}) end
    if k == "Link" then return setmetatable({}, {__index = function(_, i) return links[i + 1] end}) end
    local v = box[k]
    if type(v) == "function" then return function(self, ...) return v(box, ...) end end
    return v
  end
  return diagram
end

function createVirtualStringTree(owner)
  local tree = createTreeView(owner)
  local v = {__control = tree}
  v.__fields = {NodeDataSize = 8, OnExpanding = false, OnGetText = false, OnPaintText = false, OnDrawText = false,
                OnFreeNode = false, OnInitNode = false, TreeOptions = {}, FullRowSelect = true}
  local function textOf(node)
    local get = v.__fields.OnGetText
    if not get then return "" end
    local ok, text = pcall(get, v.__self, node.Index, 0, node, 0)
    return ok and tostring(text or "") or ""
  end
  local function refresh(node)
    node.Text = textOf(node)
    for i = 0, node.Count - 1 do refresh(node.Items[i]) end
  end
  v.addChild = function(_, parent)
    if parent == nil and _ ~= v.__self then parent = _ end
    local node = parent and tree.Items.addChild(parent, "") or tree.Items.add("")
    local init = v.__fields.OnInitNode
    if init then pcall(init, v.__self, parent, node, "") end
    node.Text = textOf(node)
    return node
  end
  v.clear = function()
    local free = v.__fields.OnFreeNode
    if free then for i = 0, tree.Items.Count - 1 do pcall(free, v.__self, tree.Items[i]) end end
    tree.Items.clear()
  end
  v.beginUpdate = function() end
  v.endUpdate = function() for i = 0, tree.Items.Count - 1 do local n = tree.Items[i] if n.Level == 0 then refresh(n) end end end
  v.getRootNode = function() return nil end
  v.addToSelection = function(_, node) if node == nil then node = _ end tree.Selected = node end
  v.removeFromSelection = function(_, node) if node == nil then node = _ end if tree.Selected == node then tree.Selected = nil end end
  v.nodeSelected = function(_, node) if node == nil then node = _ end return tree.Selected == node end
  v.saveToFile = function() return false, "not available in Wolf CE" end
  v.loadFromFile = function() return false, "not available in Wolf CE" end
  -- A method called as v.f(node) or v:f(node).
  local function method(fn)
    return function(first, ...)
      if first == v or (v.__self and first == v.__self) then return fn(...) end
      return fn(first, ...)
    end
  end
  local function roots()
    local out = {}
    for i = 0, tree.Items.Count - 1 do local n = tree.Items[i] if n.Level == 0 then out[#out + 1] = n end end
    return out
  end
  local function childrenOf(node)
    if node == nil then return roots() end
    local out = {}
    for i = 0, node.Count - 1 do out[#out + 1] = node.Items[i] end
    return out
  end
  local function eachNode(fn)
    for i = 0, tree.Items.Count - 1 do fn(tree.Items[i]) end
  end
  local function isChecked(n) local ok, c = pcall(function() return n.Checked end) return ok and c == true end
  v.nodeChecked = method(function(node) return isChecked(node) end)
  v.enumChildren = method(childrenOf)
  v.enumSelectedNodes = method(function() return tree.Selected and {tree.Selected} or {} end)
  v.enumCheckedNodes = method(function() local out = {} eachNode(function(n) if isChecked(n) then out[#out + 1] = n end end) return out end)
  v.getFirstChild = method(function(node) return childrenOf(node)[1] end)
  v.getNextSibling = method(function(node) return childrenOf(node.Parent)[node.Index + 2] end)   -- Index counts from 0 among siblings
  v.getNodeParent = method(function(node) return node.Parent end)
  v.getNodeLevel = method(function(node) return node.Level end)
  v.deleteNode = method(function(node)
    local free = v.__fields.OnFreeNode
    if free then pcall(free, v.__self, node) end
    node.delete()
  end)
  v.deleteSelectedNodes = method(function() if tree.Selected then v.deleteNode(tree.Selected) end end)
  -- Node data: Wolf CE keeps an integer per node (TreeNode.Data); the byte
  -- table form is that integer's NodeDataSize little-endian bytes.
  v.getNodeDataAsInteger = method(function(node) return node.Data or 0 end)
  v.setNodeDataAsInteger = method(function(node, value) node.Data = math.tointeger(value) or 0 end)
  v.getNodeData = method(function(node)
    local value, bytes = node.Data or 0, {}
    for i = 1, math.min(v.__fields.NodeDataSize or 8, 8) do bytes[i] = (value >> (8 * (i - 1))) & 0xFF end
    return bytes
  end)
  v.setNodeData = method(function(node, bytes)
    local value = 0
    for i = math.min(#bytes, 8), 1, -1 do value = (value << 8) | ((bytes[i] or 0) & 0xFF) end
    node.Data = value
  end)
  -- No memory of its own holds the data here, so there is no pointer to it.
  v.getNodeDataPointer = method(function() return nil, "node data has no address in Wolf CE: use getNodeData" end)
  local function perNode(get, set)
    return setmetatable({}, {__index = function(_, node) return get(node) end, __newindex = function(_, node, value) set(node, value) end})
  end
  -- Header: its Columns (VirtualTreeColumn: Text, Width, Options, Visible
  -- as coVisible, Index) and options are kept; the tree shows one column,
  -- whose text OnGetText gives for column 0.
  local columns = {}
  local function optionShortcut(holder, flag)
    return {get = function() return holder.Options:find(flag, 1, true) ~= nil end,
            set = function(on)
              local list = {}
              for word in holder.Options:gmatch("[%w_]+") do if word ~= flag then list[#list + 1] = word end end
              if on then list[#list + 1] = flag end
              holder.Options = "[" .. table.concat(list, ", ") .. "]"
            end}
  end
  local function newColumn(text)
    local own = {Text = text or "", Width = 50, MinWidth = 10, MaxWidth = 10000, Alignment = "taLeftJustify", Tag = 0,
                 Options = "[coAllowClick, coDraggable, coEnabled, coParentBidiMode, coParentColor, coResizable, coShowDropMark, coVisible, coAllowFocus, coEditable]"}
    local visible = optionShortcut(own, "coVisible")
    local column = setmetatable({}, {
      __index = function(_, k)
        if k == "Index" then for i, c in ipairs(columns) do if rawequal(c, _) then return i - 1 end end return -1 end
        if k == "Visible" then return visible.get() end
        return own[k]
      end,
      __newindex = function(_, k, value) if k == "Visible" then visible.set(value) elseif k ~= "Index" then own[k] = value end end})
    columns[#columns + 1] = column
    return column
  end
  local headerOwn = {AutoSizeIndex = -1, MainColumn = 0, Height = 18, SortColumn = -1, SortDirection = "sdAscending",
                     Options = "[hoColumnResize, hoDrag, hoShowSortGlyphs]"}
  local autoResize = optionShortcut(headerOwn, "hoAutoResize")
  local columnList = setmetatable({}, {
    __index = function(_, k)
      if k == "Count" then return #columns end
      if k == "add" or k == "Add" then
        return function(a, b) if type(a) == "table" then a = b end return newColumn(a) end
      end
      if k == "clear" or k == "Clear" then return function() columns = {} end end
      if math.type(k) == "integer" then return columns[k + 1] end
    end,
    __len = function() return #columns end})
  v.Header = setmetatable({}, {
    __index = function(_, k)
      if k == "Columns" then return columnList end
      if k == "AutoResize" then return autoResize.get() end
      return headerOwn[k]
    end,
    __newindex = function(_, k, value) if k == "AutoResize" then autoResize.set(value) elseif k ~= "Columns" then headerOwn[k] = value end end})
  local indexers = {
    NodeParent = perNode(function(n) return n.Parent end, function() end),
    NodeHeight = perNode(function() return 18 end, function() end),
    HasChildren = perNode(function(n) return n.HasChildren end, function(n, b) n.HasChildren = b end),
    Selected = perNode(function(n) return tree.Selected == n end, function(n, b) if b then tree.Selected = n end end),
    Expanded = perNode(function(n) return n.Expanded end, function(n, b)
      local expanding = v.__fields.OnExpanding
      if b and expanding and pcall(expanding, v.__self, n) == false then return end
      n.Expanded = b
    end),
    NodeChildCount = perNode(function(n) return n.Count end, function() end),
    NodeIndex = perNode(function(n) return n.Index end, function() end),
  }
  local self = setmetatable(v, {
    __index = function(_, k)
      if v.__fields[k] ~= nil then return v.__fields[k] or nil end
      if indexers[k] then return indexers[k] end
      if k == "RootNodeCount" then local n = 0 for i = 0, tree.Items.Count - 1 do if tree.Items[i].Level == 0 then n = n + 1 end end return n end
      if k == "FocusedNode" then return tree.Selected end
      if k == "FocusedColumn" then return 0 end
      local value = tree[k]
      if type(value) == "function" then return function(_, ...) return value(tree, ...) end end
      return value
    end,
    __newindex = function(t, k, value)
      if v.__fields[k] ~= nil then v.__fields[k] = value or false return end
      if k == "RootNodeCount" then
        t.clear()
        for _ = 1, value do t.addChild(nil) end
        return
      end
      if k == "FocusedNode" then tree.Selected = value return end
      if k == "FocusedColumn" then return end
      local ok = pcall(function() tree[k] = value end)
      if not ok then rawset(t, k, value) end
    end})
  v.__self = self
  return self
end
)lua";

void registerLuaGuiBindings(lua_State* L) {
    guiLuaState = L;

    // Create the CEWidget metatable
    luaL_newmetatable(L, WIDGET_MT);
    lua_pushcfunction(L, widget_index);
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, widget_newindex);
    lua_setfield(L, -2, "__newindex");
    lua_pushcfunction(L, widget_gc);
    lua_setfield(L, -2, "__gc");
    // Two wrappers of one control are equal (sender == button in an event).
    lua_pushcfunction(L, [](lua_State* L) -> int {
        auto* a = static_cast<LuaWidgetRef*>(luaL_testudata(L, 1, WIDGET_MT));
        auto* b = static_cast<LuaWidgetRef*>(luaL_testudata(L, 2, WIDGET_MT));
        lua_pushboolean(L, a && b && a->data && b->data && a->data->widget == b->data->widget
                               && a->data->timer == b->data->timer);
        return 1;
    });
    lua_setfield(L, -2, "__eq");
    lua_pop(L, 1);

    // Create the WidgetFont sub-object metatable
    luaL_newmetatable(L, WIDGETFONT_MT);
    lua_pushcfunction(L, widgetfont_index);    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, widgetfont_newindex); lua_setfield(L, -2, "__newindex");
    lua_pushcfunction(L, widgetfont_gc);       lua_setfield(L, -2, "__gc");
    lua_pop(L, 1);

    // Canvas metatable — drawing methods stored in the metatable itself.
    luaL_newmetatable(L, CANVAS_MT);
    static const luaL_Reg canvasMethods[] = {
        {"setPenColor",   l_canvas_setPenColor},
        {"setPenWidth",   l_canvas_setPenWidth},
        {"setBrushColor", l_canvas_setBrushColor},
        {"setFontSize",   l_canvas_setFontSize},
        {"setFontFamily", l_canvas_setFontFamily},
        {"line",          l_canvas_line},
        {"rect",          l_canvas_rect},
        {"fillRect",      l_canvas_fillRect},
        {"text",          l_canvas_text},
        {"pixel",         l_canvas_pixel},
        {"ellipse",       l_canvas_ellipse},
        {"clear",         l_canvas_clear},
        {nullptr, nullptr},
    };
    luaL_setfuncs(L, canvasMethods, 0);
    luaL_setfuncs(L, kCeCanvasMethods, 0);   // CE's TCanvas (fillRect and ellipse by corners)
    lua_pushcfunction(L, l_canvas__index);
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, canvas_gc);
    lua_setfield(L, -2, "__gc");
    lua_pop(L, 1);

    // Bitmap userdata + createBitmap / loadBitmap globals
    extern void registerBitmapBindings(lua_State* L);
    registerBitmapBindings(L);

    // CE threads that sleep: a timer resumes them while any wait, on the GUI
    // thread like everything else in Lua. It checks by the state's main
    // thread only, so it stops once the engine is gone.
    static bool threadTimerInstalled = false;
    if (!threadTimerInstalled) {
        threadTimerInstalled = true;
        ce::setLuaThreadsWaitingHandler([](lua_State* mainThread) {
            static std::map<lua_State*, QPointer<QTimer>> timers;
            QPointer<QTimer>& timer = timers[mainThread];
            if (timer) { if (!timer->isActive()) timer->start(); return; }
            timer = new QTimer(qApp);
            timer->setInterval(5);
            QObject::connect(timer, &QTimer::timeout, timer, [mainThread, t = timer.data()]() {
                if (!ce::luaThreadsPending(mainThread)) { t->stop(); return; }
                ce::runLuaThreads(mainThread);
            });
            timer->start();
        });
    }

    // AddressList (scripting/lua_memrec, Qt-free) answers the members of a
    // control (PopupMenu, Canvas, Width, Font...) from the main window's
    // cheat table view through this function.
    lua_pushcfunction(L, [](lua_State* L) -> int {
        QWidget* view = guiMainForm ? guiMainForm->findChild<QWidget*>(QStringLiteral("addressList")) : nullptr;
        if (!view) { lua_pushnil(L); return 1; }
        pushWidget(L, view);
        return 1;
    });
    lua_setfield(L, LUA_REGISTRYINDEX, "ce_addresslist_widget");

    // Register creation functions
    lua_register(L, "createForm", l_createForm);
    for (const auto& [name, fn] : std::initializer_list<std::pair<const char*, lua_CFunction>>{
             {"createMenuItem", l_createMenuItem}, {"createPopupMenu", l_createPopupMenu},
             {"createMainMenu", l_createMainMenu}, {"createListBox", l_createListBox},
             {"createComboBox", l_createComboBox}, {"createOpenDialog", l_createOpenDialog},
             {"createSaveDialog", l_createSaveDialog}, {"getFormCount", l_getFormCount},
             {"getForm", l_getForm}, {"getMemoryViewForm", l_getMemoryViewForm},
             {"getSettingsForm", l_getSettingsForm},
             {"registerFormAddNotification", l_registerFormAddNotification},
             {"unregisterFormAddNotification", l_unregisterFormAddNotification},
             {"registerFormRemoveNotification", l_registerFormRemoveNotification},
             {"unregisterFormRemoveNotification", l_unregisterFormRemoveNotification},
             {"registerActiveFormChangeNotification", l_registerActiveFormChangeNotification},
             {"unregisterActiveFormChangeNotification", l_unregisterActiveFormChangeNotification},
             {"registerActiveControlChangeNotification", l_registerActiveControlChangeNotification},
             {"unregisterActiveControlChangeNotification", l_unregisterActiveControlChangeNotification},
             {"hideAllCEWindows", l_hideAllCEWindows}, {"unhideMainCEwindow", l_unhideMainCEwindow},
             {"createSelectDirectoryDialog", l_createSelectDirectoryDialog},
             {"createColorDialog", l_createColorDialog}, {"createFindDialog", l_createFindDialog},
             {"createFont", l_createFont},
             {"getFreezeTimer", l_getFreezeTimer}, {"getUpdateTimer", l_getUpdateTimer},
             {"createMemoryView", l_createMemoryView}, {"setProgressState", l_setProgressState},
             {"setProgressValue", l_setProgressValue}, {"closeCE", l_closeCE},
             {"getApplication", l_getApplication}, {"loadFontFromStream", l_loadFontFromStream},
             {"unloadLoadedFont", l_unloadLoadedFont},
             {"createFormFromFile", l_createFormFromFile}, {"createFormFromStream", l_createFormFromStream}})
        lua_register(L, name, fn);
    if (luaL_newmetatable(L, MENUITEM_MT)) {
        lua_pushcfunction(L, menuitem_index); lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, menuitem_newindex); lua_setfield(L, -2, "__newindex");
        lua_pushcfunction(L, menuitem_gc); lua_setfield(L, -2, "__gc");
    }
    lua_pop(L, 1);
    if (luaL_newmetatable(L, TREENODE_MT)) {
        lua_pushcfunction(L, treenode_index); lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, treenode_newindex); lua_setfield(L, -2, "__newindex");
        lua_pushcfunction(L, treenode_eq); lua_setfield(L, -2, "__eq");
        lua_pushcfunction(L, treenode_gc); lua_setfield(L, -2, "__gc");
    }
    lua_pop(L, 1);
    if (luaL_newmetatable(L, STRINGS_MT)) {
        lua_pushcfunction(L, strings_index); lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, strings_newindex); lua_setfield(L, -2, "__newindex");
        lua_pushcfunction(L, strings_len); lua_setfield(L, -2, "__len");
        lua_pushcfunction(L, strings_gc); lua_setfield(L, -2, "__gc");
    }
    lua_pop(L, 1);
    // Tier 1 functions that need the window (the core has plain fallbacks).
    lua_register(L, "writeToClipboard", [](lua_State* L) -> int {
        QGuiApplication::clipboard()->setText(QString::fromUtf8(luaL_checkstring(L, 1)));
        return 0;
    });
    lua_register(L, "readFromClipboard", [](lua_State* L) -> int {
        lua_pushstring(L, QGuiApplication::clipboard()->text().toUtf8().constData());
        return 1;
    });
    lua_register(L, "getScreenDPI", [](lua_State* L) -> int {
        auto* screen = QGuiApplication::primaryScreen();
        lua_pushinteger(L, screen ? qRound(screen->logicalDotsPerInch()) : 96);
        return 1;
    });
    // CE's class tests: a component is any form, control, timer or menu item;
    // a control is a visible one; a WinControl a control that can hold others
    // (a label is a graphic control in Lazarus).
    lua_register(L, "inheritsFromComponent", [](lua_State* L) -> int {
        lua_pushboolean(L, luaL_testudata(L, 1, WIDGET_MT) || luaL_testudata(L, 1, MENUITEM_MT));
        return 1;
    });
    lua_register(L, "inheritsFromControl", [](lua_State* L) -> int {
        auto* ref = static_cast<LuaWidgetRef*>(luaL_testudata(L, 1, WIDGET_MT));
        lua_pushboolean(L, ref && ref->data && ref->data->widget && !ref->data->timer);
        return 1;
    });
    lua_register(L, "inheritsFromWinControl", [](lua_State* L) -> int {
        auto* ref = static_cast<LuaWidgetRef*>(luaL_testudata(L, 1, WIDGET_MT));
        const bool control = ref && ref->data && ref->data->widget && !ref->data->timer;
        lua_pushboolean(L, control && !qobject_cast<QLabel*>(ref->data->widget.data()));
        return 1;
    });
    // The primary screen's size and its work area (without panels and docks).
    lua_register(L, "getScreenWidth", [](lua_State* L) -> int {
        auto* screen = QGuiApplication::primaryScreen();
        lua_pushinteger(L, screen ? screen->geometry().width() : 1920);
        return 1;
    });
    lua_register(L, "getScreenHeight", [](lua_State* L) -> int {
        auto* screen = QGuiApplication::primaryScreen();
        lua_pushinteger(L, screen ? screen->geometry().height() : 1080);
        return 1;
    });
    lua_register(L, "getWorkAreaWidth", [](lua_State* L) -> int {
        auto* screen = QGuiApplication::primaryScreen();
        lua_pushinteger(L, screen ? screen->availableGeometry().width() : 1920);
        return 1;
    });
    lua_register(L, "getWorkAreaHeight", [](lua_State* L) -> int {
        auto* screen = QGuiApplication::primaryScreen();
        lua_pushinteger(L, screen ? screen->availableGeometry().height() : 1080);
        return 1;
    });
    // GetSystemMetrics for the screen sizes scripts use to place forms:
    // SM_CXSCREEN/SM_CYSCREEN (0, 1), SM_CXFULLSCREEN/SM_CYFULLSCREEN (16, 17,
    // the work area), the virtual screen (76 to 79) and SM_CMONITORS (80).
    // Any other index is 0, as Windows answers for one it does not know.
    lua_register(L, "getSystemMetrics", [](lua_State* L) -> int {
        const lua_Integer index = luaL_checkinteger(L, 1);
        auto* screen = QGuiApplication::primaryScreen();
        const QRect full = screen ? screen->geometry() : QRect(0, 0, 1920, 1080);
        const QRect work = screen ? screen->availableGeometry() : full;
        const QRect virt = screen ? screen->virtualGeometry() : full;
        lua_Integer value = 0;
        switch (index) {
            case 0: value = full.width(); break;
            case 1: value = full.height(); break;
            case 16: value = work.width(); break;
            case 17: value = work.height(); break;
            case 76: value = virt.x(); break;
            case 77: value = virt.y(); break;
            case 78: value = virt.width(); break;
            case 79: value = virt.height(); break;
            case 80: value = QGuiApplication::screens().size(); break;
            default: break;
        }
        lua_pushinteger(L, value);
        return 1;
    });
    lua_register(L, "darkMode", [](lua_State* L) -> int {
        lua_pushboolean(L, QApplication::palette().color(QPalette::Window).lightness() < 128);
        return 1;
    });
    lua_register(L, "beep", [](lua_State*) -> int { QApplication::beep(); return 0; });
    lua_register(L, "getAutorunPath", [](lua_State* L) -> int {
        const QString dir = ce::gui::wolfAutorunFolder() + "/";
        lua_pushstring(L, dir.toUtf8().constData());
        return 1;
    });
    // showSelectionList(title, caption, list, allowCustomInput): index (from 0) and text,
    // or -1 and "" when cancelled. The list is a Strings object or a table.
    lua_register(L, "showSelectionList", [](lua_State* L) -> int {
        const QString title = QString::fromUtf8(luaL_optstring(L, 1, ""));
        const QString caption = QString::fromUtf8(luaL_optstring(L, 2, ""));
        QStringList items;
        if (lua_istable(L, 3)) {
            for (lua_Integer i = 1;; ++i) {
                lua_rawgeti(L, 3, i);
                if (lua_isnil(L, -1)) { lua_pop(L, 1); break; }
                items << QString::fromUtf8(lua_tostring(L, -1) ? lua_tostring(L, -1) : "");
                lua_pop(L, 1);
            }
        } else if (!lua_isnoneornil(L, 3)) {   // Strings: Count and getString(i)
            lua_getfield(L, 3, "Count");
            const lua_Integer count = lua_tointeger(L, -1);
            lua_pop(L, 1);
            for (lua_Integer i = 0; i < count; ++i) {
                lua_getfield(L, 3, "getString");
                lua_pushvalue(L, 3);
                lua_pushinteger(L, i);
                lua_call(L, 2, 1);
                items << QString::fromUtf8(lua_tostring(L, -1) ? lua_tostring(L, -1) : "");
                lua_pop(L, 1);
            }
        }
        bool ok = false;
        const QString chosen = QInputDialog::getItem(QApplication::activeWindow(), title, caption, items, 0,
                                                     lua_toboolean(L, 4), &ok);
        lua_pushinteger(L, ok ? items.indexOf(chosen) : -1);
        lua_pushstring(L, ok ? chosen.toUtf8().constData() : "");
        return 2;
    });
    // CE: processMessages handles every pending event (a table's wait loop
    // uses it so the window stays usable); processMessagesPaintOnly only
    // repaints and answers the desktop, without mouse or keyboard input.
    lua_register(L, "processMessages", [](lua_State*) -> int {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        return 0;
    });
    lua_register(L, "processMessagesPaintOnly", [](lua_State*) -> int {
        QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents, 20);
        return 0;
    });
    lua_register(L, "createButton", l_createButton);
    lua_register(L, "createLabel", l_createLabel);
    lua_register(L, "createEdit", l_createEdit);
    lua_register(L, "createCheckBox", l_createCheckBox);
    lua_register(L, "createTrackBar", l_createTrackBar);
    lua_register(L, "createProgressBar", l_createProgressBar);
    lua_register(L, "createToggleBox", l_createToggleBox);
    lua_register(L, "createRadioGroup", l_createRadioGroup);
    // CE's Align values.
    {
        static const char* names[] = {"alNone", "alTop", "alBottom", "alLeft", "alRight", "alClient"};
        for (int i = 0; i < 6; ++i) { lua_pushinteger(L, i); lua_setglobal(L, names[i]); }
    }
    lua_register(L, "createPageControl", l_createPageControl);
    lua_register(L, "createTreeView", l_createTreeView);
    lua_register(L, "createSplitter", l_createSplitter);
    lua_register(L, "createListView", l_createListView);
    lua_register(L, "createCanvas", l_createCanvas);
    lua_register(L, "createPaintBox", l_createPaintBox);
    lua_register(L, "createColorBox", l_createColorBox);
    lua_register(L, "createMemo", l_createMemo);
    lua_register(L, "createMarkDownViewer", l_createMarkDownViewer);
    lua_register(L, "createImage", l_createImage);
    lua_register(L, "createCalendar", l_createCalendar);
    lua_register(L, "createSynEdit", l_createSynEdit);
    lua_register(L, "createPanel", l_createPanel);
    lua_register(L, "createGroupBox", l_createGroupBox);
    lua_register(L, "createTimer", l_createTimer);
    lua_register(L, "getMainForm", l_getMainForm);
    lua_register(L, "addMainMenuItem", l_addMainMenuItem);
    lua_register(L, "getProperty", l_getProperty);
    lua_register(L, "setProperty", l_setProperty);
    if (luaL_dostring(L, kGuiLuaPrelude) != LUA_OK) {
        std::fprintf(stderr, "[wolfce] GUI Lua prelude: %s\n", lua_tostring(L, -1));
        lua_pop(L, 1);
    }
    ce::markLuaStateStart(L);   // resetLuaState() keeps the GUI's globals too
}

void setLuaMainForm(QMainWindow* w) {
    guiMainForm = w;
}

} // namespace ce

namespace ce {
void setLuaFormProvider(const char* name, std::function<QWidget*()> provider) {
    formProviders()[name] = std::move(provider);
}
void setLuaProgressHandler(std::function<void(int, double)> handler) {
    progressHandler() = std::move(handler);
}
} // namespace ce

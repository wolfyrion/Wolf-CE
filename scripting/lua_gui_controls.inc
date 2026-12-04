// Included by lua_gui.cpp: members of Cheat Engine's control classes that
// tables use and the widget wrapper did not answer before. Edit and Memo
// selection and text options, CheckBox State, key, focus and drop events,
// Form options (OnCloseQuery, DefaultControl, form positions), Treeview
// helpers, WinControl helpers and options that only change how Cheat Engine
// draws a control (kept so a table reads back what it set).
//
// Lua here is C: a Lua error longjmps past C++ destructors, so every
// argument is read before a Qt value is built.

// Its Qt headers are included at the top of lua_gui.cpp.

namespace {

// Options that are kept and read back, and the value before a table sets one.
struct KeptOption { const char* name; int fallback; };
const KeptOption kKeptOptions[] = {
    {"BevelInner", 0}, {"BevelOuter", 2}, {"BevelWidth", 1}, {"FullRepaint", 1}, {"DoubleBuffered", 0},
    {"Ghost", 0}, {"DesignTimePPI", 96}, {"DoNotSaveInTable", 0}, {"BorderStyle", 2},
    {"AutoWidthLastColumn", 0}, {"HideSelection", 1}, {"RowSelect", 0}, {"CharSet", 1}, {"Orientation", 0},
    {"Quality", 0}, {"Pitch", 0}};
// Of those, the ones that are true or false in Cheat Engine.
const char* const kKeptBooleans[] = {"FullRepaint", "DoubleBuffered", "Ghost", "DoNotSaveInTable",
                                     "AutoWidthLastColumn", "HideSelection", "RowSelect"};

const KeptOption* keptOption(const char* key) {
    for (const auto& o : kKeptOptions)
        if (!strcmp(o.name, key)) return &o;
    return nullptr;
}

bool keptIsBoolean(const char* key) {
    for (const char* k : kKeptBooleans)
        if (!strcmp(k, key)) return true;
    return false;
}

QByteArray keptProperty(const char* key) { return QByteArray("ceKept_") + key; }

void pushKept(lua_State* L, QObject* o, const KeptOption& option) {
    const QVariant v = o->property(keptProperty(option.name).constData());
    const lua_Integer value = v.isValid() ? v.toLongLong() : option.fallback;
    if (keptIsBoolean(option.name)) lua_pushboolean(L, value != 0);
    else lua_pushinteger(L, value);
}

void setKept(lua_State* L, QObject* o, const char* key, int index) {
    const lua_Integer value = lua_isboolean(L, index) ? lua_toboolean(L, index) : luaL_checkinteger(L, index);
    o->setProperty(keptProperty(key).constData(), static_cast<qlonglong>(value));
}

// The Windows virtual-key code Cheat Engine passes to OnKeyDown and OnKeyUp.
int qtKeyToVk(int key) {
    if ((key >= Qt::Key_A && key <= Qt::Key_Z) || (key >= Qt::Key_0 && key <= Qt::Key_9)) return key;
    if (key >= Qt::Key_F1 && key <= Qt::Key_F24) return 0x70 + (key - Qt::Key_F1);
    switch (key) {
    case Qt::Key_Backspace: return 0x08;
    case Qt::Key_Tab: case Qt::Key_Backtab: return 0x09;
    case Qt::Key_Return: case Qt::Key_Enter: return 0x0D;
    case Qt::Key_Shift: return 0x10;
    case Qt::Key_Control: return 0x11;
    case Qt::Key_Alt: return 0x12;
    case Qt::Key_Pause: return 0x13;
    case Qt::Key_CapsLock: return 0x14;
    case Qt::Key_Escape: return 0x1B;
    case Qt::Key_Space: return 0x20;
    case Qt::Key_PageUp: return 0x21;
    case Qt::Key_PageDown: return 0x22;
    case Qt::Key_End: return 0x23;
    case Qt::Key_Home: return 0x24;
    case Qt::Key_Left: return 0x25;
    case Qt::Key_Up: return 0x26;
    case Qt::Key_Right: return 0x27;
    case Qt::Key_Down: return 0x28;
    case Qt::Key_Insert: return 0x2D;
    case Qt::Key_Delete: return 0x2E;
    default: return 0;
    }
}

// The events a table sets through the shared filter, by property name.
const char* const kFilterEvents[] = {"OnKeyDown", "OnKeyPress", "OnKeyUp", "OnEnter", "OnExit",
                                     "OnDropFiles", "OnCloseQuery", "OnChangeBounds",
                                     // What a painted window is made of: the mouse, and the window's own life.
                                     "OnMouseDown", "OnMouseUp", "OnMouseMove", "OnMouseEnter", "OnMouseLeave",
                                     "OnMouseWheel", "OnResize", "OnShow", "OnHide", "OnActivate", "OnDeactivate"};

// OnDblClick on any control but the list and tree views, which have their own
// (it names the item that was double-clicked there).
bool isPlainDblClick(QWidget* w, const char* key) {
    return !strcmp(key, "OnDblClick") && !qobject_cast<QTreeWidget*>(w);
}

bool isFilterEvent(const char* key) {
    for (const char* k : kFilterEvents)
        if (!strcmp(k, key)) return true;
    return false;
}

QByteArray eventProperty(const char* key) { return QByteArray("ceEvent_") + key; }

int eventRef(QObject* o, const char* key) {
    const QVariant v = o->property(eventProperty(key).constData());
    return v.isValid() ? v.toInt() : LUA_NOREF;
}

// Calls the handler `ref` with the sender and `args` values already pushed
// (by `pushArgs`); leaves its first result on the stack and returns true, or
// returns false (nothing on the stack) when it could not run or failed.
template <class PushArgs>
bool callEventHandler(int ref, QWidget* w, PushArgs pushArgs) {
    lua_State* L = guiLuaState;
    if (!L || ref == LUA_NOREF || ce::longCallActive()) return false;
    lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
    pushWidget(L, w);
    const int args = 1 + pushArgs(L);
    if (lua_pcall(L, args, 1, 0) != LUA_OK) {
        const char* err = lua_tostring(L, -1);
        std::fprintf(stderr, "[CE Lua GUI] callback error: %s\n", err ? err : "unknown error");
        ce::reportLuaCallbackError(err ? err : "unknown error");
        lua_pop(L, 1);
        return false;
    }
    return true;
}

class ControlEventFilter : public QObject {
public:
    using QObject::QObject;

protected:
    bool eventFilter(QObject* object, QEvent* event) override {
        auto* w = qobject_cast<QWidget*>(object);
        if (!w) return false;
        // A list box or a memo takes the mouse on its viewport: a double click there is the control's.
        if (event->type() == QEvent::MouseButtonDblClick) {
            if (auto* area = qobject_cast<QAbstractScrollArea*>(w->parentWidget()); area && area->viewport() == w) w = area;
            notify(w, "OnDblClick");
            return false;
        }
        switch (event->type()) {
        case QEvent::KeyPress: return keyPress(w, static_cast<QKeyEvent*>(event));
        case QEvent::KeyRelease: return keyCode(w, "OnKeyUp", static_cast<QKeyEvent*>(event));
        case QEvent::FocusIn: notify(w, "OnEnter"); return false;
        case QEvent::FocusOut: notify(w, "OnExit"); return false;
        case QEvent::Resize: notify(w, "OnResize"); notify(w, "OnChangeBounds"); return false;
        case QEvent::Move: notify(w, "OnChangeBounds"); return false;
        // OnMouseDown / OnMouseUp: f(sender, button, x, y), button mbLeft 0, mbRight 1, mbMiddle 2;
        // OnMouseMove: f(sender, x, y). The control still gets the event.
        case QEvent::MouseButtonPress: mouseButton(w, "OnMouseDown", static_cast<QMouseEvent*>(event)); return false;
        case QEvent::MouseButtonRelease: mouseButton(w, "OnMouseUp", static_cast<QMouseEvent*>(event)); return false;
        case QEvent::MouseMove: {
            const QPoint at = static_cast<QMouseEvent*>(event)->position().toPoint();
            if (callEventHandler(eventRef(w, "OnMouseMove"), w, [at](lua_State* L) {
                    lua_pushinteger(L, at.x()); lua_pushinteger(L, at.y()); return 2; }))
                lua_pop(guiLuaState, 1);
            return false;
        }
        case QEvent::Wheel: {
            auto* wheel = static_cast<QWheelEvent*>(event);
            const int delta = wheel->angleDelta().y();
            const QPoint at = wheel->position().toPoint();
            if (callEventHandler(eventRef(w, "OnMouseWheel"), w, [delta, at](lua_State* L) {
                    lua_pushinteger(L, delta); lua_pushinteger(L, at.x()); lua_pushinteger(L, at.y()); return 3; }))
                lua_pop(guiLuaState, 1);
            return false;
        }
        case QEvent::Enter: notify(w, "OnMouseEnter"); return false;
        case QEvent::Leave: notify(w, "OnMouseLeave"); return false;
        case QEvent::Show: notify(w, "OnShow"); return false;
        case QEvent::Hide: notify(w, "OnHide"); return false;
        case QEvent::WindowActivate: notify(w, "OnActivate"); return false;
        case QEvent::WindowDeactivate: notify(w, "OnDeactivate"); return false;
        case QEvent::DragEnter: {
            auto* drag = static_cast<QDragEnterEvent*>(event);
            if (w->property("ceKept_AllowDropFiles").toBool() && drag->mimeData()->hasUrls()) {
                drag->acceptProposedAction();
                return true;
            }
            return false;
        }
        case QEvent::Drop: return drop(w, static_cast<QDropEvent*>(event));
        case QEvent::Close: {
            bool keepOpen = false;
            if (callEventHandler(eventRef(w, "OnCloseQuery"), w, [](lua_State*) { return 0; })) {
                keepOpen = lua_isboolean(guiLuaState, -1) && !lua_toboolean(guiLuaState, -1);
                lua_pop(guiLuaState, 1);
            }
            if (keepOpen) event->ignore();
            return keepOpen;
        }
        default: return false;
        }
    }

private:
    static void mouseButton(QWidget* w, const char* key, QMouseEvent* event) {
        const int button = event->button() == Qt::RightButton ? 1 : event->button() == Qt::MiddleButton ? 2
                         : event->button() == Qt::BackButton ? 3 : event->button() == Qt::ForwardButton ? 4 : 0;
        const QPoint at = event->position().toPoint();
        if (callEventHandler(eventRef(w, key), w, [button, at](lua_State* L) {
                lua_pushinteger(L, button); lua_pushinteger(L, at.x()); lua_pushinteger(L, at.y()); return 3; }))
            lua_pop(guiLuaState, 1);
    }

    static void notify(QWidget* w, const char* key) {
        if (callEventHandler(eventRef(w, key), w, [](lua_State*) { return 0; })) lua_pop(guiLuaState, 1);
    }

    // OnKeyDown / OnKeyUp: f(sender, key) returns the key; 0 or nothing drops it.
    static bool keyCode(QWidget* w, const char* key, QKeyEvent* event) {
        const int vk = qtKeyToVk(event->key());
        if (!callEventHandler(eventRef(w, key), w, [vk](lua_State* L) { lua_pushinteger(L, vk); return 1; }))
            return false;
        const bool drop = !lua_isinteger(guiLuaState, -1) || lua_tointeger(guiLuaState, -1) == 0;
        lua_pop(guiLuaState, 1);
        return drop;
    }

    static bool keyPress(QWidget* w, QKeyEvent* event) {
        if (keyCode(w, "OnKeyDown", event)) return true;
        const bool enter = event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter;
        if (enter && qobject_cast<QPlainTextEdit*>(w) && w->property("ceKept_WantReturns").isValid()
            && !w->property("ceKept_WantReturns").toBool())
            return true;
        if (event->key() == Qt::Key_Escape) {
            if (auto* cancel = qobject_cast<QAbstractButton*>(w->property("ceCancelControl").value<QObject*>())) {
                cancel->click();
                return true;
            }
        }
        const QString text = event->text();
        if (text.isEmpty() || !text.at(0).isPrint() || eventRef(w, "OnKeyPress") == LUA_NOREF) return false;
        const QByteArray typed = text.left(1).toUtf8();
        if (!callEventHandler(eventRef(w, "OnKeyPress"), w,
                              [&typed](lua_State* L) { lua_pushlstring(L, typed.constData(), typed.size()); return 1; }))
            return false;
        size_t length = 0;
        const char* result = lua_type(guiLuaState, -1) == LUA_TSTRING ? lua_tolstring(guiLuaState, -1, &length) : nullptr;
        const QString replacement = result ? QString::fromUtf8(result, static_cast<int>(length)).left(1) : QString();
        lua_pop(guiLuaState, 1);
        if (replacement.isEmpty()) return true;   // nothing returned: the key is dropped
        if (replacement == text.left(1)) return false;
        if (auto* edit = qobject_cast<QLineEdit*>(w)) edit->insert(replacement);
        else if (auto* memo = qobject_cast<QPlainTextEdit*>(w)) memo->insertPlainText(replacement);
        return true;
    }

    static bool drop(QWidget* w, QDropEvent* event) {
        if (!w->property("ceKept_AllowDropFiles").toBool() || !event->mimeData()->hasUrls()) return false;
        QStringList files;
        for (const QUrl& url : event->mimeData()->urls())
            if (url.isLocalFile()) files << url.toLocalFile();
        if (callEventHandler(eventRef(w, "OnDropFiles"), w, [&files](lua_State* L) {
                lua_createtable(L, static_cast<int>(files.size()), 0);
                for (int i = 0; i < files.size(); ++i) {
                    lua_pushstring(L, files[i].toUtf8().constData());
                    lua_rawseti(L, -2, i + 1);
                }
                return 1;
            }))
            lua_pop(guiLuaState, 1);
        event->acceptProposedAction();
        return true;
    }
};

ControlEventFilter* controlEventFilter() {
    static QPointer<ControlEventFilter> filter;
    if (!filter) filter = new ControlEventFilter(qApp);
    return filter;
}

void watchControlEvents(QWidget* w) {
    if (w->property("ceEventWatch").toBool()) return;
    w->setProperty("ceEventWatch", true);
    w->installEventFilter(controlEventFilter());
}

// The registry references each widget's filter events hold, released with the widget.
std::unordered_map<QObject*, std::vector<int>>& filterEventRefs() {
    static std::unordered_map<QObject*, std::vector<int>> refs;
    return refs;
}

void setFilterEvent(lua_State* L, QWidget* w, const char* key) {
    if (!lua_isnil(L, 3)) luaL_checktype(L, 3, LUA_TFUNCTION);
    const int old = eventRef(w, key);
    auto& refs = filterEventRefs();
    if (old != LUA_NOREF) {
        unrefCallback(old);
        auto& list = refs[w];
        list.erase(std::remove(list.begin(), list.end(), old), list.end());
    }
    if (lua_isnil(L, 3)) {
        w->setProperty(eventProperty(key).constData(), QVariant());
        return;
    }
    const int ref = storeCallback(L, 3);
    w->setProperty(eventProperty(key).constData(), ref);
    if (!refs.count(w))
        QObject::connect(w, &QObject::destroyed, [w]() {
            auto it = filterEventRefs().find(w);
            if (it == filterEventRefs().end()) return;
            for (int r : it->second) unrefCallback(r);
            filterEventRefs().erase(it);
        });
    refs[w].push_back(ref);
    if (!strcmp(key, "OnMouseMove")) w->setMouseTracking(true);   // also with no button held, as in Cheat Engine
    if (!strcmp(key, "OnDblClick"))
        if (auto* area = qobject_cast<QAbstractScrollArea*>(w)) area->viewport()->installEventFilter(controlEventFilter());
    watchControlEvents(w);
}

void pushEvent(lua_State* L, QWidget* w, const char* key) {
    const int ref = eventRef(w, key);
    if (ref == LUA_NOREF) lua_pushnil(L);
    else lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
}

// Selection of a line edit or a memo as Cheat Engine's SelStart/SelLength.
int selectionStart(QWidget* w) {
    if (auto* e = qobject_cast<QLineEdit*>(w)) return e->hasSelectedText() ? e->selectionStart() : e->cursorPosition();
    if (auto* m = qobject_cast<QPlainTextEdit*>(w)) return m->textCursor().selectionStart();
    return -1;
}

int selectionLength(QWidget* w) {
    if (auto* e = qobject_cast<QLineEdit*>(w)) return e->hasSelectedText() ? e->selectionLength() : 0;
    if (auto* m = qobject_cast<QPlainTextEdit*>(w)) {
        const QTextCursor c = m->textCursor();
        return c.selectionEnd() - c.selectionStart();
    }
    return -1;
}

void selectRange(QWidget* w, int start, int length) {
    if (auto* e = qobject_cast<QLineEdit*>(w)) {
        start = std::clamp(start, 0, static_cast<int>(e->text().size()));
        length = std::clamp(length, 0, static_cast<int>(e->text().size()) - start);
        if (length > 0) e->setSelection(start, length);
        else { e->deselect(); e->setCursorPosition(start); }
    } else if (auto* m = qobject_cast<QPlainTextEdit*>(w)) {
        QTextCursor c = m->textCursor();
        const int end = m->document()->characterCount() - 1;
        start = std::clamp(start, 0, end);
        c.setPosition(start);
        c.setPosition(std::clamp(start + std::max(length, 0), 0, end), QTextCursor::KeepAnchor);
        m->setTextCursor(c);
    }
}

bool isTextControl(QWidget* w) { return qobject_cast<QLineEdit*>(w) || qobject_cast<QPlainTextEdit*>(w); }

// Scrollbars: ssNone 0, ssHorizontal 1, ssVertical 2, ssBoth 3, then the
// same four shown only when needed (ssAutoHorizontal 4 ... ssAutoBoth 7).
void setScrollbars(QPlainTextEdit* memo, int value) {
    const bool automatic = value >= 4;
    const int bars = value & 3;
    const Qt::ScrollBarPolicy on = automatic ? Qt::ScrollBarAsNeeded : Qt::ScrollBarAlwaysOn;
    memo->setHorizontalScrollBarPolicy(bars & 1 ? on : Qt::ScrollBarAlwaysOff);
    memo->setVerticalScrollBarPolicy(bars & 2 ? on : Qt::ScrollBarAlwaysOff);
    memo->setProperty("ceScrollbars", value);
}

int treeItemDepth(QTreeWidgetItem* item) {
    int depth = 0;
    for (auto* p = item->parent(); p; p = p->parent()) ++depth;
    return depth;
}

QString formPositionKey(QWidget* w) {
    QString name = w->objectName();
    if (name.isEmpty()) name = QString::fromUtf8(w->metaObject()->className());
    return QStringLiteral("LuaFormPositions/") + name;
}

int widgetMethod(lua_State* L, lua_CFunction f) {
    lua_pushcfunction(L, f);
    return 1;
}

// Text editing methods of Edit and Memo.
int l_ctl_selectAll(lua_State* L) {
    auto* w = liveWidget(L, 1);
    if (auto* e = qobject_cast<QLineEdit*>(w)) e->selectAll();
    else if (auto* m = qobject_cast<QPlainTextEdit*>(w)) m->selectAll();
    else if (auto* list = qobject_cast<QListWidget*>(w)) list->selectAll();
    return 0;
}
int l_ctl_clearSelection(lua_State* L) {
    auto* w = liveWidget(L, 1);
    if (auto* e = qobject_cast<QLineEdit*>(w)) e->deselect();
    else if (auto* m = qobject_cast<QPlainTextEdit*>(w)) {
        QTextCursor c = m->textCursor();
        c.clearSelection();
        m->setTextCursor(c);
    } else if (auto* list = qobject_cast<QListWidget*>(w)) list->clearSelection();
    return 0;
}
int l_ctl_copy(lua_State* L) {
    auto* w = liveWidget(L, 1);
    if (auto* e = qobject_cast<QLineEdit*>(w)) e->copy();
    else if (auto* m = qobject_cast<QPlainTextEdit*>(w)) m->copy();
    return 0;
}
int l_ctl_cut(lua_State* L) {
    auto* w = liveWidget(L, 1);
    if (auto* e = qobject_cast<QLineEdit*>(w)) e->cut();
    else if (auto* m = qobject_cast<QPlainTextEdit*>(w)) m->cut();
    return 0;
}
int l_ctl_paste(lua_State* L) {
    auto* w = liveWidget(L, 1);
    if (auto* e = qobject_cast<QLineEdit*>(w)) e->paste();
    else if (auto* m = qobject_cast<QPlainTextEdit*>(w)) m->paste();
    return 0;
}
// memo.append(text): adds a line at the end.
int l_ctl_append(lua_State* L) {
    auto* w = liveWidget(L, 1);
    const char* text = luaL_checkstring(L, 2);
    if (auto* m = qobject_cast<QPlainTextEdit*>(w)) m->appendPlainText(QString::fromUtf8(text));
    else if (auto* e = qobject_cast<QLineEdit*>(w)) e->setText(e->text() + QString::fromUtf8(text));
    return 0;
}
int l_ctl_noop(lua_State* L) {
    (void)liveWidget(L, 1);
    return 0;
}
int l_ctl_reAlign(lua_State* L) {
    auto* w = liveWidget(L, 1);
    w->updateGeometry();
    if (auto* layout = w->layout()) layout->activate();
    return 0;
}
// getControlAtPos(x, y): the child control under that point, or nil.
int l_ctl_getControlAtPos(lua_State* L) {
    auto* w = liveWidget(L, 1);
    const int x = static_cast<int>(luaL_checkinteger(L, 2)), y = static_cast<int>(luaL_checkinteger(L, 3));
    QWidget* child = w->childAt(x, y);
    while (child && child->parentWidget() != w) child = child->parentWidget();
    if (child) pushWidget(L, child);
    else lua_pushnil(L);
    return 1;
}
int l_ctl_getControlIndex(lua_State* L) {
    auto* w = liveWidget(L, 1);
    auto* child = liveWidget(L, 2);
    lua_pushinteger(L, childControls(w).indexOf(child));
    return 1;
}
// setControlIndex(control, index): moves the control to that place in the
// stacking order (and so in Control[]).
int l_ctl_setControlIndex(lua_State* L) {
    auto* w = liveWidget(L, 1);
    auto* child = liveWidget(L, 2);
    const lua_Integer index = luaL_checkinteger(L, 3);
    const QList<QWidget*> children = childControls(w);
    if (!children.contains(child)) return 0;
    if (index >= children.size() - 1) child->raise();
    else if (index <= 0) child->lower();
    else if (children[static_cast<int>(index)] != child) child->stackUnder(children[static_cast<int>(index)]);
    return 0;
}
// performTab(forward): moves the keyboard focus to the next (or previous) control.
int l_ctl_performTab(lua_State* L) {
    auto* w = liveWidget(L, 1);
    const bool forward = lua_isnoneornil(L, 2) || lua_toboolean(L, 2);
    QWidget* start = QApplication::focusWidget();
    if (!start || !w->isAncestorOf(start)) start = w;
    QWidget* next = forward ? start->nextInFocusChain() : start->previousInFocusChain();
    for (int guard = 0; next && next != start && guard < 1000; ++guard) {
        if (next->focusPolicy() & Qt::TabFocus && next->isEnabled() && next->isVisible() && w->isAncestorOf(next)) {
            next->setFocus(forward ? Qt::TabFocusReason : Qt::BacktabFocusReason);
            break;
        }
        next = forward ? next->nextInFocusChain() : next->previousInFocusChain();
    }
    return 0;
}
int l_ctl_dragNow(lua_State* L) {
    auto* w = liveWidget(L, 1);
    if (auto* handle = w->window()->windowHandle()) handle->startSystemMove();
    return 0;
}
// Form positions are kept in Wolf CE's settings under the form's Name.
int l_ctl_saveFormPosition(lua_State* L) {
    auto* w = liveWidget(L, 1)->window();
    QSettings settings;
    settings.setValue(formPositionKey(w), w->geometry());
    return 0;
}
int l_ctl_loadFormPosition(lua_State* L) {
    auto* w = liveWidget(L, 1)->window();
    QSettings settings;
    const QRect rect = settings.value(formPositionKey(w)).toRect();
    if (rect.isValid()) w->setGeometry(rect);
    lua_pushboolean(L, rect.isValid());
    return 1;
}
int l_tree_fullExpand(lua_State* L) {
    if (auto* tree = qobject_cast<QTreeWidget*>(liveWidget(L, 1))) tree->expandAll();
    return 0;
}
int l_tree_fullCollapse(lua_State* L) {
    if (auto* tree = qobject_cast<QTreeWidget*>(liveWidget(L, 1))) tree->collapseAll();
    return 0;
}
int l_ctl_beginUpdate(lua_State* L) {
    liveWidget(L, 1)->setUpdatesEnabled(false);
    return 0;
}
int l_ctl_endUpdate(lua_State* L) {
    liveWidget(L, 1)->setUpdatesEnabled(true);
    return 0;
}
// Treeview saveToFile: one node a line, indented with a tab for each level.
int l_tree_saveToFile(lua_State* L) {
    auto* tree = qobject_cast<QTreeWidget*>(liveWidget(L, 1));
    const char* path = luaL_checkstring(L, 2);
    if (!tree) return 0;
    QFile file(QString::fromUtf8(path));
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        lua_pushboolean(L, false);
        return 1;
    }
    QByteArray out;
    std::function<void(QTreeWidgetItem*)> write = [&](QTreeWidgetItem* item) {
        out += QByteArray(treeItemDepth(item), '\t') + item->text(0).toUtf8() + '\n';
        for (int i = 0; i < item->childCount(); ++i) write(item->child(i));
    };
    for (int i = 0; i < tree->topLevelItemCount(); ++i) write(tree->topLevelItem(i));
    const bool ok = file.write(out) == out.size();
    lua_pushboolean(L, ok);
    return 1;
}
int l_tree_loadFromFile(lua_State* L) {
    auto* tree = qobject_cast<QTreeWidget*>(liveWidget(L, 1));
    const char* path = luaL_checkstring(L, 2);
    if (!tree) return 0;
    QFile file(QString::fromUtf8(path));
    if (!file.open(QIODevice::ReadOnly) || file.size() > (16 << 20)) {
        lua_pushboolean(L, false);
        return 1;
    }
    tree->clear();
    std::vector<QTreeWidgetItem*> parents;
    for (QByteArray line : file.readAll().split('\n')) {
        if (line.endsWith('\r')) line.chop(1);
        if (line.isEmpty()) continue;
        size_t depth = 0;
        while (static_cast<int>(depth) < line.size() && line[static_cast<int>(depth)] == '\t') ++depth;
        depth = std::min(depth, parents.size());
        parents.resize(depth);
        auto* item = depth == 0 ? new QTreeWidgetItem(tree) : new QTreeWidgetItem(parents.back());
        item->setText(0, QString::fromUtf8(line.mid(static_cast<int>(depth))));
        parents.push_back(item);
    }
    lua_pushboolean(L, true);
    return 1;
}

// clientToScreen(x, y) / screenToClient(x, y): the point in the other coordinates.
int l_ctl_clientToScreen(lua_State* L) {
    auto* w = liveWidget(L, 1);
    const int x = static_cast<int>(luaL_checkinteger(L, 2)), y = static_cast<int>(luaL_checkinteger(L, 3));
    const QPoint p = w->mapToGlobal(QPoint(x, y));
    lua_pushinteger(L, p.x());
    lua_pushinteger(L, p.y());
    return 2;
}
int l_ctl_screenToClient(lua_State* L) {
    auto* w = liveWidget(L, 1);
    const int x = static_cast<int>(luaL_checkinteger(L, 2)), y = static_cast<int>(luaL_checkinteger(L, 3));
    const QPoint p = w->mapFromGlobal(QPoint(x, y));
    lua_pushinteger(L, p.x());
    lua_pushinteger(L, p.y());
    return 2;
}
int l_ctl_getSize(lua_State* L) {
    auto* w = liveWidget(L, 1);
    lua_pushinteger(L, w->width());
    lua_pushinteger(L, w->height());
    return 2;
}
int l_ctl_setSize(lua_State* L) {
    auto* w = liveWidget(L, 1);
    const int width = static_cast<int>(luaL_checkinteger(L, 2)), height = static_cast<int>(luaL_checkinteger(L, 3));
    w->resize(std::max(width, 0), std::max(height, 0));
    return 0;
}

// Form callbacks: registerFirstShowCallback(f) runs f(form) when the form is
// first shown (soon, when it already is); registerCreateCallback(f) runs it
// once the script's current work is done (the form exists already). Both
// give a token for unregister...(token or f). The functions are kept in a
// Lua table per form and kind, held by the form's property.
QByteArray formCallbackProperty(bool firstShow) { return firstShow ? "ceFirstShowCallbacks" : "ceCreateCallbacks"; }

void runFormCallbacks(QWidget* w, bool firstShow) {
    lua_State* L = guiLuaState;
    const QVariant ref = w->property(formCallbackProperty(firstShow).constData());
    if (!L || !ref.isValid()) return;
    lua_rawgeti(L, LUA_REGISTRYINDEX, ref.toInt());
    const int list = lua_gettop(L);
    lua_pushnil(L);
    while (lua_next(L, list)) {
        if (lua_isfunction(L, -1)) {
            lua_pushvalue(L, -1);
            pushWidget(L, w);
            if (lua_pcall(L, 1, 0, 0) != LUA_OK) {
                std::fprintf(stderr, "[CE Lua GUI] callback error: %s\n", lua_tostring(L, -1) ? lua_tostring(L, -1) : "error");
                lua_pop(L, 1);
            }
        }
        lua_pop(L, 1);
    }
    lua_pop(L, 1);
}

class FirstShowFilter : public QObject {
public:
    using QObject::QObject;
protected:
    bool eventFilter(QObject* object, QEvent* event) override {
        if (event->type() == QEvent::Show) {
            auto* w = qobject_cast<QWidget*>(object);
            if (w && !w->property("ceFirstShown").toBool()) {
                w->setProperty("ceFirstShown", true);
                runFormCallbacks(w, true);
            }
        }
        return false;
    }
};

int registerFormCallback(lua_State* L, bool firstShow) {
    auto* w = liveWidget(L, 1);
    luaL_checktype(L, 2, LUA_TFUNCTION);
    const QByteArray property = formCallbackProperty(firstShow);
    if (!w->property(property.constData()).isValid()) {
        lua_newtable(L);
        w->setProperty(property.constData(), luaL_ref(L, LUA_REGISTRYINDEX));
        const int ref = w->property(property.constData()).toInt();
        QObject::connect(w, &QObject::destroyed, [ref]() { unrefCallback(ref); });
    }
    static int nextToken = 1;
    const int token = nextToken++;
    lua_rawgeti(L, LUA_REGISTRYINDEX, w->property(property.constData()).toInt());
    lua_pushvalue(L, 2);
    lua_rawseti(L, -2, token);
    lua_pop(L, 1);
    QPointer<QWidget> form(w);
    if (firstShow) {
        static QPointer<FirstShowFilter> filter;
        if (!filter) filter = new FirstShowFilter(qApp);
        if (!w->property("ceFirstShowWatch").toBool()) {
            w->setProperty("ceFirstShowWatch", true);
            w->installEventFilter(filter);
        }
        if (w->isVisible() && !w->property("ceFirstShown").toBool()) {
            w->setProperty("ceFirstShown", true);
            QTimer::singleShot(0, w, [form]() { if (form) runFormCallbacks(form, true); });
        }
    } else {
        QTimer::singleShot(0, w, [form]() { if (form) runFormCallbacks(form, false); });
    }
    lua_pushinteger(L, token);
    return 1;
}

int unregisterFormCallback(lua_State* L, bool firstShow) {
    auto* w = liveWidget(L, 1);
    const QVariant ref = w->property(formCallbackProperty(firstShow).constData());
    if (!ref.isValid()) return 0;
    lua_rawgeti(L, LUA_REGISTRYINDEX, ref.toInt());
    const int list = lua_gettop(L);
    if (lua_isinteger(L, 2)) {
        lua_pushnil(L);
        lua_rawseti(L, list, lua_tointeger(L, 2));
    } else if (lua_isfunction(L, 2)) {
        lua_pushnil(L);
        while (lua_next(L, list)) {
            if (lua_rawequal(L, -1, 2)) {
                lua_pop(L, 1);
                lua_pushvalue(L, -1);
                lua_pushnil(L);
                lua_rawset(L, list);
                break;
            }
            lua_pop(L, 1);
        }
    }
    lua_settop(L, list - 1);
    return 0;
}
int l_ctl_registerFirstShowCallback(lua_State* L) { return registerFormCallback(L, true); }
int l_ctl_registerCreateCallback(lua_State* L) { return registerFormCallback(L, false); }
int l_ctl_unregisterFirstShowCallback(lua_State* L) { return unregisterFormCallback(L, true); }
int l_ctl_unregisterCreateCallback(lua_State* L) { return unregisterFormCallback(L, false); }

// ProgressBar: stepIt() adds Step (10 at first), stepBy(n) adds n; both stay
// inside Min..Max. setPosition2(n) sets it at once (CE's "without the
// animation").
int l_ctl_stepIt(lua_State* L) {
    auto* bar = qobject_cast<QProgressBar*>(liveWidget(L, 1));
    if (!bar) return 0;
    const QVariant step = bar->property("ceStep");
    bar->setValue(std::clamp(bar->value() + (step.isValid() ? step.toInt() : 10), bar->minimum(), bar->maximum()));
    return 0;
}
int l_ctl_stepBy(lua_State* L) {
    auto* bar = qobject_cast<QProgressBar*>(liveWidget(L, 1));
    const int by = static_cast<int>(luaL_checkinteger(L, 2));
    if (bar) bar->setValue(std::clamp(bar->value() + by, bar->minimum(), bar->maximum()));
    return 0;
}
int l_ctl_setPosition2(lua_State* L) {
    auto* bar = qobject_cast<QProgressBar*>(liveWidget(L, 1));
    const int at = static_cast<int>(luaL_checkinteger(L, 2));
    if (bar) bar->setValue(std::clamp(at, bar->minimum(), bar->maximum()));
    return 0;
}
// PageControl: tabRect(i) is where tab i is drawn.
int l_ctl_tabRect(lua_State* L) {
    auto* tabs = qobject_cast<QTabWidget*>(liveWidget(L, 1));
    const int index = static_cast<int>(luaL_checkinteger(L, 2));
    const QRect r = tabs ? tabs->tabBar()->tabRect(index) : QRect();
    lua_createtable(L, 0, 4);
    lua_pushinteger(L, r.left()); lua_setfield(L, -2, "Left");
    lua_pushinteger(L, r.top()); lua_setfield(L, -2, "Top");
    lua_pushinteger(L, r.right() + 1); lua_setfield(L, -2, "Right");
    lua_pushinteger(L, r.bottom() + 1); lua_setfield(L, -2, "Bottom");
    return 1;
}

// SynEdit (CE's code editor): undo and redo, and MarkTextAsSaved, which
// keeps the text and forgets that it was changed.
int l_syn_undo(lua_State* L) {
    if (auto* m = qobject_cast<QPlainTextEdit*>(liveWidget(L, 1))) m->undo();
    return 0;
}
int l_syn_redo(lua_State* L) {
    if (auto* m = qobject_cast<QPlainTextEdit*>(liveWidget(L, 1))) m->redo();
    return 0;
}
int l_syn_clearUndo(lua_State* L) {
    if (auto* m = qobject_cast<QPlainTextEdit*>(liveWidget(L, 1))) m->document()->clearUndoRedoStacks();
    return 0;
}
int l_syn_markSaved(lua_State* L) {
    if (auto* m = qobject_cast<QPlainTextEdit*>(liveWidget(L, 1))) m->document()->setModified(false);
    return 0;
}

} // namespace

// Members read here: >= 0 when `key` is one of them (values pushed).
static int controlMemberIndex(lua_State* L, QWidget* w, const char* key) {
    if (isFilterEvent(key) || isPlainDblClick(w, key)) { pushEvent(L, w, key); return 1; }
    if (!strcmp(key, "onChange")) { pushStoredCallback(L, w, changeCallbacks); return 1; }

    if (auto* syn = dynamic_cast<ce::gui::CodeEditor*>(w); syn && w->property("ceSynEdit").isValid()) {
        if (!strcmp(key, "CanPaste")) { lua_pushboolean(L, syn->canPaste()); return 1; }
        if (!strcmp(key, "CanUndo")) { lua_pushboolean(L, syn->document()->isUndoAvailable()); return 1; }
        if (!strcmp(key, "CanRedo")) { lua_pushboolean(L, syn->document()->isRedoAvailable()); return 1; }
        if (!strcmp(key, "CharWidth")) { lua_pushinteger(L, syn->fontMetrics().horizontalAdvance(QLatin1Char('M'))); return 1; }
        if (!strcmp(key, "LineHeight")) { lua_pushinteger(L, syn->fontMetrics().lineSpacing()); return 1; }
        if (!strcmp(key, "ReadOnly")) { lua_pushboolean(L, syn->isReadOnly()); return 1; }
        if (!strcmp(key, "SelEnd")) { lua_pushinteger(L, selectionStart(w) + selectionLength(w)); return 1; }
        if (!strcmp(key, "Gutter")) {   // CE's Gutter: its width, shown always here
            lua_createtable(L, 0, 2);
            lua_pushinteger(L, syn->gutterWidth()); lua_setfield(L, -2, "Width");
            lua_pushboolean(L, true); lua_setfield(L, -2, "Visible");
            return 1;
        }
        static const struct { const char* name; lua_CFunction f; } synMethods[] = {
            {"CopyToClipboard", l_ctl_copy}, {"CutToClipboard", l_ctl_cut}, {"PasteFromClipboard", l_ctl_paste},
            {"SelectAll", l_ctl_selectAll}, {"ClearSelection", l_ctl_clearSelection}, {"Undo", l_syn_undo},
            {"Redo", l_syn_redo}, {"ClearUndo", l_syn_clearUndo}, {"MarkTextAsSaved", l_syn_markSaved}};
        for (const auto& m : synMethods)
            if (!strcmp(key, m.name)) return widgetMethod(L, m.f);
    }
    if (isTextControl(w)) {
        if (!strcmp(key, "SelStart")) { lua_pushinteger(L, selectionStart(w)); return 1; }
        if (!strcmp(key, "SelLength")) { lua_pushinteger(L, selectionLength(w)); return 1; }
        if (!strcmp(key, "SelText")) {
            QString text;
            if (auto* e = qobject_cast<QLineEdit*>(w)) text = e->selectedText();
            else text = qobject_cast<QPlainTextEdit*>(w)->textCursor().selectedText().replace(QChar(0x2029), '\n');
            lua_pushstring(L, text.toUtf8().constData());
            return 1;
        }
        if (!strcmp(key, "CaretPos")) {
            lua_createtable(L, 0, 2);
            int x = 0, y = 0;
            if (auto* e = qobject_cast<QLineEdit*>(w)) x = e->cursorPosition();
            else {
                const QTextCursor c = qobject_cast<QPlainTextEdit*>(w)->textCursor();
                x = c.positionInBlock();
                y = c.blockNumber();
            }
            lua_pushinteger(L, x); lua_setfield(L, -2, "x");
            lua_pushinteger(L, y); lua_setfield(L, -2, "y");
            return 1;
        }
        static const struct { const char* name; lua_CFunction f; } methods[] = {
            {"selectAll", l_ctl_selectAll}, {"selectText", l_ctl_selectAll}, {"select", l_ctl_selectAll},
            {"clearSelection", l_ctl_clearSelection}, {"copyToClipboard", l_ctl_copy},
            {"cutToClipboard", l_ctl_cut}, {"pasteFromClipboard", l_ctl_paste}, {"append", l_ctl_append}};
        for (const auto& m : methods)
            if (!strcmp(key, m.name)) return widgetMethod(L, m.f);
    }
    if (auto* e = qobject_cast<QLineEdit*>(w); e && !strcmp(key, "PasswordChar")) {
        const QString c = w->property("cePasswordChar").toString();
        lua_pushstring(L, e->echoMode() == QLineEdit::Normal ? "" : (c.isEmpty() ? "*" : c.toUtf8().constData()));
        return 1;
    }
    if (auto* m = qobject_cast<QPlainTextEdit*>(w)) {
        if (!strcmp(key, "WordWrap")) { lua_pushboolean(L, m->lineWrapMode() != QPlainTextEdit::NoWrap); return 1; }
        if (!strcmp(key, "WantTabs")) { lua_pushboolean(L, !m->tabChangesFocus()); return 1; }
        if (!strcmp(key, "WantReturns")) {
            const QVariant v = w->property("ceKept_WantReturns");
            lua_pushboolean(L, !v.isValid() || v.toBool());
            return 1;
        }
        if (!strcmp(key, "Scrollbars")) {
            const QVariant v = w->property("ceScrollbars");
            lua_pushinteger(L, v.isValid() ? v.toInt() : 0);
            return 1;
        }
    }
    if (auto* cb = qobject_cast<QCheckBox*>(w)) {
        if (!strcmp(key, "State")) {
            const Qt::CheckState s = cb->checkState();
            lua_pushinteger(L, s == Qt::Checked ? 1 : s == Qt::PartiallyChecked ? 2 : 0);
            return 1;
        }
        if (!strcmp(key, "AllowGrayed")) { lua_pushboolean(L, cb->isTristate()); return 1; }
    }
    if (auto* list = qobject_cast<QListWidget*>(w)) {
        if (!strcmp(key, "MultiSelect")) { lua_pushboolean(L, list->selectionMode() == QAbstractItemView::MultiSelection || list->selectionMode() == QAbstractItemView::ExtendedSelection); return 1; }
        if (!strcmp(key, "selectAll")) return widgetMethod(L, l_ctl_selectAll);
        if (!strcmp(key, "clearSelection")) return widgetMethod(L, l_ctl_clearSelection);
    }
    if (auto* combo = qobject_cast<QComboBox*>(w); combo && !strcmp(key, "DroppedDown")) {
        lua_pushboolean(L, combo->view() && combo->view()->isVisible());
        return 1;
    }
    if (auto* tree = qobject_cast<QTreeWidget*>(w)) {
        static const struct { const char* name; lua_CFunction f; } methods[] = {
            {"fullExpand", l_tree_fullExpand}, {"fullCollapse", l_tree_fullCollapse},
            {"beginUpdate", l_ctl_beginUpdate}, {"endUpdate", l_ctl_endUpdate},
            {"saveToFile", ce::guardFileWrite<l_tree_saveToFile>}, {"loadFromFile", l_tree_loadFromFile}};
        for (const auto& m : methods)
            if (!strcmp(key, m.name)) return widgetMethod(L, m.f);
        (void)tree;
    }
    if (!strcmp(key, "Alignment") && (qobject_cast<QLineEdit*>(w) || qobject_cast<QLabel*>(w) || w->property("cePanel").toBool())) {
        Qt::Alignment a = Qt::AlignCenter;
        if (auto* e = qobject_cast<QLineEdit*>(w)) a = e->alignment();
        else if (auto* label = qobject_cast<QLabel*>(w)) a = label->alignment();
        else if (w->property("ceAlignment").isValid()) a = Qt::Alignment(w->property("ceAlignment").toInt());
        // taLeftJustify 0, taRightJustify 1, taCenter 2
        lua_pushinteger(L, a & Qt::AlignHCenter ? 2 : a & Qt::AlignRight ? 1 : 0);
        return 1;
    }
    if (auto* bar = qobject_cast<QProgressBar*>(w)) {
        if (!strcmp(key, "Step")) { const QVariant v = bar->property("ceStep"); lua_pushinteger(L, v.isValid() ? v.toInt() : 10); return 1; }
        if (!strcmp(key, "stepIt")) return widgetMethod(L, l_ctl_stepIt);
        if (!strcmp(key, "stepBy")) return widgetMethod(L, l_ctl_stepBy);
        if (!strcmp(key, "setPosition2")) return widgetMethod(L, l_ctl_setPosition2);
    }
    if (auto* tabs = qobject_cast<QTabWidget*>(w)) {
        if (!strcmp(key, "ShowTabs")) { lua_pushboolean(L, tabs->tabBar()->isVisible() || !tabs->property("ceHideTabs").toBool()); return 1; }
        if (!strcmp(key, "tabRect")) return widgetMethod(L, l_ctl_tabRect);
        // Page[i]: the tab sheet at i.
        if (!strcmp(key, "Page")) {
            lua_newtable(L);
            lua_newtable(L);
            lua_pushvalue(L, 1);
            lua_pushcclosure(L, [](lua_State* S) -> int {
                auto* t = qobject_cast<QTabWidget*>(liveWidget(S, lua_upvalueindex(1)));
                const lua_Integer i = lua_tointeger(S, 2);
                if (t && i >= 0 && i < t->count()) pushWidget(S, t->widget(static_cast<int>(i)));
                else lua_pushnil(S);
                return 1;
            }, 1);
            lua_setfield(L, -2, "__index");
            lua_setmetatable(L, -2);
            return 1;
        }
    }
    if (!strcmp(key, "AlphaBlend")) { lua_pushboolean(L, w->property("ceAlphaBlend").toBool()); return 1; }
    if (!strcmp(key, "AlphaBlendValue")) {
        const QVariant v = w->property("ceAlphaBlendValue");
        lua_pushinteger(L, v.isValid() ? v.toInt() : 255);
        return 1;
    }
    if (!strcmp(key, "AllowDropFiles")) { lua_pushboolean(L, w->property("ceKept_AllowDropFiles").toBool()); return 1; }
    if (!strcmp(key, "DefaultControl") || !strcmp(key, "CancelControl")) {
        auto* target = qobject_cast<QWidget*>(w->property(QByteArray("ce") + key).value<QObject*>());
        if (target) pushWidget(L, target);
        else lua_pushnil(L);
        return 1;
    }
    if (!strcmp(key, "FormState")) { lua_pushinteger(L, 0); return 1; }
    if (!strcmp(key, "Handle")) { lua_pushinteger(L, static_cast<lua_Integer>(reinterpret_cast<quintptr>(w))); return 1; }
    if (const KeptOption* option = keptOption(key)) { pushKept(L, w, *option); return 1; }

    if (!strcmp(key, "RGBColor")) {   // Color as 0xRRGGBB
        const QColor c = w->palette().color(QPalette::Window);
        lua_pushinteger(L, (c.red() << 16) | (c.green() << 8) | c.blue());
        return 1;
    }
    static const struct { const char* name; lua_CFunction f; } methods[] = {
        {"clientToScreen", l_ctl_clientToScreen}, {"screenToClient", l_ctl_screenToClient},
        {"getSize", l_ctl_getSize}, {"setSize", l_ctl_setSize},
        {"getControlAtPos", l_ctl_getControlAtPos}, {"getControlIndex", l_ctl_getControlIndex},
        {"setControlIndex", l_ctl_setControlIndex}, {"performTab", l_ctl_performTab},
        {"reAlign", l_ctl_reAlign}, {"disableAlign", l_ctl_noop}, {"enableAlign", l_ctl_noop},
        {"beginUpdateBounds", l_ctl_noop}, {"endUpdateBounds", l_ctl_noop},
        // Windows window shapes and layered windows: accepted, no effect on Linux.
        {"setLayeredAttributes", l_ctl_noop}, {"setShape", l_ctl_noop}, {"fixDPI", l_ctl_noop},
        {"dragNow", l_ctl_dragNow}, {"saveFormPosition", l_ctl_saveFormPosition},
        {"registerFirstShowCallback", l_ctl_registerFirstShowCallback}, {"registerCreateCallback", l_ctl_registerCreateCallback},
        {"unregisterFirstShowCallback", l_ctl_unregisterFirstShowCallback}, {"unregisterCreateCallback", l_ctl_unregisterCreateCallback},
        {"loadFormPosition", l_ctl_loadFormPosition}};
    for (const auto& m : methods)
        if (!strcmp(key, m.name)) return widgetMethod(L, m.f);
    return -1;
}

// Members set here: false when `key` is not one of them.
static bool controlMemberNewIndex(lua_State* L, QWidget* w, const char* key) {
    if (isFilterEvent(key) || isPlainDblClick(w, key)) {
        setFilterEvent(L, w, key);
        return true;
    }
    if (auto* syn = dynamic_cast<ce::gui::CodeEditor*>(w); syn && w->property("ceSynEdit").isValid()) {
        if (!strcmp(key, "ReadOnly")) { syn->setReadOnly(lua_toboolean(L, 3)); return true; }
        if (!strcmp(key, "SelEnd")) {
            const int end = static_cast<int>(luaL_checkinteger(L, 3)), start = selectionStart(w);
            selectRange(w, std::min(start, end), std::abs(end - start));
            return true;
        }
    }
    if (isTextControl(w)) {
        if (!strcmp(key, "SelStart")) {
            const int start = static_cast<int>(luaL_checkinteger(L, 3));
            selectRange(w, start, 0);
            return true;
        }
        if (!strcmp(key, "SelLength")) {
            const int length = static_cast<int>(luaL_checkinteger(L, 3));
            selectRange(w, selectionStart(w), length);
            return true;
        }
        if (!strcmp(key, "SelText")) {
            const char* text = luaL_checkstring(L, 3);
            if (auto* e = qobject_cast<QLineEdit*>(w)) e->insert(QString::fromUtf8(text));
            else qobject_cast<QPlainTextEdit*>(w)->insertPlainText(QString::fromUtf8(text));
            return true;
        }
    }
    if (auto* e = qobject_cast<QLineEdit*>(w); e && !strcmp(key, "PasswordChar")) {
        // A string ("*") or a character code (42); "" or 0 shows the text.
        QString c;
        if (lua_type(L, 3) == LUA_TNUMBER) {
            const lua_Integer code = lua_tointeger(L, 3);
            if (code > 0 && code < 0x110000) c = QString::fromUcs4(reinterpret_cast<const char32_t*>(&code), 1);
        } else {
            c = QString::fromUtf8(luaL_checkstring(L, 3)).left(1);
            if (c == QChar(0)) c.clear();
        }
        e->setEchoMode(c.isEmpty() ? QLineEdit::Normal : QLineEdit::Password);
        w->setProperty("cePasswordChar", c);
        return true;
    }
    if (auto* m = qobject_cast<QPlainTextEdit*>(w)) {
        if (!strcmp(key, "WordWrap")) {
            m->setLineWrapMode(lua_toboolean(L, 3) ? QPlainTextEdit::WidgetWidth : QPlainTextEdit::NoWrap);
            return true;
        }
        if (!strcmp(key, "WantTabs")) { m->setTabChangesFocus(!lua_toboolean(L, 3)); return true; }
        if (!strcmp(key, "WantReturns")) {
            w->setProperty("ceKept_WantReturns", static_cast<bool>(lua_toboolean(L, 3)));
            watchControlEvents(w);
            return true;
        }
        if (!strcmp(key, "Scrollbars")) {
            const int value = static_cast<int>(luaL_checkinteger(L, 3));
            if (value < 0 || value > 7) luaL_error(L, "Scrollbars takes 0 to 7");
            setScrollbars(m, value);
            return true;
        }
    }
    if (auto* cb = qobject_cast<QCheckBox*>(w)) {
        if (!strcmp(key, "State")) {
            const lua_Integer s = luaL_checkinteger(L, 3);   // cbUnchecked 0, cbChecked 1, cbGrayed 2
            if (s == 2) cb->setTristate(true);
            cb->setCheckState(s == 1 ? Qt::Checked : s == 2 ? Qt::PartiallyChecked : Qt::Unchecked);
            return true;
        }
        if (!strcmp(key, "AllowGrayed")) { cb->setTristate(lua_toboolean(L, 3)); return true; }
        if (!strcmp(key, "onChange")) {
            lua_pushcfunction(L, widget_newindex);
            lua_pushvalue(L, 1);
            lua_pushstring(L, "OnChange");
            lua_pushvalue(L, 3);
            lua_call(L, 3, 0);
            return true;
        }
    }
    if (auto* list = qobject_cast<QListWidget*>(w); list && !strcmp(key, "MultiSelect")) {
        list->setSelectionMode(lua_toboolean(L, 3) ? QAbstractItemView::ExtendedSelection : QAbstractItemView::SingleSelection);
        return true;
    }
    if (auto* combo = qobject_cast<QComboBox*>(w); combo && !strcmp(key, "DroppedDown")) {
        if (lua_toboolean(L, 3)) combo->showPopup();
        else combo->hidePopup();
        return true;
    }
    if (!strcmp(key, "Alignment") && (qobject_cast<QLineEdit*>(w) || qobject_cast<QLabel*>(w) || w->property("cePanel").toBool())) {
        const lua_Integer value = luaL_checkinteger(L, 3);
        const Qt::Alignment h = value == 1 ? Qt::AlignRight : value == 2 ? Qt::AlignHCenter : Qt::AlignLeft;
        if (auto* e = qobject_cast<QLineEdit*>(w)) e->setAlignment(h | Qt::AlignVCenter);
        else if (auto* label = qobject_cast<QLabel*>(w)) label->setAlignment(h | Qt::AlignVCenter);
        else w->setProperty("ceAlignment", static_cast<int>(h | Qt::AlignVCenter));
        return true;
    }
    if (!strcmp(key, "AlphaBlend") || !strcmp(key, "AlphaBlendValue")) {
        if (key[10] == 'V') {
            const lua_Integer value = luaL_checkinteger(L, 3);
            w->setProperty("ceAlphaBlendValue", static_cast<int>(std::clamp<lua_Integer>(value, 0, 255)));
        } else {
            w->setProperty("ceAlphaBlend", static_cast<bool>(lua_toboolean(L, 3)));
        }
        const QVariant v = w->property("ceAlphaBlendValue");
        const int alpha = v.isValid() ? v.toInt() : 255;
        if (w->isWindow()) w->setWindowOpacity(w->property("ceAlphaBlend").toBool() ? alpha / 255.0 : 1.0);
        return true;
    }
    if (!strcmp(key, "AllowDropFiles")) {
        const bool on = lua_toboolean(L, 3);
        w->setProperty("ceKept_AllowDropFiles", on);
        w->setAcceptDrops(on);
        if (on) watchControlEvents(w);
        return true;
    }
    if (!strcmp(key, "DefaultControl") || !strcmp(key, "CancelControl")) {
        QWidget* target = lua_isnil(L, 3) ? nullptr : liveWidget(L, 3);
        const QByteArray property = QByteArray("ce") + key;
        if (key[0] == 'D') {
            if (auto* old = qobject_cast<QPushButton*>(w->property(property.constData()).value<QObject*>())) old->setDefault(false);
            if (auto* button = qobject_cast<QPushButton*>(target)) button->setDefault(true);
        } else if (target) {
            watchControlEvents(w);
        }
        w->setProperty(property.constData(), QVariant::fromValue<QObject*>(target));
        return true;
    }
    if (!strcmp(key, "BorderStyle")) {
        // bsNone 0, bsSingle 1, bsSizeable 2, bsDialog 3, bsToolWindow 4, bsSizeToolWin 5
        const lua_Integer style = lua_type(L, 3) == LUA_TSTRING ? (strstr(lua_tostring(L, 3), "None") ? 0 : 2)
                                                                : luaL_checkinteger(L, 3);
        w->setProperty("ceKept_BorderStyle", static_cast<qlonglong>(style));
        if (w->isWindow()) {
            const bool visible = w->isVisible();
            w->setWindowFlag(Qt::FramelessWindowHint, style == 0);
            if (visible) w->show();
        }
        return true;
    }
    if (auto* bar = qobject_cast<QProgressBar*>(w); bar && !strcmp(key, "Step")) {
        bar->setProperty("ceStep", static_cast<int>(luaL_checkinteger(L, 3)));
        return true;
    }
    if (auto* tabs = qobject_cast<QTabWidget*>(w); tabs && !strcmp(key, "ShowTabs")) {
        const bool show = lua_toboolean(L, 3);
        tabs->setProperty("ceHideTabs", !show);
        tabs->tabBar()->setVisible(show);
        return true;
    }
    if (!strcmp(key, "RGBColor")) {
        const lua_Integer rgb = luaL_checkinteger(L, 3);
        QPalette palette = w->palette();
        palette.setColor(QPalette::Window, QColor(int(rgb >> 16) & 0xFF, int(rgb >> 8) & 0xFF, int(rgb) & 0xFF));
        w->setPalette(palette);
        w->setAutoFillBackground(true);
        return true;
    }
    if (const KeptOption* option = keptOption(key)) {
        setKept(L, w, key, 3);
        (void)option;
        return true;
    }
    return false;
}

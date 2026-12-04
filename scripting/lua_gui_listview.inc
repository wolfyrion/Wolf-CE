// Included by lua_gui.cpp: Cheat Engine's TListView. A QTreeWidget without
// tree lines (the "ceListView" property tells it from a Treeview), with
// Columns (TListColumns of TListColumn) and Items (TListItems of TListItem,
// each with Caption and SubItems, the text of the next columns).
// ViewStyle vsReport (3) shows the column headers.
//
// Lua here is C: every argument is read before a Qt value is built.

namespace {

const char* const LISTITEMS_MT = "CEListItems";
const char* const LISTITEM_MT = "CEListItem";
const char* const LISTCOLUMNS_MT = "CEListColumns";
const char* const LISTCOLUMN_MT = "CEListColumn";
const char* const LISTSUBITEMS_MT = "CEListSubItems";

// What every list view userdata holds: its view, and an item or a column.
struct LuaListRef {
    QPointer<QTreeWidget> view;
    QTreeWidgetItem* item = nullptr;   // a ListItem / SubItems
    int column = -1;                   // a ListColumn
};

bool isListView(QWidget* w) { return w && w->property("ceListView").toBool(); }

LuaListRef* checkListRef(lua_State* L, int idx, const char* mt) {
    auto* ref = static_cast<LuaListRef*>(luaL_checkudata(L, idx, mt));
    if (!ref->view) luaL_error(L, "the list view has been destroyed");
    return ref;
}

QTreeWidgetItem* liveListItem(lua_State* L, int idx, const char* mt) {
    auto* ref = checkListRef(L, idx, mt);
    if (!ref->item || !liveTreeItems().count(ref->item) || ref->item->treeWidget() != ref->view)
        luaL_error(L, "the list item has been deleted");
    return ref->item;
}

void pushListRef(lua_State* L, const char* mt, QTreeWidget* view, QTreeWidgetItem* item, int column);

// setX(v) on an item or a column: its __newindex with "X".
bool pushSetter(lua_State* L, const char* key) {
    if (strncmp(key, "set", 3) || !(key[3] >= 'A' && key[3] <= 'Z')) return false;
    lua_pushvalue(L, 1);
    lua_pushstring(L, key + 3);
    lua_pushcclosure(L, [](lua_State* S) -> int {
        if (lua_gettop(S) >= 1 && lua_rawequal(S, 1, lua_upvalueindex(1))) lua_remove(S, 1);
        lua_settop(S, 1);
        lua_pushvalue(S, lua_upvalueindex(1));
        lua_pushvalue(S, lua_upvalueindex(2));
        lua_rotate(S, 1, 2);   // object, name, value
        if (!lua_getmetatable(S, 1)) return 0;
        lua_getfield(S, -1, "__newindex");
        lua_remove(S, -2);
        lua_insert(S, 1);
        lua_call(S, 3, 0);
        return 0;
    }, 2);
    return true;
}

// displayRect(): where the item (or its sub-item `column`) is shown.
int pushRectOf(lua_State* L, const QRect& r) {
    lua_createtable(L, 0, 4);
    lua_pushinteger(L, r.left()); lua_setfield(L, -2, "Left");
    lua_pushinteger(L, r.top()); lua_setfield(L, -2, "Top");
    lua_pushinteger(L, r.right() + 1); lua_setfield(L, -2, "Right");
    lua_pushinteger(L, r.bottom() + 1); lua_setfield(L, -2, "Bottom");
    return 1;
}

int listMethod(lua_State* L, lua_CFunction f) {
    // Bound to the object at index 1: item.delete() and item:delete() alike.
    lua_pushvalue(L, 1);
    lua_pushcfunction(L, f);
    lua_pushcclosure(L, [](lua_State* S) -> int {
        if (lua_gettop(S) == 0 || !lua_rawequal(S, 1, lua_upvalueindex(1))) {
            lua_pushvalue(S, lua_upvalueindex(1));
            lua_insert(S, 1);
        }
        lua_pushvalue(S, lua_upvalueindex(2));
        lua_insert(S, 1);
        lua_call(S, lua_gettop(S) - 1, LUA_MULTRET);
        return lua_gettop(S);
    }, 2);
    return 1;
}

void ensureColumns(QTreeWidget* view, int count) {
    if (view->columnCount() < count) view->setColumnCount(count);
}

// ── Items ──

int listitems_add(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTITEMS_MT);
    auto* item = new LuaTreeItem(ref->view.data());
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    if (lua_type(L, 2) == LUA_TSTRING) item->setText(0, QString::fromUtf8(lua_tostring(L, 2)));   // Items.add('text'), as before
    if (ref->view->property("ceCheckboxes").toBool()) item->setCheckState(0, Qt::Unchecked);
    pushListRef(L, LISTITEM_MT, ref->view, item, -1);
    return 1;
}
int listitems_insert(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTITEMS_MT);
    const lua_Integer at = luaL_checkinteger(L, 2);
    auto* item = new LuaTreeItem(static_cast<QTreeWidget*>(nullptr));
    const int count = ref->view->topLevelItemCount();
    ref->view->insertTopLevelItem(static_cast<int>(std::clamp<lua_Integer>(at, 0, count)), item);
    pushListRef(L, LISTITEM_MT, ref->view, item, -1);
    return 1;
}
int listitems_clear(lua_State* L) {
    checkListRef(L, 1, LISTITEMS_MT)->view->clear();
    return 0;
}
int listitems_delete(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTITEMS_MT);
    const lua_Integer at = luaL_checkinteger(L, 2);
    if (at >= 0 && at < ref->view->topLevelItemCount()) delete ref->view->takeTopLevelItem(static_cast<int>(at));
    return 0;
}
int listitems_getItem(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTITEMS_MT);
    const lua_Integer at = luaL_checkinteger(L, 2);
    if (at < 0 || at >= ref->view->topLevelItemCount()) { lua_pushnil(L); return 1; }
    pushListRef(L, LISTITEM_MT, ref->view, ref->view->topLevelItem(static_cast<int>(at)), -1);
    return 1;
}
int listitems_getCount(lua_State* L) {
    lua_pushinteger(L, checkListRef(L, 1, LISTITEMS_MT)->view->topLevelItemCount());
    return 1;
}
int listview_beginUpdate(lua_State* L) {
    auto* ref = static_cast<LuaListRef*>(lua_touserdata(L, 1));
    QWidget* view = ref && luaL_testudata(L, 1, LISTITEMS_MT) ? static_cast<QWidget*>(ref->view.data()) : liveWidget(L, 1);
    if (view) view->setUpdatesEnabled(false);
    return 0;
}
int listview_endUpdate(lua_State* L) {
    auto* ref = static_cast<LuaListRef*>(lua_touserdata(L, 1));
    QWidget* view = ref && luaL_testudata(L, 1, LISTITEMS_MT) ? static_cast<QWidget*>(ref->view.data()) : liveWidget(L, 1);
    if (view) view->setUpdatesEnabled(true);
    return 0;
}

int listitems_index(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTITEMS_MT);
    if (lua_type(L, 2) == LUA_TNUMBER) {   // Items[i]
        const lua_Integer at = lua_tointeger(L, 2);
        if (at < 0 || at >= ref->view->topLevelItemCount()) { lua_pushnil(L); return 1; }
        pushListRef(L, LISTITEM_MT, ref->view, ref->view->topLevelItem(static_cast<int>(at)), -1);
        return 1;
    }
    const char* key = luaL_checkstring(L, 2);
    if (!strcmp(key, "Count")) { lua_pushinteger(L, ref->view->topLevelItemCount()); return 1; }
    if (!strcmp(key, "Item")) {   // Items.Item[i]
        lua_pushvalue(L, 1);
        return 1;
    }
    static const struct { const char* name; lua_CFunction f; } methods[] = {
        {"add", listitems_add}, {"Add", listitems_add}, {"insert", listitems_insert}, {"clear", listitems_clear},
        {"Clear", listitems_clear}, {"delete", listitems_delete}, {"Delete", listitems_delete},
        {"getItem", listitems_getItem}, {"getCount", listitems_getCount},
        {"beginUpdate", listview_beginUpdate}, {"endUpdate", listview_endUpdate}};
    for (const auto& m : methods)
        if (!strcmp(key, m.name)) return listMethod(L, m.f);
    lua_pushnil(L);
    return 1;
}

// ── One item ──

int listitem_delete(lua_State* L) {
    delete liveListItem(L, 1, LISTITEM_MT);
    return 0;
}
int listitem_makeVisible(lua_State* L) {
    auto* item = liveListItem(L, 1, LISTITEM_MT);
    item->treeWidget()->scrollToItem(item);
    return 0;
}

int listitem_displayRect(lua_State* L) {
    auto* item = liveListItem(L, 1, LISTITEM_MT);
    return pushRectOf(L, item->treeWidget()->visualItemRect(item));
}
int listitem_displayRectSubItem(lua_State* L) {
    auto* item = liveListItem(L, 1, LISTITEM_MT);
    const int column = static_cast<int>(luaL_checkinteger(L, 2));
    auto* view = item->treeWidget();
    QRect r = view->visualItemRect(item);
    if (column >= 0 && column < view->columnCount()) {
        r.setLeft(view->header()->sectionViewportPosition(column));
        r.setWidth(view->columnWidth(column));
    }
    return pushRectOf(L, r);
}

int listitem_index(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTITEM_MT);
    auto* item = liveListItem(L, 1, LISTITEM_MT);
    const char* key = luaL_checkstring(L, 2);
    if (pushSetter(L, key)) return 1;
    if (!strcmp(key, "displayRect")) return listMethod(L, listitem_displayRect);
    if (!strcmp(key, "displayRectSubItem")) return listMethod(L, listitem_displayRectSubItem);
    std::string name = key;
    if (name.size() > 3 && (name.compare(0, 3, "get") == 0) && std::isupper(static_cast<unsigned char>(name[3]))) name = name.substr(3);
    if (name != key) {   // getX(): the property as a function
        // getX(): the property as a function.
        lua_pushstring(L, name.c_str());
        lua_pushvalue(L, 1);
        lua_pushcclosure(L, [](lua_State* S) -> int {
            lua_settop(S, 0);   // item.getCaption() and item:getCaption() alike
            lua_pushvalue(S, lua_upvalueindex(2));
            lua_pushvalue(S, lua_upvalueindex(1));
            return listitem_index(S);
        }, 2);
        return 1;
    }
    if (name == "Caption") { lua_pushstring(L, item->text(0).toUtf8().constData()); return 1; }
    if (name == "SubItems") { pushListRef(L, LISTSUBITEMS_MT, ref->view, item, -1); return 1; }
    if (name == "Index") { lua_pushinteger(L, ref->view->indexOfTopLevelItem(item)); return 1; }
    if (name == "Selected") { lua_pushboolean(L, item->isSelected()); return 1; }
    if (name == "Checked") { lua_pushboolean(L, item->checkState(0) == Qt::Checked); return 1; }
    if (name == "Data") { lua_pushinteger(L, item->data(0, Qt::UserRole + 7).toLongLong()); return 1; }
    if (name == "ImageIndex" || name == "StateIndex") {
        const QVariant v = item->data(0, name[0] == 'I' ? Qt::UserRole + 8 : Qt::UserRole + 9);
        lua_pushinteger(L, v.isValid() ? v.toLongLong() : -1);
        return 1;
    }
    if (name == "Owner" || name == "ListView") { pushWidget(L, ref->view); return 1; }
    if (!strcmp(key, "delete") || !strcmp(key, "Delete")) return listMethod(L, listitem_delete);
    if (!strcmp(key, "makeVisible")) return listMethod(L, listitem_makeVisible);
    lua_pushnil(L);
    return 1;
}

int listitem_newindex(lua_State* L) {
    auto* item = liveListItem(L, 1, LISTITEM_MT);
    const char* key = luaL_checkstring(L, 2);
    if (!strcmp(key, "Caption")) { const char* text = luaL_checkstring(L, 3); item->setText(0, QString::fromUtf8(text)); return 0; }
    if (!strcmp(key, "Selected")) { item->setSelected(lua_toboolean(L, 3)); if (lua_toboolean(L, 3)) item->treeWidget()->setCurrentItem(item); return 0; }
    if (!strcmp(key, "Checked")) { item->setCheckState(0, lua_toboolean(L, 3) ? Qt::Checked : Qt::Unchecked); return 0; }
    if (!strcmp(key, "Data")) { const lua_Integer v = luaL_checkinteger(L, 3); item->setData(0, Qt::UserRole + 7, static_cast<qlonglong>(v)); return 0; }
    if (!strcmp(key, "ImageIndex") || !strcmp(key, "StateIndex")) {
        const lua_Integer v = luaL_checkinteger(L, 3);
        item->setData(0, key[0] == 'I' ? Qt::UserRole + 8 : Qt::UserRole + 9, static_cast<qlonglong>(v));
        return 0;
    }
    return luaL_error(L, "the list item has no property '%s' to set", key);
}

// ── SubItems: the text of columns 1, 2, ... as a Strings object ──

int subitems_add(lua_State* L) {
    auto* item = liveListItem(L, 1, LISTSUBITEMS_MT);
    const char* text = luaL_checkstring(L, 2);
    auto* view = item->treeWidget();
    // The column after the last sub-item.
    const int next = item->data(0, Qt::UserRole + 5).toInt() + 1;
    ensureColumns(view, next + 1);
    item->setText(next, QString::fromUtf8(text));
    item->setData(0, Qt::UserRole + 5, next);
    lua_pushinteger(L, next - 1);
    return 1;
}
int subitems_clear(lua_State* L) {
    auto* item = liveListItem(L, 1, LISTSUBITEMS_MT);
    for (int c = 1; c < item->columnCount(); ++c) item->setText(c, QString());
    item->setData(0, Qt::UserRole + 5, 0);
    return 0;
}
int subitems_index(lua_State* L) {
    auto* item = liveListItem(L, 1, LISTSUBITEMS_MT);
    const int count = item->data(0, Qt::UserRole + 5).toInt();
    if (lua_type(L, 2) == LUA_TNUMBER) {   // SubItems[i]
        const lua_Integer at = lua_tointeger(L, 2);
        if (at < 0 || at >= count) { lua_pushnil(L); return 1; }
        lua_pushstring(L, item->text(static_cast<int>(at) + 1).toUtf8().constData());
        return 1;
    }
    const char* key = luaL_checkstring(L, 2);
    if (!strcmp(key, "Count")) { lua_pushinteger(L, count); return 1; }
    if (!strcmp(key, "Text")) {
        QStringList lines;
        for (int c = 1; c <= count; ++c) lines << item->text(c);
        lua_pushstring(L, lines.join("\n").toUtf8().constData());
        return 1;
    }
    if (!strcmp(key, "add") || !strcmp(key, "Add")) return listMethod(L, subitems_add);
    if (!strcmp(key, "clear") || !strcmp(key, "Clear")) return listMethod(L, subitems_clear);
    lua_pushnil(L);
    return 1;
}
int subitems_newindex(lua_State* L) {
    auto* item = liveListItem(L, 1, LISTSUBITEMS_MT);
    if (lua_type(L, 2) == LUA_TNUMBER) {   // SubItems[i] = text
        const lua_Integer at = lua_tointeger(L, 2);
        const char* text = luaL_checkstring(L, 3);
        if (at < 0 || at > 255) return luaL_error(L, "SubItems[%d]: out of range", static_cast<int>(at));
        const int column = static_cast<int>(at) + 1;
        ensureColumns(item->treeWidget(), column + 1);
        item->setText(column, QString::fromUtf8(text));
        if (item->data(0, Qt::UserRole + 5).toInt() < column) item->setData(0, Qt::UserRole + 5, column);
        return 0;
    }
    const char* key = luaL_checkstring(L, 2);
    if (!strcmp(key, "Text")) {
        const char* text = luaL_checkstring(L, 3);
        const QStringList lines = QString::fromUtf8(text).split('\n');
        for (int c = 1; c < item->columnCount(); ++c) item->setText(c, QString());
        ensureColumns(item->treeWidget(), static_cast<int>(lines.size()) + 1);
        for (int i = 0; i < lines.size(); ++i) item->setText(i + 1, lines[i]);
        item->setData(0, Qt::UserRole + 5, static_cast<int>(lines.size()));
        return 0;
    }
    return luaL_error(L, "SubItems has no property '%s' to set", key);
}

// ── Columns ──

void syncHeader(QTreeWidget* view) {
    const bool report = view->property("ceViewStyle").toInt() == 3;
    view->setHeaderHidden(!report || !view->property("ceShowColumnHeaders").value<bool>());
}

int listcolumns_add(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTCOLUMNS_MT);
    const int index = ref->view->property("ceColumns").toInt();
    ref->view->setProperty("ceColumns", index + 1);
    ensureColumns(ref->view, index + 1);
    auto* header = ref->view->headerItem();
    header->setText(index, QString());
    pushListRef(L, LISTCOLUMN_MT, ref->view, nullptr, index);
    return 1;
}
int listcolumns_clear(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTCOLUMNS_MT);
    ref->view->setProperty("ceColumns", 0);
    ref->view->setColumnCount(1);
    ref->view->headerItem()->setText(0, QString());
    return 0;
}
// Columns.delete(i): the column and its text in every row; the later
// columns move one to the left, as in CE.
int listcolumns_delete(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTCOLUMNS_MT);
    QTreeWidget* view = ref->view;
    const int count = view->property("ceColumns").toInt();
    const lua_Integer at = luaL_checkinteger(L, 2);
    if (at < 0 || at >= count) return luaL_error(L, "Columns.delete: no column %d", static_cast<int>(at));
    auto shift = [&](QTreeWidgetItem* item) {
        for (int c = static_cast<int>(at); c + 1 < count; ++c) item->setText(c, item->text(c + 1));
        item->setText(count - 1, QString());
    };
    shift(view->headerItem());
    for (QTreeWidgetItemIterator it(view); *it; ++it) shift(*it);
    for (int c = static_cast<int>(at); c + 1 < count; ++c) view->setColumnWidth(c, view->columnWidth(c + 1));
    view->setProperty("ceColumns", count - 1);
    view->setColumnCount(std::max(1, count - 1));
    return 0;
}
int listcolumns_getColumn(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTCOLUMNS_MT);
    const lua_Integer at = luaL_checkinteger(L, 2);
    if (at < 0 || at >= ref->view->property("ceColumns").toInt()) { lua_pushnil(L); return 1; }
    pushListRef(L, LISTCOLUMN_MT, ref->view, nullptr, static_cast<int>(at));
    return 1;
}
// setColumn(index, column): column `index` takes the caption, width,
// visibility and settings of the given column (CE: "use add instead").
int listcolumns_setColumn(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTCOLUMNS_MT);
    const lua_Integer index = luaL_checkinteger(L, 2);
    auto* from = checkListRef(L, 3, LISTCOLUMN_MT);
    const int count = ref->view->property("ceColumns").toInt();
    if (index < 0 || index >= count) return luaL_error(L, "setColumn: no column %d", static_cast<int>(index));
    const int to = static_cast<int>(index), source = from->column;
    if (from->view == ref->view && source == to) return 0;
    ref->view->headerItem()->setText(to, from->view->headerItem()->text(source));
    ref->view->setColumnWidth(to, from->view->columnWidth(source));
    ref->view->setColumnHidden(to, from->view->isColumnHidden(source));
    for (const char* key : {"AutoSize", "Alignment", "MinWidth", "MaxWidth"})
        ref->view->setProperty(("ceColumn" + std::to_string(to) + key).c_str(),
                               from->view->property(("ceColumn" + std::to_string(source) + key).c_str()));
    return 0;
}
int listcolumns_index(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTCOLUMNS_MT);
    if (lua_type(L, 2) == LUA_TNUMBER) {
        lua_pushcfunction(L, listcolumns_getColumn);
        lua_pushvalue(L, 1);
        lua_pushvalue(L, 2);
        lua_call(L, 2, 1);
        return 1;
    }
    const char* key = luaL_checkstring(L, 2);
    if (!strcmp(key, "Count")) { lua_pushinteger(L, ref->view->property("ceColumns").toInt()); return 1; }
    if (!strcmp(key, "Items") || !strcmp(key, "Item") || !strcmp(key, "Columns")) { lua_pushvalue(L, 1); return 1; }
    if (!strcmp(key, "getCount") || !strcmp(key, "GetCount"))
        return listMethod(L, [](lua_State* S) -> int {
            lua_pushinteger(S, checkListRef(S, 1, LISTCOLUMNS_MT)->view->property("ceColumns").toInt());
            return 1;
        });
    static const struct { const char* name; lua_CFunction f; } methods[] = {
        {"add", listcolumns_add}, {"Add", listcolumns_add}, {"clear", listcolumns_clear}, {"Clear", listcolumns_clear},
        {"getColumn", listcolumns_getColumn}, {"setColumn", listcolumns_setColumn},
        {"delete", listcolumns_delete}, {"Delete", listcolumns_delete}};
    for (const auto& m : methods)
        if (!strcmp(key, m.name)) return listMethod(L, m.f);
    lua_pushnil(L);
    return 1;
}

int listcolumn_index(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTCOLUMN_MT);
    const char* key = luaL_checkstring(L, 2);
    if (pushSetter(L, key)) return 1;
    std::string name = key;
    if (name.size() > 3 && name.compare(0, 3, "get") == 0 && std::isupper(static_cast<unsigned char>(name[3]))) name = name.substr(3);
    const int column = ref->column;
    if (name != key) {
        lua_pushstring(L, name.c_str());
        lua_pushvalue(L, 1);
        lua_pushcclosure(L, [](lua_State* S) -> int {
            lua_settop(S, 0);
            lua_pushvalue(S, lua_upvalueindex(2));
            lua_pushvalue(S, lua_upvalueindex(1));
            return listcolumn_index(S);
        }, 2);
        return 1;
    }
    // DisplayName (Collection items): the caption; ID: the column's number.
    if (name == "Caption" || name == "DisplayName") { lua_pushstring(L, ref->view->headerItem()->text(column).toUtf8().constData()); return 1; }
    if (name == "Width") { lua_pushinteger(L, ref->view->columnWidth(column)); return 1; }
    if (name == "Index" || name == "ID") { lua_pushinteger(L, column); return 1; }
    if (name == "Visible") { lua_pushboolean(L, !ref->view->isColumnHidden(column)); return 1; }
    if (name == "AutoSize" || name == "Alignment" || name == "MinWidth" || name == "MaxWidth") {
        const QVariant v = ref->view->property(("ceColumn" + std::to_string(column) + name).c_str());
        if (name == "AutoSize") lua_pushboolean(L, v.toBool());
        else lua_pushinteger(L, v.toLongLong());
        return 1;
    }
    lua_pushnil(L);
    return 1;
}
int listcolumn_newindex(lua_State* L) {
    auto* ref = checkListRef(L, 1, LISTCOLUMN_MT);
    const char* key = luaL_checkstring(L, 2);
    if (!strcasecmp(key, "AutoSize")) key = "AutoSize";   // CE writes setAutosize
    const int column = ref->column;
    if (!strcmp(key, "Caption")) { const char* text = luaL_checkstring(L, 3); ref->view->headerItem()->setText(column, QString::fromUtf8(text)); return 0; }
    if (!strcmp(key, "Width")) { const lua_Integer w = luaL_checkinteger(L, 3); ref->view->setColumnWidth(column, static_cast<int>(std::clamp<lua_Integer>(w, 0, 10000))); return 0; }
    if (!strcmp(key, "Visible")) { ref->view->setColumnHidden(column, !lua_toboolean(L, 3)); return 0; }
    if (!strcmp(key, "AutoSize") || !strcmp(key, "Alignment") || !strcmp(key, "MinWidth") || !strcmp(key, "MaxWidth")) {
        const qlonglong v = lua_isboolean(L, 3) ? lua_toboolean(L, 3) : luaL_checkinteger(L, 3);
        ref->view->setProperty(("ceColumn" + std::to_string(column) + key).c_str(), v);
        if (!strcmp(key, "AutoSize") && v) ref->view->resizeColumnToContents(column);
        return 0;
    }
    return luaL_error(L, "the list column has no property '%s' to set", key);
}

void pushListRef(lua_State* L, const char* mt, QTreeWidget* view, QTreeWidgetItem* item, int column) {
    auto* ref = static_cast<LuaListRef*>(lua_newuserdata(L, sizeof(LuaListRef)));
    new (ref) LuaListRef{view, item, column};
    if (luaL_newmetatable(L, mt)) {
        lua_CFunction index = nullptr, newindex = nullptr;
        if (mt == LISTITEMS_MT) index = listitems_index;
        else if (mt == LISTITEM_MT) { index = listitem_index; newindex = listitem_newindex; }
        else if (mt == LISTSUBITEMS_MT) { index = subitems_index; newindex = subitems_newindex; }
        else if (mt == LISTCOLUMNS_MT) index = listcolumns_index;
        else { index = listcolumn_index; newindex = listcolumn_newindex; }
        lua_pushcfunction(L, index);
        lua_setfield(L, -2, "__index");
        if (newindex) { lua_pushcfunction(L, newindex); lua_setfield(L, -2, "__newindex"); }
        lua_pushcfunction(L, [](lua_State* S) -> int {
            static_cast<LuaListRef*>(lua_touserdata(S, 1))->~LuaListRef();
            return 0;
        });
        lua_setfield(L, -2, "__gc");
        // Two references to one item or column are equal.
        lua_pushcfunction(L, [](lua_State* S) -> int {
            auto* a = static_cast<LuaListRef*>(lua_touserdata(S, 1));
            auto* b = static_cast<LuaListRef*>(lua_touserdata(S, 2));
            lua_pushboolean(S, a && b && a->view == b->view && a->item == b->item && a->column == b->column);
            return 1;
        });
        lua_setfield(L, -2, "__eq");
    }
    lua_setmetatable(L, -2);
}

int listview_getItemAt(lua_State* L) {
    auto* view = qobject_cast<QTreeWidget*>(liveWidget(L, 1));
    const int x = static_cast<int>(luaL_checkinteger(L, 2)), y = static_cast<int>(luaL_checkinteger(L, 3));
    QTreeWidgetItem* item = view ? view->itemAt(x, y) : nullptr;
    if (item) pushListRef(L, LISTITEM_MT, view, item, -1);
    else lua_pushnil(L);
    return 1;
}
int listview_clear(lua_State* L) {
    if (auto* view = qobject_cast<QTreeWidget*>(liveWidget(L, 1))) view->clear();
    return 0;
}

// The list view's events: OnClick(sender), OnDblClick(sender),
// OnSelectItem(sender, item, selected).
void invokeListEvent(QTreeWidget* view, const char* event, QTreeWidgetItem* item, bool selected) {
    const QVariant ref = view->property((QByteArray("ceLV_") + event).constData());
    if (!guiLuaState || !ref.isValid() || ce::longCallActive()) return;
    lua_State* L = guiLuaState;
    lua_rawgeti(L, LUA_REGISTRYINDEX, ref.toInt());
    pushWidget(L, view);
    int args = 1;
    if (!strcmp(event, "OnSelectItem")) {
        if (item) pushListRef(L, LISTITEM_MT, view, item, -1);
        else lua_pushnil(L);
        lua_pushboolean(L, selected);
        args = 3;
    }
    if (lua_pcall(L, args, 0, 0) != LUA_OK) {
        const char* err = lua_tostring(L, -1);
        std::fprintf(stderr, "[CE Lua GUI] callback error: %s\n", err ? err : "unknown error");
        ce::reportLuaCallbackError(err ? err : "unknown error");
        lua_pop(L, 1);
    }
}

} // namespace

static QTreeWidget* makeListView(QWidget* parent) {
    auto* view = new QTreeWidget(parent);
    view->setProperty("ceListView", true);
    view->setProperty("ceShowColumnHeaders", true);
    view->setRootIsDecorated(false);
    view->setItemsExpandable(false);
    view->setUniformRowHeights(true);
    view->setHeaderHidden(true);
    view->setColumnCount(1);
    view->header()->setStretchLastSection(false);   // CE's AutoWidthLastColumn is off at first
    QObject::connect(view, &QTreeWidget::itemClicked, view, [view]() { invokeListEvent(view, "OnClick", nullptr, false); });
    QObject::connect(view, &QTreeWidget::itemDoubleClicked, view, [view]() { invokeListEvent(view, "OnDblClick", nullptr, false); });
    QObject::connect(view, &QTreeWidget::currentItemChanged, view, [view](QTreeWidgetItem* now, QTreeWidgetItem*) {
        invokeListEvent(view, "OnSelectItem", now, now != nullptr);
    });
    return view;
}

// The list view's own members: >= 0 when `key` is one.
static int listViewIndex(lua_State* L, QWidget* w, const char* key) {
    auto* view = qobject_cast<QTreeWidget*>(w);
    if (!view || !isListView(w)) return -1;
    std::string name = key;
    // getItemAt is a method, not the getter of a property "ItemAt".
    const bool getter = name.size() > 3 && name.compare(0, 3, "get") == 0 && std::isupper(static_cast<unsigned char>(name[3])) &&
                        name != "getItemAt";
    if (getter) name = name.substr(3);
    auto property = [&]() -> int {
        if (name == "Items") { pushListRef(L, LISTITEMS_MT, view, nullptr, -1); return 1; }
        if (name == "Columns") { pushListRef(L, LISTCOLUMNS_MT, view, nullptr, -1); return 1; }
        if (name == "Selected") {
            if (auto* item = view->currentItem(); item && item->isSelected()) pushListRef(L, LISTITEM_MT, view, item, -1);
            else lua_pushnil(L);
            return 1;
        }
        if (name == "ItemIndex") {
            auto* item = view->currentItem();
            lua_pushinteger(L, item && item->isSelected() ? view->indexOfTopLevelItem(item) : -1);
            return 1;
        }
        if (name == "TopItem") {
            if (auto* item = view->itemAt(0, 0)) pushListRef(L, LISTITEM_MT, view, item, -1);
            else lua_pushnil(L);
            return 1;
        }
        if (name == "VisibleRowCount") {
            const int row = view->sizeHintForRow(0);
            lua_pushinteger(L, row > 0 ? view->viewport()->height() / row : 0);
            return 1;
        }
        if (name == "ViewStyle") { lua_pushinteger(L, view->property("ceViewStyle").toInt()); return 1; }
        if (name == "RowSelect") { lua_pushboolean(L, view->property("ceRowSelect").toBool()); return 1; }
        if (name == "GridLines" || name == "HideSelection" || name == "OwnerData" || name == "AutoWidthLastColumn") {
            lua_pushboolean(L, view->property(("ceLV" + name).c_str()).toBool());
            return 1;
        }
        if (name == "ReadOnly") { lua_pushboolean(L, true); return 1; }
        if (name == "MultiSelect") { lua_pushboolean(L, view->selectionMode() == QAbstractItemView::ExtendedSelection); return 1; }
        if (name == "Checkboxes") { lua_pushboolean(L, view->property("ceCheckboxes").toBool()); return 1; }
        if (name == "ShowColumnHeaders") { lua_pushboolean(L, view->property("ceShowColumnHeaders").toBool()); return 1; }
        if (name == "SelCount") { lua_pushinteger(L, view->selectedItems().size()); return 1; }
        if (name == "OnClick" || name == "OnDblClick" || name == "OnSelectItem" || name == "OnCustomDraw" ||
            name == "OnCustomDrawItem" || name == "OnCustomDrawSubItem" || name == "OnData") {
            const QVariant ref = view->property(("ceLV_" + name).c_str());
            if (ref.isValid()) lua_rawgeti(L, LUA_REGISTRYINDEX, ref.toInt());
            else lua_pushnil(L);
            return 1;
        }
        if (name == "SmallImages" || name == "LargeImages" || name == "StateImages") {
            const QVariant ref = view->property(("ceLV" + name).c_str());
            if (ref.isValid()) lua_rawgeti(L, LUA_REGISTRYINDEX, ref.toInt());
            else lua_pushnil(L);
            return 1;
        }
        return -1;
    };
    if (!getter) {
        if (int pushed = property(); pushed >= 0) return pushed;
        static const struct { const char* name; lua_CFunction f; } methods[] = {
            {"beginUpdate", listview_beginUpdate}, {"endUpdate", listview_endUpdate},
            {"getItemAt", listview_getItemAt}, {"clear", listview_clear}, {"Clear", listview_clear}};
        for (const auto& m : methods)
            if (!strcmp(key, m.name)) { lua_pushcfunction(L, m.f); return 1; }   // bound by widget_index
        return -1;
    }
    // getX(): run the property now, as a function result.
    const int top = lua_gettop(L);
    if (property() < 0) { lua_settop(L, top); return -1; }
    lua_pop(L, 1);
    lua_pushstring(L, name.c_str());
    lua_pushcclosure(L, [](lua_State* S) -> int {
        auto* w = liveWidget(S, 1);
        return listViewIndex(S, w, lua_tostring(S, lua_upvalueindex(1)));
    }, 1);
    return 1;
}

// Set: true when `key` is one of the list view's members.
static bool listViewNewIndex(lua_State* L, QWidget* w, const char* key) {
    auto* view = qobject_cast<QTreeWidget*>(w);
    if (!view || !isListView(w)) return false;
    if (!strcmp(key, "ViewStyle")) {   // vsIcon 0, vsSmallIcon 1, vsList 2, vsReport 3
        const lua_Integer style = lua_type(L, 3) == LUA_TSTRING ? (strstr(lua_tostring(L, 3), "Report") ? 3 : 2) : luaL_checkinteger(L, 3);
        view->setProperty("ceViewStyle", static_cast<int>(style));
        syncHeader(view);
        return true;
    }
    if (!strcmp(key, "ShowColumnHeaders")) { view->setProperty("ceShowColumnHeaders", static_cast<bool>(lua_toboolean(L, 3))); syncHeader(view); return true; }
    if (!strcmp(key, "RowSelect")) {
        view->setProperty("ceRowSelect", static_cast<bool>(lua_toboolean(L, 3)));
        view->setSelectionBehavior(lua_toboolean(L, 3) ? QAbstractItemView::SelectRows : QAbstractItemView::SelectItems);
        return true;
    }
    if (!strcmp(key, "MultiSelect")) {
        view->setSelectionMode(lua_toboolean(L, 3) ? QAbstractItemView::ExtendedSelection : QAbstractItemView::SingleSelection);
        return true;
    }
    if (!strcmp(key, "Checkboxes")) {
        const bool on = lua_toboolean(L, 3);
        view->setProperty("ceCheckboxes", on);
        for (int i = 0; i < view->topLevelItemCount(); ++i)
            if (on) view->topLevelItem(i)->setCheckState(0, Qt::Unchecked);
            else view->topLevelItem(i)->setData(0, Qt::CheckStateRole, QVariant());
        return true;
    }
    if (!strcmp(key, "ItemIndex")) {
        const lua_Integer at = luaL_checkinteger(L, 3);
        if (at >= 0 && at < view->topLevelItemCount()) view->setCurrentItem(view->topLevelItem(static_cast<int>(at)));
        else view->clearSelection();
        return true;
    }
    if (!strcmp(key, "Selected")) {
        if (lua_isnil(L, 3)) { view->clearSelection(); return true; }
        QTreeWidgetItem* item = liveListItem(L, 3, LISTITEM_MT);
        view->setCurrentItem(item);
        item->setSelected(true);
        return true;
    }
    if (!strcmp(key, "GridLines") || !strcmp(key, "HideSelection") || !strcmp(key, "OwnerData") || !strcmp(key, "AutoWidthLastColumn")) {
        view->setProperty((std::string("ceLV") + key).c_str(), static_cast<bool>(lua_toboolean(L, 3)));
        if (!strcmp(key, "AutoWidthLastColumn")) view->header()->setStretchLastSection(lua_toboolean(L, 3));
        return true;
    }
    if (!strcmp(key, "ReadOnly")) return true;   // items are never edited in place here
    if (!strcmp(key, "OnClick") || !strcmp(key, "OnDblClick") || !strcmp(key, "OnSelectItem") || !strcmp(key, "OnCustomDraw") ||
        !strcmp(key, "OnCustomDrawItem") || !strcmp(key, "OnCustomDrawSubItem") || !strcmp(key, "OnData")) {
        if (!lua_isnil(L, 3)) luaL_checktype(L, 3, LUA_TFUNCTION);
        const QByteArray property = QByteArray("ceLV_") + key;
        if (view->property(property.constData()).isValid()) unrefCallback(view->property(property.constData()).toInt());
        view->setProperty(property.constData(), lua_isnil(L, 3) ? QVariant() : QVariant(storeCallback(L, 3)));
        return true;
    }
    if (!strcmp(key, "SmallImages") || !strcmp(key, "LargeImages") || !strcmp(key, "StateImages")) {
        const QByteArray property = QByteArray("ceLV") + key;
        if (view->property(property.constData()).isValid()) unrefCallback(view->property(property.constData()).toInt());
        view->setProperty(property.constData(), lua_isnil(L, 3) ? QVariant() : QVariant(storeCallback(L, 3)));
        return true;
    }
    return false;
}

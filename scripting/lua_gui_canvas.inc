// Included by lua_gui.cpp after the canvas basics: Cheat Engine's TCanvas
// members (moveTo/lineTo, rectangle, textOut, Pen, Brush, Font, pixels,
// pictures) on a CanvasWidget (a PaintBox's Canvas, createCanvas()).
// Coordinates are CE's: rectangles by their corners (x1, y1, x2, y2), the
// second corner outside the shape. Colors are TColor (0x00BBGGRR).
//
// Lua here is C: every argument is read before a Qt value is built.

namespace {

const char* const CANVAS_PART_MT = "CECanvasPart";
enum class CanvasPart { Pen, Brush, Font };
struct LuaCanvasPart { QPointer<ce::gui::CanvasWidget> canvas; CanvasPart part; };

ce::gui::CanvasWidget* livePartCanvas(lua_State* L, int idx) {
    auto* part = static_cast<LuaCanvasPart*>(luaL_checkudata(L, idx, CANVAS_PART_MT));
    if (!part->canvas) luaL_error(L, "canvas has been destroyed");
    return part->canvas.data();
}

lua_Integer tcolor(const QColor& c) { return (lua_Integer)((c.blue() << 16) | (c.green() << 8) | c.red()); }

// psSolid 0, psDash 1, psDot 2, psDashDot 3, psDashDotDot 4, psClear 5.
Qt::PenStyle penStyle(lua_Integer s) {
    switch (s) {
    case 1: return Qt::DashLine;
    case 2: return Qt::DotLine;
    case 3: return Qt::DashDotLine;
    case 4: return Qt::DashDotDotLine;
    case 5: return Qt::NoPen;
    default: return Qt::SolidLine;
    }
}
lua_Integer penStyleCode(Qt::PenStyle s) {
    switch (s) {
    case Qt::DashLine: return 1;
    case Qt::DotLine: return 2;
    case Qt::DashDotLine: return 3;
    case Qt::DashDotDotLine: return 4;
    case Qt::NoPen: return 5;
    default: return 0;
    }
}

int canvaspart_index(lua_State* L) {
    auto* cw = livePartCanvas(L, 1);
    const auto part = static_cast<LuaCanvasPart*>(lua_touserdata(L, 1))->part;
    const char* key = luaL_checkstring(L, 2);
    // getColor() / setColor(v) and the others: the property through __index/__newindex.
    if ((!strncmp(key, "get", 3) || !strncmp(key, "set", 3)) && key[3] >= 'A' && key[3] <= 'Z') {
        lua_pushvalue(L, 1);
        lua_pushstring(L, key + 3);
        lua_pushboolean(L, key[0] == 's');
        lua_pushcclosure(L, [](lua_State* S) -> int {
            const bool setter = lua_toboolean(S, lua_upvalueindex(3));
            if (lua_gettop(S) >= 1 && lua_rawequal(S, 1, lua_upvalueindex(1))) lua_remove(S, 1);
            lua_settop(S, setter ? 1 : 0);
            lua_pushvalue(S, lua_upvalueindex(1));
            lua_pushvalue(S, lua_upvalueindex(2));
            if (setter) {
                lua_rotate(S, 1, 2);
                lua_getfield(S, LUA_REGISTRYINDEX, CANVAS_PART_MT);
                lua_getfield(S, -1, "__newindex");
                lua_remove(S, -2);
                lua_insert(S, 1);
                lua_call(S, 3, 0);
                return 0;
            }
            return canvaspart_index(S);
        }, 3);
        return 1;
    }
    if (!strcmp(key, "Color")) {
        lua_pushinteger(L, tcolor(part == CanvasPart::Pen ? cw->pen().color()
                                  : part == CanvasPart::Brush ? cw->brush().color() : cw->fontColor()));
        return 1;
    }
    if (part == CanvasPart::Pen) {
        if (!strcmp(key, "Width")) { lua_pushinteger(L, cw->pen().width()); return 1; }
        if (!strcmp(key, "Style")) { lua_pushinteger(L, penStyleCode(cw->pen().style())); return 1; }
        if (!strcmp(key, "Mode")) { lua_pushinteger(L, cw->property("cePenMode").toInt()); return 1; }   // pmCopy 4 in CE; kept
    } else if (part == CanvasPart::Brush) {
        // bsSolid 0, bsClear 1 (the rest of CE's hatches draw solid here).
        if (!strcmp(key, "Style")) { lua_pushinteger(L, cw->brush().style() == Qt::NoBrush ? 1 : 0); return 1; }
    } else {
        const QFont& f = cw->canvasFont();
        if (!strcmp(key, "Name")) { lua_pushstring(L, f.family().toUtf8().constData()); return 1; }
        if (!strcmp(key, "Size")) { lua_pushinteger(L, f.pointSize() > 0 ? f.pointSize() : f.pixelSize()); return 1; }
        if (!strcmp(key, "Height")) { lua_pushinteger(L, f.pointSize() > 0 ? -((f.pointSize() * 96 + 36) / 72) : f.pixelSize()); return 1; }
        if (!strcmp(key, "Style")) {
            QStringList set;
            if (f.bold()) set << "fsBold";
            if (f.italic()) set << "fsItalic";
            if (f.underline()) set << "fsUnderline";
            if (f.strikeOut()) set << "fsStrikeOut";
            lua_pushstring(L, ("[" + set.join(",") + "]").toUtf8().constData());
            return 1;
        }
    }
    lua_pushnil(L);
    return 1;
}

int canvaspart_newindex(lua_State* L) {
    auto* cw = livePartCanvas(L, 1);
    const auto part = static_cast<LuaCanvasPart*>(lua_touserdata(L, 1))->part;
    const char* key = luaL_checkstring(L, 2);
    if (!strcmp(key, "Color")) {
        const QColor c = parseCanvasColor(L, 3);
        if (part == CanvasPart::Pen) cw->pen().setColor(c);
        else if (part == CanvasPart::Brush) {
            cw->brush().setColor(c);
            if (cw->brush().style() == Qt::NoBrush && !cw->property("ceBrushClear").toBool()) cw->brush().setStyle(Qt::SolidPattern);
        } else cw->setFontColor(c);
        return 0;
    }
    if (part == CanvasPart::Pen) {
        if (!strcmp(key, "Width")) { const auto w = luaL_checkinteger(L, 3); cw->pen().setWidth(static_cast<int>(std::clamp<lua_Integer>(w, 0, 1000))); return 0; }
        if (!strcmp(key, "Style")) { const auto st = luaL_checkinteger(L, 3); cw->pen().setStyle(penStyle(st)); return 0; }
        if (!strcmp(key, "Mode")) { const auto m = luaL_checkinteger(L, 3); cw->setProperty("cePenMode", static_cast<int>(m)); return 0; }
    } else if (part == CanvasPart::Brush) {
        if (!strcmp(key, "Style")) {
            const auto st = luaL_checkinteger(L, 3);
            cw->setProperty("ceBrushClear", st == 1);
            cw->brush().setStyle(st == 1 ? Qt::NoBrush : Qt::SolidPattern);
            return 0;
        }
    } else {
        if (!strcmp(key, "Name")) { const char* name = luaL_checkstring(L, 3); cw->canvasFont().setFamily(QString::fromUtf8(name)); return 0; }
        if (!strcmp(key, "Size")) { const auto size = luaL_checkinteger(L, 3); if (size > 0 && size < 1000) cw->canvasFont().setPointSize(static_cast<int>(size)); return 0; }
        if (!strcmp(key, "Height")) {
            const auto h = luaL_checkinteger(L, 3);
            if (h < 0 && h > -2000) cw->canvasFont().setPointSize(std::max<int>(1, static_cast<int>((-h * 72 + 48) / 96)));
            else if (h > 0 && h < 2000) cw->canvasFont().setPixelSize(static_cast<int>(h));
            return 0;
        }
        if (!strcmp(key, "Style")) {
            int bits = 0;
            if (lua_type(L, 3) == LUA_TNUMBER) bits = static_cast<int>(lua_tointeger(L, 3));
            else {
                const char* text = luaL_checkstring(L, 3);
                if (strstr(text, "fsBold")) bits |= 1;
                if (strstr(text, "fsItalic")) bits |= 2;
                if (strstr(text, "fsUnderline")) bits |= 4;
                if (strstr(text, "fsStrikeOut")) bits |= 8;
            }
            QFont& f = cw->canvasFont();
            f.setBold(bits & 1); f.setItalic(bits & 2); f.setUnderline(bits & 4); f.setStrikeOut(bits & 8);
            return 0;
        }
    }
    return luaL_error(L, "the canvas %s has no property '%s'", part == CanvasPart::Pen ? "Pen" : part == CanvasPart::Brush ? "Brush" : "Font", key);
}

void pushCanvasPart(lua_State* L, ce::gui::CanvasWidget* cw, CanvasPart part) {
    auto* p = static_cast<LuaCanvasPart*>(lua_newuserdata(L, sizeof(LuaCanvasPart)));
    new (p) LuaCanvasPart{cw, part};
    if (luaL_newmetatable(L, CANVAS_PART_MT)) {
        lua_pushcfunction(L, canvaspart_index); lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, canvaspart_newindex); lua_setfield(L, -2, "__newindex");
        lua_pushcfunction(L, [](lua_State* S) -> int {
            static_cast<LuaCanvasPart*>(luaL_checkudata(S, 1, CANVAS_PART_MT))->~LuaCanvasPart();
            return 0;
        });
        lua_setfield(L, -2, "__gc");
    }
    lua_setmetatable(L, -2);
}

// A TRect as Lua has it: {Left=, Top=, Right=, Bottom=} (or 1..4).
QRect rectArg(lua_State* L, int idx) {
    luaL_checktype(L, idx, LUA_TTABLE);
    auto field = [&](const char* name, int position) -> int {
        lua_getfield(L, idx, name);
        if (lua_isnil(L, -1)) { lua_pop(L, 1); lua_rawgeti(L, idx, position); }
        const int v = static_cast<int>(lua_tointeger(L, -1));
        lua_pop(L, 1);
        return v;
    };
    const int left = field("Left", 1), top = field("Top", 2), right = field("Right", 3), bottom = field("Bottom", 4);
    return QRect(QPoint(left, top), QPoint(right - 1, bottom - 1));
}

void pushRect(lua_State* L, const QRect& r) {
    lua_createtable(L, 0, 4);
    lua_pushinteger(L, r.left()); lua_setfield(L, -2, "Left");
    lua_pushinteger(L, r.top()); lua_setfield(L, -2, "Top");
    lua_pushinteger(L, r.right() + 1); lua_setfield(L, -2, "Right");
    lua_pushinteger(L, r.bottom() + 1); lua_setfield(L, -2, "Bottom");
}

int intArg(lua_State* L, int idx) { return static_cast<int>(luaL_checkinteger(L, idx)); }

// A painter on the canvas' image with its pen and brush.
template <class Draw>
void paintCanvas(ce::gui::CanvasWidget* cw, Draw draw) {
    QPainter p(&cw->image());
    p.setPen(cw->pen());
    p.setBrush(cw->brush());
    p.setFont(cw->canvasFont());
    draw(p);
    p.end();
    cw->changed();
}

int l_ce_moveTo(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    const int x = intArg(L, 2), y = intArg(L, 3);
    cw->setPenPosition(QPoint(x, y));
    return 0;
}
int l_ce_lineTo(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    const int x = intArg(L, 2), y = intArg(L, 3);
    const QPoint from = cw->penPosition();
    paintCanvas(cw, [&](QPainter& p) { p.drawLine(from, QPoint(x, y)); });
    cw->setPenPosition(QPoint(x, y));
    return 0;
}
int l_ce_line(lua_State* L) {   // line(x1, y1, x2, y2): leaves the pen at the end
    auto* cw = liveCanvas(L, 1);
    const int x1 = intArg(L, 2), y1 = intArg(L, 3), x2 = intArg(L, 4), y2 = intArg(L, 5);
    paintCanvas(cw, [&](QPainter& p) { p.drawLine(x1, y1, x2, y2); });
    cw->setPenPosition(QPoint(x2, y2));
    return 0;
}
int l_ce_rectangle(lua_State* L) {   // the pen's outline filled with the brush
    auto* cw = liveCanvas(L, 1);
    const int x1 = intArg(L, 2), y1 = intArg(L, 3), x2 = intArg(L, 4), y2 = intArg(L, 5);
    paintCanvas(cw, [&](QPainter& p) { p.drawRect(QRect(QPoint(x1, y1), QPoint(x2 - 1, y2 - 1))); });
    return 0;
}
int l_ce_fillRect(lua_State* L) {   // fillRect(x1, y1, x2, y2) or fillRect(rect): the brush only
    auto* cw = liveCanvas(L, 1);
    const QRect r = lua_istable(L, 2) ? rectArg(L, 2) : QRect(QPoint(intArg(L, 2), intArg(L, 3)), QPoint(intArg(L, 4) - 1, intArg(L, 5) - 1));
    paintCanvas(cw, [&](QPainter& p) { p.fillRect(r, cw->brush().style() == Qt::NoBrush ? QBrush(Qt::NoBrush) : cw->brush()); });
    return 0;
}
int l_ce_roundRect(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    const int x1 = intArg(L, 2), y1 = intArg(L, 3), x2 = intArg(L, 4), y2 = intArg(L, 5);
    const int rx = static_cast<int>(luaL_optinteger(L, 6, 8)), ry = static_cast<int>(luaL_optinteger(L, 7, rx));
    paintCanvas(cw, [&](QPainter& p) {
        p.setRenderHint(QPainter::Antialiasing, true);
        p.drawRoundedRect(QRect(QPoint(x1, y1), QPoint(x2 - 1, y2 - 1)), rx / 2.0, ry / 2.0);
    });
    return 0;
}
int l_ce_ellipse(lua_State* L) {   // ellipse(x1, y1, x2, y2): inside that rectangle
    auto* cw = liveCanvas(L, 1);
    const int x1 = intArg(L, 2), y1 = intArg(L, 3), x2 = intArg(L, 4), y2 = intArg(L, 5);
    paintCanvas(cw, [&](QPainter& p) {
        p.setRenderHint(QPainter::Antialiasing, true);
        p.drawEllipse(QRect(QPoint(x1, y1), QPoint(x2 - 1, y2 - 1)));
    });
    return 0;
}
int l_ce_textOut(lua_State* L) {   // textOut(x, y, text): x, y the text's top left, as CE
    auto* cw = liveCanvas(L, 1);
    const int x = intArg(L, 2), y = intArg(L, 3);
    const QString text = QString::fromUtf8(luaL_checkstring(L, 4));
    paintCanvas(cw, [&](QPainter& p) {
        const QFontMetrics metrics(cw->canvasFont());
        const QRect box(x, y, metrics.horizontalAdvance(text), metrics.height());
        if (cw->brush().style() != Qt::NoBrush) p.fillRect(box, cw->brush());
        p.setPen(cw->fontColor());
        p.drawText(x, y + metrics.ascent(), text);
    });
    return 0;
}
int l_ce_textRect(lua_State* L) {   // textRect(rect, x, y, text): clipped to rect
    auto* cw = liveCanvas(L, 1);
    const QRect clip = rectArg(L, 2);
    const int x = intArg(L, 3), y = intArg(L, 4);
    const QString text = QString::fromUtf8(luaL_checkstring(L, 5));
    paintCanvas(cw, [&](QPainter& p) {
        p.setClipRect(clip);
        p.setPen(cw->fontColor());
        p.drawText(x, y + QFontMetrics(cw->canvasFont()).ascent(), text);
    });
    return 0;
}
int l_ce_textWidth(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    const char* text = luaL_checkstring(L, 2);
    lua_pushinteger(L, QFontMetrics(cw->canvasFont()).horizontalAdvance(QString::fromUtf8(text)));
    return 1;
}
int l_ce_textHeight(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    (void)luaL_optstring(L, 2, "");
    lua_pushinteger(L, QFontMetrics(cw->canvasFont()).height());
    return 1;
}
int l_ce_getPixel(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    const int x = intArg(L, 2), y = intArg(L, 3);
    const QImage& image = cw->image();
    if (x < 0 || y < 0 || x >= image.width() || y >= image.height()) { lua_pushinteger(L, 0); return 1; }
    lua_pushinteger(L, tcolor(image.pixelColor(x, y)));
    return 1;
}
int l_ce_setPixel(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    const int x = intArg(L, 2), y = intArg(L, 3);
    const QColor c = parseCanvasColor(L, 4);
    QImage& image = cw->image();
    if (x >= 0 && y >= 0 && x < image.width() && y < image.height()) image.setPixelColor(x, y, c);
    cw->changed();
    return 0;
}
// floodFill(x, y): the area of the color at (x, y) painted with the brush.
int l_ce_floodFill(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    const int x = intArg(L, 2), y = intArg(L, 3);
    QImage& image = cw->image();
    if (x < 0 || y < 0 || x >= image.width() || y >= image.height()) return 0;
    const QRgb from = image.pixel(x, y), to = cw->brush().color().rgba();
    if (from == to) return 0;
    std::vector<QPoint> stack{{x, y}};
    while (!stack.empty()) {
        const QPoint at = stack.back();
        stack.pop_back();
        if (at.x() < 0 || at.y() < 0 || at.x() >= image.width() || at.y() >= image.height() || image.pixel(at) != from) continue;
        image.setPixel(at, to);
        stack.push_back({at.x() + 1, at.y()}); stack.push_back({at.x() - 1, at.y()});
        stack.push_back({at.x(), at.y() + 1}); stack.push_back({at.x(), at.y() - 1});
    }
    cw->changed();
    return 0;
}
// gradientFill(x1, y1, x2, y2, startColor, stopColor, direction): 0 top to
// bottom, 1 left to right.
int l_ce_gradientFill(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    const int x1 = intArg(L, 2), y1 = intArg(L, 3), x2 = intArg(L, 4), y2 = intArg(L, 5);
    const QColor start = parseCanvasColor(L, 6), stop = parseCanvasColor(L, 7);
    const bool horizontal = luaL_optinteger(L, 8, 0) == 1;
    paintCanvas(cw, [&](QPainter& p) {
        QLinearGradient g(QPointF(x1, y1), horizontal ? QPointF(x2, y1) : QPointF(x1, y2));
        g.setColorAt(0, start);
        g.setColorAt(1, stop);
        p.fillRect(QRect(QPoint(x1, y1), QPoint(x2 - 1, y2 - 1)), g);
    });
    return 0;
}
int l_ce_drawFocusRect(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    const QRect r = rectArg(L, 2);
    paintCanvas(cw, [&](QPainter& p) {
        p.setPen(QPen(cw->pen().color(), 1, Qt::DotLine));
        p.setBrush(Qt::NoBrush);
        p.drawRect(r);
    });
    return 0;
}
// draw(x, y, picture): a Picture, Bitmap, PNG or JPEG at (x, y).
int l_ce_draw(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    const int x = intArg(L, 2), y = intArg(L, 3);
    auto image = pictureImageAt(L, 4);
    if (!image || image->isNull()) return luaL_argerror(L, 4, "a picture or bitmap");
    paintCanvas(cw, [&](QPainter& p) { p.drawImage(x, y, *image); });
    return 0;
}
// stretchDraw(rect, picture): scaled into the rectangle.
int l_ce_stretchDraw(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    const QRect r = rectArg(L, 2);
    auto image = pictureImageAt(L, 3);
    if (!image || image->isNull()) return luaL_argerror(L, 3, "a picture or bitmap");
    paintCanvas(cw, [&](QPainter& p) { p.drawImage(r, *image); });
    return 0;
}
// copyRect(destRect, sourceCanvas, sourceRect)
int l_ce_copyRect(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    const QRect dest = rectArg(L, 2);
    auto* source = liveCanvas(L, 3);
    const QRect from = rectArg(L, 4);
    const QImage piece = source->image().copy(from);
    paintCanvas(cw, [&](QPainter& p) { p.drawImage(dest, piece); });
    return 0;
}
int l_ce_getClipRect(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    pushRect(L, QRect(QPoint(0, 0), cw->image().size()));
    return 1;
}
int l_ce_getPenPosition(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    lua_pushinteger(L, cw->penPosition().x());
    lua_pushinteger(L, cw->penPosition().y());
    return 2;
}
int l_ce_setPenPosition(lua_State* L) {
    auto* cw = liveCanvas(L, 1);
    const int x = intArg(L, 2), y = intArg(L, 3);
    cw->setPenPosition(QPoint(x, y));
    return 0;
}

} // namespace

// The properties of a canvas (Pen, Brush, Font, Width, Height, Handle and
// their getX()): >= 0 when `key` is one. The canvas is at index 1.
static int canvasPropertyIndex(lua_State* L, ce::gui::CanvasWidget* cw, const char* key) {
    std::string name = key;
    const bool getter = name.size() > 3 && name.compare(0, 3, "get") == 0 && std::isupper(static_cast<unsigned char>(name[3]));
    if (getter) name = name.substr(3);
    auto value = [&]() -> bool {
        if (name == "Pen") { pushCanvasPart(L, cw, CanvasPart::Pen); return true; }
        if (name == "Brush") { pushCanvasPart(L, cw, CanvasPart::Brush); return true; }
        if (name == "Font") { pushCanvasPart(L, cw, CanvasPart::Font); return true; }
        if (name == "Width") { lua_pushinteger(L, cw->image().width()); return true; }
        if (name == "Height") { lua_pushinteger(L, cw->image().height()); return true; }
        if (name == "Handle") { lua_pushinteger(L, static_cast<lua_Integer>(reinterpret_cast<quintptr>(cw))); return true; }
        return false;
    };
    if (!getter) return value() ? 1 : -1;
    if (name != "Pen" && name != "Brush" && name != "Font" && name != "Width" && name != "Height" && name != "Handle") return -1;
    lua_pushstring(L, name.c_str());
    lua_pushvalue(L, 1);   // the canvas: getFont() and canvas:getFont() alike
    lua_pushcclosure(L, [](lua_State* S) -> int {
        auto* c = liveCanvas(S, lua_upvalueindex(2));
        return canvasPropertyIndex(S, c, lua_tostring(S, lua_upvalueindex(1)));
    }, 2);
    return 1;
}

static const luaL_Reg kCeCanvasMethods[] = {
    {"moveTo", l_ce_moveTo}, {"lineTo", l_ce_lineTo}, {"line", l_ce_line}, {"rectangle", l_ce_rectangle},
    {"fillRect", l_ce_fillRect}, {"roundRect", l_ce_roundRect}, {"ellipse", l_ce_ellipse}, {"textOut", l_ce_textOut},
    {"textRect", l_ce_textRect}, {"getTextWidth", l_ce_textWidth}, {"getTextHeight", l_ce_textHeight},
    {"GetTextWidth", l_ce_textWidth}, {"GetTextHeight", l_ce_textHeight},   // tables write both spellings
    {"getPixel", l_ce_getPixel}, {"setPixel", l_ce_setPixel}, {"floodFill", l_ce_floodFill},
    {"gradientFill", l_ce_gradientFill}, {"drawFocusRect", l_ce_drawFocusRect}, {"draw", l_ce_draw},
    {"stretchDraw", l_ce_stretchDraw}, {"copyRect", l_ce_copyRect}, {"getClipRect", l_ce_getClipRect},
    {"getPenPosition", l_ce_getPenPosition}, {"setPenPosition", l_ce_setPenPosition},
    // Wolf CE's first names (setPenColor, drawLine ...) stay too.
    {"drawLine", l_ce_line}, {"drawText", l_ce_textOut},
    {nullptr, nullptr},
};

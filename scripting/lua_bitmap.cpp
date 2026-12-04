/// Lua Bitmap userdata, a thin wrapper around QImage, and CE's PNG, Jpeg,
/// Icon and Picture objects over the same image (scripting/lua_picture.hpp).
/// Use case: trainer HUDs and forms that load PNG/JPG assets (often from a
/// table file's stream) and show them in an Image or draw them on a Canvas.

#include "scripting/lua_picture.hpp"
#include "gui/canvaswidget.hpp"
#include "scripting/lua_safe.hpp"

extern "C" {
#include <lua.h>
#include <lauxlib.h>
}

#include <QByteArray>
#include <QBuffer>
#include <QColor>
#include <QPainter>
#include <QString>
#include <new>
#include <cstring>

#undef lua_pushcfunction
#define lua_pushcfunction(L, fn) ce::pushSafeLuaFunction((L), (fn))
#undef lua_register
#define lua_register(L, name, fn) ce::registerSafeLuaFunction((L), (name), (fn))
#define luaL_setfuncs(L, functions, upvalues) ce::setSafeLuaFunctions((L), (functions), (upvalues))

namespace ce {

namespace {

constexpr const char* BITMAP_MT = "ce.Bitmap";
constexpr const char* PICTURE_MT = "ce.Picture";

// What a Bitmap is to CE: its class, and the format saveToFile and
// saveToStream use when the file name has no extension.
enum class GraphicKind { Bitmap, PNG, Jpeg, Icon };
const char* formatOf(GraphicKind kind) {
    switch (kind) {
    case GraphicKind::PNG: return "PNG";
    case GraphicKind::Jpeg: return "JPG";
    case GraphicKind::Icon: return "ICO";
    default: return "BMP";
    }
}

struct LuaBitmap {
    std::shared_ptr<QImage> image;
    QPointer<QWidget> owner;   // an Image showing this picture, repainted on change
    GraphicKind kind = GraphicKind::Bitmap;
    bool transparent = false;
    QPointer<gui::CanvasWidget> canvas;   // its Canvas, made when first asked for
    lua_Integer transparentColor = 0x20000000;   // clDefault: the bottom-left pixel's colour
};

struct LuaPicture {
    std::shared_ptr<QImage> image;
    QPointer<QWidget> owner;
};

LuaBitmap* checkBmp(lua_State* L, int idx) {
    auto* b = (LuaBitmap*)luaL_checkudata(L, idx, BITMAP_MT);
    if (!b->image) luaL_error(L, "bitmap has been collected");
    return b;
}

LuaPicture* checkPicture(lua_State* L, int idx) {
    auto* p = (LuaPicture*)luaL_checkudata(L, idx, PICTURE_MT);
    if (!p->image) luaL_error(L, "picture has been destroyed");
    return p;
}

void changed(const QPointer<QWidget>& owner) {
    if (owner) owner->update();
}

QColor parseBmpColor(lua_State* L, int idx) {
    if (lua_type(L, idx) == LUA_TNUMBER) {
        unsigned int v = (unsigned int)lua_tointeger(L, idx);
        return QColor(v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF);
    }
    return QColor(QString::fromUtf8(luaL_checkstring(L, idx)));
}

// The bytes of a memory stream from its Position on (CE: "the stream
// position must be set to the start of the picture"). False when the value
// is not a memory stream. Raises no Lua error, so callers can hold Qt
// objects while it runs.
bool streamBytes(lua_State* L, int idx, QByteArray& bytes) {
    if (lua_type(L, idx) != LUA_TUSERDATA && lua_type(L, idx) != LUA_TTABLE) return false;
    lua_getfield(L, idx, "DataString");
    size_t size = 0;
    const char* data = lua_tolstring(L, -1, &size);
    if (!data) { lua_pop(L, 1); return false; }
    lua_getfield(L, idx, "Position");
    lua_Integer position = lua_tointeger(L, -1);
    if (position < 0 || static_cast<size_t>(position) > size) position = 0;
    bytes = QByteArray(data + position, static_cast<qsizetype>(size - static_cast<size_t>(position)));
    lua_pop(L, 2);
    return true;
}

// 1 loaded, 0 not an image, -1 not a memory stream.
int loadImage(lua_State* L, QImage& image, int streamIdx, const char* format) {
    QByteArray bytes;
    if (!streamBytes(L, streamIdx, bytes)) return -1;
    QImage loaded;
    if (!loaded.loadFromData(bytes, format)) return 0;
    image = std::move(loaded);
    return 1;
}

int pushLoadResult(lua_State* L, int status, const QPointer<QWidget>& owner) {
    if (status < 0) return luaL_error(L, "loadFromStream needs a memory stream (createMemoryStream, or a table file's Stream)");
    if (status > 0) changed(owner);
    lua_pushboolean(L, status > 0);
    return 1;
}

// Writes `image` encoded as `format` into the stream at `idx` (its write
// method, at its position). The encoded bytes are a Lua string before the
// call, so a Lua error in write leaves no Qt object behind.
int saveImageToStream(lua_State* L, const QImage& image, int idx, const char* format) {
    bool encoded = false;
    {
        QByteArray bytes;
        QBuffer buffer(&bytes);
        buffer.open(QIODevice::WriteOnly);
        if (image.save(&buffer, format) && !bytes.isEmpty()) {
            lua_pushlstring(L, bytes.constData(), static_cast<size_t>(bytes.size()));
            encoded = true;
        }
    }
    if (!encoded) { lua_pushboolean(L, false); return 1; }
    const int data = lua_gettop(L);
    lua_getfield(L, idx, "write");
    if (!lua_isfunction(L, -1)) return luaL_error(L, "saveToStream needs a stream");
    lua_pushvalue(L, idx);
    lua_pushvalue(L, data);
    lua_call(L, 2, 0);
    lua_pushboolean(L, true);
    return 1;
}

int l_bmp__gc(lua_State* L) {
    // Safe to run twice: emptied members hold nothing, so no destructor call.
    auto* b = (LuaBitmap*)luaL_checkudata(L, 1, BITMAP_MT);
    if (b->canvas) {
        b->canvas->attachImage(b->image, {});   // nothing to repaint any more
        b->canvas->deleteLater();
        b->canvas = nullptr;
    }
    b->image.reset();
    b->owner = nullptr;
    return 0;
}

int l_bmp_loadFromFile(lua_State* L) {
    auto* b = checkBmp(L, 1);
    const char* path = luaL_checkstring(L, 2);
    ce::checkLuaFileRead(L, path);
    QImage loaded;
    bool ok = loaded.load(QString::fromUtf8(path));
    if (ok) { *b->image = std::move(loaded); changed(b->owner); }
    lua_pushboolean(L, ok);
    return 1;
}

int l_bmp_saveToFile(lua_State* L) {
    auto* b = checkBmp(L, 1);
    const char* name = luaL_checkstring(L, 2);
    const char* fmt = luaL_optstring(L, 3, nullptr);
    const QString path = QString::fromUtf8(name);
    if (!fmt && !path.contains('.')) fmt = formatOf(b->kind);
    lua_pushboolean(L, b->image->save(path, fmt));
    return 1;
}

int l_bmp_loadFromStream(lua_State* L) {
    auto* b = checkBmp(L, 1);
    return pushLoadResult(L, loadImage(L, *b->image, 2, nullptr), b->owner);
}

int l_bmp_saveToStream(lua_State* L) {
    auto* b = checkBmp(L, 1);
    return saveImageToStream(L, *b->image, 2, formatOf(b->kind));
}

int l_bmp_width(lua_State* L) {
    auto* b = checkBmp(L, 1);
    lua_pushinteger(L, b->image->width());
    return 1;
}

int l_bmp_height(lua_State* L) {
    auto* b = checkBmp(L, 1);
    lua_pushinteger(L, b->image->height());
    return 1;
}

// A new size keeps the pixels that still fit (CE's SetSize), unlike resize,
// which scales.
void setSize(LuaBitmap* b, int width, int height) {
    if (width < 0 || height < 0 || width > 16384 || height > 16384) return;
    QImage sized(width, height, QImage::Format_ARGB32_Premultiplied);
    sized.fill(Qt::transparent);
    if (!b->image->isNull() && width && height) { QPainter painter(&sized); painter.drawImage(0, 0, *b->image); }
    *b->image = std::move(sized);
    changed(b->owner);
}

int l_bmp_setWidth(lua_State* L) {
    auto* b = checkBmp(L, 1);
    setSize(b, (int)luaL_checkinteger(L, 2), b->image->height());
    return 0;
}

int l_bmp_setHeight(lua_State* L) {
    auto* b = checkBmp(L, 1);
    setSize(b, b->image->width(), (int)luaL_checkinteger(L, 2));
    return 0;
}

int l_bmp_resize(lua_State* L) {
    auto* b = checkBmp(L, 1);
    int w = (int)luaL_checkinteger(L, 2);
    int h = (int)luaL_checkinteger(L, 3);
    if (w < 0 || h < 0 || w > 16384 || h > 16384) return luaL_error(L, "resize: size out of range");
    *b->image = b->image->scaled(w, h);
    changed(b->owner);
    return 0;
}

int l_bmp_setPixel(lua_State* L) {
    auto* b = checkBmp(L, 1);
    int x = (int)luaL_checkinteger(L, 2);
    int y = (int)luaL_checkinteger(L, 3);
    QColor c = parseBmpColor(L, 4);
    if (x >= 0 && y >= 0 && x < b->image->width() && y < b->image->height()) {
        b->image->setPixelColor(x, y, c);
        changed(b->owner);
    }
    return 0;
}

int l_bmp_getPixel(lua_State* L) {
    auto* b = checkBmp(L, 1);
    int x = (int)luaL_checkinteger(L, 2);
    int y = (int)luaL_checkinteger(L, 3);
    if (x < 0 || y < 0 || x >= b->image->width() || y >= b->image->height()) {
        lua_pushnil(L); return 1;
    }
    auto px = b->image->pixelColor(x, y);
    // Return as CE-style 0x00BBGGRR.
    uint32_t packed = (px.blue() << 16) | (px.green() << 8) | px.red();
    lua_pushinteger(L, (lua_Integer)packed);
    return 1;
}

int l_bmp_getTransparent(lua_State* L) {
    lua_pushboolean(L, checkBmp(L, 1)->transparent);
    return 1;
}

int l_bmp_setTransparent(lua_State* L) {
    checkBmp(L, 1)->transparent = lua_toboolean(L, 2);
    return 0;
}

// RasterImage's Canvas: drawing on the bitmap's own image (CE scripts draw
// a HUD into a bitmap, then show it in an Image or draw it on a form).
int l_bmp_getCanvas(lua_State* L) {
    auto* b = checkBmp(L, 1);
    if (!b->canvas) {
        b->canvas = new gui::CanvasWidget(nullptr);
        b->canvas->hide();
        b->canvas->attachImage(b->image, [b] { changed(b->owner); });
    }
    b->canvas->resize(b->image->size().expandedTo(QSize(1, 1)));
    pushLuaCanvas(L, b->canvas);
    return 1;
}

// PixelFormat: CE's names. Wolf CE keeps every bitmap as 32-bit so its
// Canvas can draw on it; setting a format clears the image, as in CE.
const char* const kPixelFormats[] = {"pfDevice", "pf1bit", "pf4bit", "pf8bit", "pf15bit", "pf16bit", "pf24bit", "pf32bit", "pfCustom"};
int l_bmp_getPixelFormat(lua_State* L) {
    auto* b = checkBmp(L, 1);
    if (lua_gettop(L) < 2 || lua_isnil(L, 2)) {
        lua_pushinteger(L, 7);   // pf32bit
        return 1;
    }
    // getPixelFormat(format) sets it (celua.txt), as does PixelFormat = format.
    int named = lua_type(L, 2) == LUA_TNUMBER ? static_cast<int>(lua_tointeger(L, 2)) : -1;
    if (lua_type(L, 2) == LUA_TSTRING)
        for (int i = 0; i < 9; ++i) if (!std::strcmp(kPixelFormats[i], lua_tostring(L, 2))) named = i;
    if (named < 0 || named > 8) return luaL_error(L, "unknown pixel format");
    if (!b->image->isNull()) { b->image->fill(Qt::transparent); changed(b->owner); }
    return 0;
}

int l_bmp_getTransparentColor(lua_State* L) {
    lua_pushinteger(L, checkBmp(L, 1)->transparentColor);
    return 1;
}

int l_bmp_setTransparentColor(lua_State* L) {
    checkBmp(L, 1)->transparentColor = luaL_checkinteger(L, 2);
    return 0;
}

int l_bmp__index(lua_State* L) {
    auto* b = checkBmp(L, 1);
    const char* key = luaL_checkstring(L, 2);
    if (!std::strcmp(key, "Width"))  return l_bmp_width(L);
    if (!std::strcmp(key, "Height")) return l_bmp_height(L);
    if (!std::strcmp(key, "Transparent")) return l_bmp_getTransparent(L);
    if (!std::strcmp(key, "Canvas")) { lua_settop(L, 1); return l_bmp_getCanvas(L); }
    if (!std::strcmp(key, "PixelFormat")) { lua_settop(L, 1); return l_bmp_getPixelFormat(L); }
    if (!std::strcmp(key, "TransparentColor")) return l_bmp_getTransparentColor(L);
    if (!std::strcmp(key, "ClassName")) {
        static const char* names[] = {"TBitmap", "TPortableNetworkGraphic", "TJPEGImage", "TIcon"};
        lua_pushstring(L, names[static_cast<int>(b->kind)]);
        return 1;
    }
    luaL_getmetatable(L, BITMAP_MT);
    lua_pushvalue(L, 2);
    lua_rawget(L, -2);
    if (lua_isfunction(L, -1)) ce::bindMethod(L, 1);   // b.f() as well as b:f()
    return 1;
}

int l_bmp__newindex(lua_State* L) {
    auto* b = checkBmp(L, 1);
    const char* key = luaL_checkstring(L, 2);
    if (!std::strcmp(key, "Width")) { setSize(b, (int)luaL_checkinteger(L, 3), b->image->height()); return 0; }
    if (!std::strcmp(key, "Height")) { setSize(b, b->image->width(), (int)luaL_checkinteger(L, 3)); return 0; }
    if (!std::strcmp(key, "Transparent")) { b->transparent = lua_toboolean(L, 3); return 0; }
    if (!std::strcmp(key, "TransparentColor")) { b->transparentColor = luaL_checkinteger(L, 3); return 0; }
    if (!std::strcmp(key, "PixelFormat")) { lua_remove(L, 2); return l_bmp_getPixelFormat(L); }
    return luaL_error(L, "bitmap has no settable property '%s'", key);
}

void pushBitmap(lua_State* L, std::shared_ptr<QImage> image, GraphicKind kind = GraphicKind::Bitmap,
                QWidget* owner = nullptr) {
    void* memory = lua_newuserdata(L, sizeof(LuaBitmap));
    auto* b = new (memory) LuaBitmap();
    b->image = std::move(image);
    b->owner = owner;
    b->kind = kind;
    luaL_setmetatable(L, BITMAP_MT);
}

int createGraphic(lua_State* L, GraphicKind kind) {
    const int fallback = kind == GraphicKind::Bitmap ? 32 : 0;
    int w = (int)luaL_optinteger(L, 1, fallback);
    int h = (int)luaL_optinteger(L, 2, fallback);
    if (w < 0 || h < 0 || w > 16384 || h > 16384) return luaL_error(L, "image size out of range");
    auto image = std::make_shared<QImage>();
    if (w && h) {
        *image = QImage(w, h, QImage::Format_ARGB32_Premultiplied);
        image->fill(kind == GraphicKind::Jpeg ? Qt::white : Qt::transparent);   // JPEG has no alpha
    }
    pushBitmap(L, std::move(image), kind);
    return 1;
}

int l_createBitmap(lua_State* L) { return createGraphic(L, GraphicKind::Bitmap); }
int l_createPNG(lua_State* L) { return createGraphic(L, GraphicKind::PNG); }
int l_createJpeg(lua_State* L) { return createGraphic(L, GraphicKind::Jpeg); }
int l_createIcon(lua_State* L) { return createGraphic(L, GraphicKind::Icon); }

int l_loadBitmap(lua_State* L) {
    const char* path = luaL_checkstring(L, 1);
    ce::checkLuaFileRead(L, path);
    auto image = std::make_shared<QImage>();
    if (!image->load(QString::fromUtf8(path))) {
        lua_pushnil(L);
        return 1;
    }
    pushBitmap(L, std::move(image));
    return 1;
}

// ── Picture ──

int l_pic__gc(lua_State* L) {
    auto* p = (LuaPicture*)luaL_checkudata(L, 1, PICTURE_MT);
    p->image.reset();
    p->owner = nullptr;
    return 0;
}

int l_pic_loadFromFile(lua_State* L) {
    auto* p = checkPicture(L, 1);
    const char* path = luaL_checkstring(L, 2);
    ce::checkLuaFileRead(L, path);
    QImage loaded;
    const bool ok = loaded.load(QString::fromUtf8(path));
    if (ok) { *p->image = std::move(loaded); changed(p->owner); }
    lua_pushboolean(L, ok);
    return 1;
}

int l_pic_saveToFile(lua_State* L) {
    auto* p = checkPicture(L, 1);
    const QString path = QString::fromUtf8(luaL_checkstring(L, 2));   // nothing raises after this
    lua_pushboolean(L, p->image->save(path, path.contains('.') ? nullptr : "PNG"));
    return 1;
}

// loadFromStream(stream, originalextension OPTIONAL): ".png", "jpg"...
int l_pic_loadFromStream(lua_State* L) {
    auto* p = checkPicture(L, 1);
    const char* extension = luaL_optstring(L, 3, nullptr);
    int status;
    {
        QByteArray format = QByteArray(extension ? extension : "").toUpper();
        if (format.startsWith('.')) format.remove(0, 1);
        status = loadImage(L, *p->image, 2, format.isEmpty() ? nullptr : format.constData());
    }
    return pushLoadResult(L, status, p->owner);
}

int l_pic_saveToStream(lua_State* L) {
    return saveImageToStream(L, *checkPicture(L, 1)->image, 2, "PNG");
}

int l_pic_assign(lua_State* L) {
    auto* p = checkPicture(L, 1);
    auto source = pictureImageAt(L, 2);
    if (!source) return luaL_error(L, "assign needs a Picture, Bitmap, PNG, Jpeg or Icon");
    if (source != p->image) *p->image = *source;
    changed(p->owner);
    return 0;
}

int l_pic_clear(lua_State* L) {
    auto* p = checkPicture(L, 1);
    *p->image = QImage();
    changed(p->owner);
    return 0;
}

int l_pic_destroy(lua_State* L) {
    auto* p = (LuaPicture*)luaL_checkudata(L, 1, PICTURE_MT);
    p->image.reset();
    p->owner = nullptr;
    return 0;
}

int l_pic__index(lua_State* L) {
    auto* p = checkPicture(L, 1);
    const char* key = luaL_checkstring(L, 2);
    // The graphic in it, sharing its image, as the class CE would have there.
    struct Named { const char* name; GraphicKind kind; };
    static const Named graphics[] = {
        {"Graphic", GraphicKind::PNG}, {"PNG", GraphicKind::PNG}, {"Bitmap", GraphicKind::Bitmap},
        {"Jpeg", GraphicKind::Jpeg}, {"Icon", GraphicKind::Icon}};
    for (const auto& g : graphics)
        if (!std::strcmp(key, g.name)) { pushBitmap(L, p->image, g.kind, p->owner); return 1; }
    if (!std::strcmp(key, "Width")) { lua_pushinteger(L, p->image->width()); return 1; }
    if (!std::strcmp(key, "Height")) { lua_pushinteger(L, p->image->height()); return 1; }
    if (!std::strcmp(key, "ClassName")) { lua_pushstring(L, "TPicture"); return 1; }
    luaL_getmetatable(L, PICTURE_MT);
    lua_pushvalue(L, 2);
    lua_rawget(L, -2);
    if (lua_isfunction(L, -1)) ce::bindMethod(L, 1);   // b.f() as well as b:f()
    return 1;
}

// picture.Graphic = bitmap (and PNG, Bitmap, Jpeg, Icon): the same as assign.
int l_pic__newindex(lua_State* L) {
    checkPicture(L, 1);
    const char* key = luaL_checkstring(L, 2);
    for (const char* name : {"Graphic", "PNG", "Bitmap", "Jpeg", "Icon"})
        if (!std::strcmp(key, name)) {
            lua_settop(L, 3);
            lua_remove(L, 2);
            return l_pic_assign(L);
        }
    return luaL_error(L, "picture has no settable property '%s'", key);
}

int l_createPicture(lua_State* L) {
    pushPicture(L, std::make_shared<QImage>(), nullptr);
    return 1;
}

void buildBitmapMetatable(lua_State* L) {
    luaL_newmetatable(L, BITMAP_MT);
    static const luaL_Reg methods[] = {
        {"loadFromFile",   l_bmp_loadFromFile},
        {"saveToFile",     ce::guardFileWrite<l_bmp_saveToFile>},
        {"loadFromStream", l_bmp_loadFromStream},
        {"saveToStream",   l_bmp_saveToStream},
        {"getWidth",       l_bmp_width},
        {"getHeight",      l_bmp_height},
        {"setWidth",       l_bmp_setWidth},
        {"setHeight",      l_bmp_setHeight},
        {"getTransparent", l_bmp_getTransparent},
        {"setTransparent", l_bmp_setTransparent},
        {"getCanvas",      l_bmp_getCanvas},
        {"getPixelFormat", l_bmp_getPixelFormat},
        {"setPixelFormat", l_bmp_getPixelFormat},
        {"getTransparentColor", l_bmp_getTransparentColor},
        {"setTransparentColor", l_bmp_setTransparentColor},
        {"resize",         l_bmp_resize},
        {"setPixel",       l_bmp_setPixel},
        {"getPixel",       l_bmp_getPixel},
        {nullptr, nullptr},
    };
    luaL_setfuncs(L, methods, 0);
    lua_pushcfunction(L, l_bmp__index);
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, l_bmp__newindex);
    lua_setfield(L, -2, "__newindex");
    lua_pushcfunction(L, l_bmp__gc);
    lua_setfield(L, -2, "__gc");
    lua_pop(L, 1);

    luaL_newmetatable(L, PICTURE_MT);
    static const luaL_Reg pictureMethods[] = {
        {"loadFromFile",   l_pic_loadFromFile},
        {"saveToFile",     ce::guardFileWrite<l_pic_saveToFile>},
        {"loadFromStream", l_pic_loadFromStream},
        {"saveToStream",   l_pic_saveToStream},
        {"assign",         l_pic_assign},
        {"clear",          l_pic_clear},
        {"destroy",        l_pic_destroy},
        {nullptr, nullptr},
    };
    luaL_setfuncs(L, pictureMethods, 0);
    lua_pushcfunction(L, l_pic__index);
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, l_pic__newindex);
    lua_setfield(L, -2, "__newindex");
    lua_pushcfunction(L, l_pic__gc);
    lua_setfield(L, -2, "__gc");
    lua_pop(L, 1);
}

} // anonymous namespace

LuaImageWidget::LuaImageWidget(QWidget* parent) : QWidget(parent) {}

QRect LuaImageWidget::targetRect(QSize size) const {
    if (!picture || picture->isNull()) return {};
    QSize drawn = picture->size();
    if (stretch) drawn = proportional ? drawn.scaled(size, Qt::KeepAspectRatio) : size;
    else if (proportional && (drawn.width() > size.width() || drawn.height() > size.height()))
        drawn = drawn.scaled(size, Qt::KeepAspectRatio);   // Proportional alone only shrinks
    const QPoint at = center ? QPoint((size.width() - drawn.width()) / 2, (size.height() - drawn.height()) / 2) : QPoint();
    return QRect(at, drawn);
}

void LuaImageWidget::paintEvent(QPaintEvent*) {
    const QRect target = targetRect(size());
    if (target.isEmpty()) return;
    QPainter painter(this);
    painter.setRenderHint(QPainter::SmoothPixmapTransform);
    painter.drawImage(target, *picture);
}

void pushPicture(lua_State* L, std::shared_ptr<QImage> image, QWidget* owner) {
    void* memory = lua_newuserdata(L, sizeof(LuaPicture));
    auto* p = new (memory) LuaPicture();
    p->image = std::move(image);
    p->owner = owner;
    luaL_setmetatable(L, PICTURE_MT);
}

std::shared_ptr<QImage> pictureImageAt(lua_State* L, int index) {
    if (auto* p = static_cast<LuaPicture*>(luaL_testudata(L, index, PICTURE_MT))) return p->image;
    if (auto* b = static_cast<LuaBitmap*>(luaL_testudata(L, index, BITMAP_MT))) return b->image;
    return nullptr;
}

void registerBitmapBindings(lua_State* L) {
    buildBitmapMetatable(L);
    lua_register(L, "createBitmap",  l_createBitmap);
    lua_register(L, "loadBitmap",    l_loadBitmap);
    lua_register(L, "createPNG",     l_createPNG);
    lua_register(L, "createJpeg",    l_createJpeg);
    lua_register(L, "createIcon",    l_createIcon);
    lua_register(L, "createPicture", l_createPicture);
}

} // namespace ce

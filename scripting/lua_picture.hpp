#pragma once
/// CE's Image control and Picture objects, shared by lua_bitmap.cpp (the
/// Bitmap, PNG, Jpeg, Icon and Picture userdata) and lua_gui.cpp (the
/// Image control). A Picture, the Bitmap its PNG/Bitmap/Jpeg/Icon
/// properties return, and the Image that shows it share one QImage, so a
/// change through any of them shows in the others.

#include <QImage>
#include <QPointer>
#include <QWidget>
#include <memory>

struct lua_State;

namespace ce::gui { class CanvasWidget; }

namespace ce {

/// CE's TImage: draws its Picture, stretched (keeping the aspect ratio
/// with Proportional) and centered as asked.
class LuaImageWidget : public QWidget {
public:
    explicit LuaImageWidget(QWidget* parent = nullptr);
    std::shared_ptr<QImage> picture = std::make_shared<QImage>();
    bool stretch = false;
    bool proportional = false;
    bool center = false;
    bool transparent = false;
    /// Where the picture is drawn in a widget of `size` (tested headlessly).
    QRect targetRect(QSize size) const;

protected:
    void paintEvent(QPaintEvent* event) override;
};

/// Pushes a Picture over `image`; `owner` is repainted when it changes.
void pushPicture(lua_State* L, std::shared_ptr<QImage> image, QWidget* owner);
/// The image of the Picture or Bitmap (PNG, Jpeg, Icon) at `index`, or
/// nullptr if the value is neither.
std::shared_ptr<QImage> pictureImageAt(lua_State* L, int index);
/// Pushes the Lua Canvas of `canvas` (lua_gui.cpp): a Bitmap's Canvas is
/// one drawing on the bitmap's image.
void pushLuaCanvas(lua_State* L, gui::CanvasWidget* canvas);

} // namespace ce

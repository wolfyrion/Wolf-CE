#pragma once
/// CanvasWidget — a drawable QWidget that holds an offscreen QImage and
/// re-paints it on every paintEvent. Lua's createCanvas() returns one of
/// these wrapped in a userdata; the Lua-side drawing methods (drawLine,
/// fillRect, drawText, etc.) operate on the QImage and request a repaint.
///
/// CE-style canvas API: cheap immediate-mode drawing for trainer HUDs.

#include <QWidget>
#include <QImage>
#include <QColor>
#include <QFont>
#include <QPen>
#include <QBrush>
#include <functional>
#include <memory>

namespace ce::gui {

class CanvasWidget : public QWidget {
    Q_OBJECT
public:
    explicit CanvasWidget(QWidget* parent = nullptr);

    void setPenColor(const QColor& c);
    void setPenWidth(int w);
    void setBrushColor(const QColor& c);
    void setFontPointSize(int pt);
    void setFontFamily(const QString& family);

    void drawLine(int x1, int y1, int x2, int y2);
    void drawRect(int x, int y, int w, int h);
    void fillRect(int x, int y, int w, int h);
    void drawText(int x, int y, const QString& text);
    void drawPixel(int x, int y, const QColor& c);
    void drawEllipse(int x, int y, int w, int h);
    void clear();

    /// Cheat Engine's TCanvas state, used by the Lua canvas methods: the
    /// image drawn on, the pen, brush, font and pen position. Call changed()
    /// after drawing on image().
    QImage& image() {
        if (external_) return *external_;
        ensureImageSize();
        return image_;
    }
    QPen& pen() { return pen_; }
    QBrush& brush() { return brush_; }
    QFont& canvasFont() { return font_; }
    QColor fontColor() const { return fontColor_; }
    void setFontColor(const QColor& c) { fontColor_ = c; }
    QPoint penPosition() const { return penPosition_; }
    void setPenPosition(QPoint p) { penPosition_ = p; }
    void changed() {
        update();
        if (onChange_) onChange_();
    }
    /// Draw on `image` (a Bitmap's) instead of an image of the widget's
    /// size; `onChange` runs after each drawing (repaints what shows it).
    void attachImage(std::shared_ptr<QImage> image, std::function<void()> onChange) {
        external_ = std::move(image);
        onChange_ = std::move(onChange);
    }

protected:
    void paintEvent(QPaintEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;

private:
    QImage image_;
    std::shared_ptr<QImage> external_;
    std::function<void()> onChange_;
    QPen   pen_;
    QBrush brush_;
    QFont  font_;
    QColor fontColor_ = QColor(255, 255, 255);
    QPoint penPosition_;
    void ensureImageSize();
};

} // namespace ce::gui

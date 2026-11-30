#pragma once

#include <QElapsedTimer>
#include <QStringList>
#include <QWidget>

class QWindow;

namespace ce::gui {

class OverlayWindow : public QWidget {
    Q_OBJECT
public:
    explicit OverlayWindow(QWidget* parent = nullptr);
    ~OverlayWindow() override;

    void setStatusText(const QString& text);
    /// The lines of the box: the first is the title (in the accent colour).
    void setLines(const QStringList& lines);
    /// -1 small, 0 medium, 1 large.
    void setSizeStep(int step) { if (step != sizeStep_) { sizeStep_ = step; update(); } }
    /// "top-center" (default), "top-left", "top-right", "bottom-left", "bottom-right".
    void setPlacement(const QString& name) { if (name != placement_) { placement_ = name; update(); } }
    /// The rectangle the box is placed in: the game's window in X11 root
    /// pixels, or an empty one for the whole primary screen.
    void followNativeRect(const QRect& nativeRect);
    /// Belongs to that X11 window from now on (0: to none, above everything
    /// as before): the window manager keeps the box right above the game,
    /// under whatever covers the game, and minimises it with the game.
    void attachTo(unsigned long x11Window);
    void setOsdEnabled(bool enabled);
    void setCrosshairEnabled(bool enabled);
    bool osdEnabled() const { return osdEnabled_; }
    bool crosshairEnabled() const { return crosshairEnabled_; }

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    QString statusText_ = "No process";
    QStringList lines_;
    QString placement_ = "top-center";
    int sizeStep_ = 0;
    bool osdEnabled_ = true;
    bool crosshairEnabled_ = true;
    unsigned long attachedTo_ = 0;
    QRect gameRect_;   // the game's window in Qt coordinates, while attached
    QWindow* attachedParent_ = nullptr;
};

} // namespace ce::gui

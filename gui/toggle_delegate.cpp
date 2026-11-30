#include "gui/toggle_delegate.hpp"

#include <QApplication>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>

namespace ce::gui {

QRect ToggleSwitchDelegate::switchRect(const QRect& cell) {
    const int h = std::max(12, std::min(cell.height() - 8, 18));
    const int w = h * 2 - 2;
    return QRect(cell.x() + 8, cell.center().y() - h / 2, w, h);
}

void ToggleSwitchDelegate::paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const {
    const QVariant state = index.data(Qt::CheckStateRole);
    if (!state.isValid()) { QStyledItemDelegate::paint(painter, option, index); return; }
    // The row background (selection, alternate rows) as the view draws it.
    QStyleOptionViewItem bg = option;
    initStyleOption(&bg, index);
    bg.features &= ~QStyleOptionViewItem::HasCheckIndicator;
    bg.text.clear();
    QApplication::style()->drawControl(QStyle::CE_ItemViewItem, &bg, painter, option.widget);

    const bool on = state.toInt() == Qt::Checked;
    const bool enabled = index.flags() & Qt::ItemIsEnabled;
    const QPalette& pal = option.palette;
    const QRect r = switchRect(option.rect);
    painter->save();
    painter->setRenderHint(QPainter::Antialiasing);
    QColor track = on ? pal.color(QPalette::Link) : pal.color(QPalette::Mid);
    if (!enabled) track.setAlphaF(0.4);
    painter->setPen(Qt::NoPen);
    painter->setBrush(track);
    painter->drawRoundedRect(r, r.height() / 2.0, r.height() / 2.0);
    const int knob = r.height() - 4;
    const int x = on ? r.right() - knob - 1 : r.left() + 2;
    painter->setBrush(on ? pal.color(QPalette::Base).lighter(180) : pal.color(QPalette::Base));
    painter->drawEllipse(QRect(x, r.top() + 2, knob, knob));
    painter->restore();
}

QSize ToggleSwitchDelegate::sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const {
    QSize size = QStyledItemDelegate::sizeHint(option, index);
    if (index.data(Qt::CheckStateRole).isValid()) size.setWidth(std::max(size.width(), 56));
    return size;
}

bool ToggleSwitchDelegate::editorEvent(QEvent* event, QAbstractItemModel* model, const QStyleOptionViewItem& option,
                                       const QModelIndex& index) {
    if (!(index.flags() & Qt::ItemIsUserCheckable) || !(index.flags() & Qt::ItemIsEnabled))
        return QStyledItemDelegate::editorEvent(event, model, option, index);
    const QVariant state = index.data(Qt::CheckStateRole);
    if (!state.isValid()) return QStyledItemDelegate::editorEvent(event, model, option, index);
    bool toggle = false;
    if (event->type() == QEvent::MouseButtonRelease) {
        auto* mouse = static_cast<QMouseEvent*>(event);
        toggle = mouse->button() == Qt::LeftButton && option.rect.contains(mouse->position().toPoint());
    } else if (event->type() == QEvent::MouseButtonDblClick) {
        return true;   // a double click is two toggles' worth of clicks: ignore the second
    } else if (event->type() == QEvent::KeyPress) {
        const int key = static_cast<QKeyEvent*>(event)->key();
        toggle = key == Qt::Key_Space || key == Qt::Key_Select;
    }
    if (!toggle) return false;
    const auto next = state.toInt() == Qt::Checked ? Qt::Unchecked : Qt::Checked;
    return model->setData(index, next, Qt::CheckStateRole);
}

} // namespace ce::gui

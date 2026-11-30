#include "gui/aboutdialog.hpp"
#include <QPixmap>
#include <QHBoxLayout>

#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QIcon>
#include <QLabel>
#include <QPainter>
#include <QPainterPath>
#include <QPushButton>
#include <QUrl>
#include <QTabWidget>
#include <QTextBrowser>
#include <QVBoxLayout>

namespace ce::gui {

namespace {

/// A coffee cup with a heart, drawn here so the button needs no picture file
/// of somebody else's.
QIcon coffeeCupIcon(int side, qreal ratio) {
    QPixmap pix(QSize(side, side) * ratio);
    pix.setDevicePixelRatio(ratio);
    pix.fill(Qt::transparent);
    QPainter p(&pix);
    p.setRenderHint(QPainter::Antialiasing);
    const qreal u = side / 24.0;
    // The handle, behind the cup.
    p.setPen(QPen(Qt::white, 2.2 * u));
    p.setBrush(Qt::NoBrush);
    p.drawEllipse(QRectF(14.5 * u, 8 * u, 7 * u, 7 * u));
    // The cup.
    QPainterPath cup;
    cup.moveTo(2.5 * u, 5.5 * u);
    cup.lineTo(18 * u, 5.5 * u);
    cup.lineTo(18 * u, 13 * u);
    cup.cubicTo(18 * u, 17 * u, 15 * u, 19.5 * u, 11.5 * u, 19.5 * u);
    cup.lineTo(9 * u, 19.5 * u);
    cup.cubicTo(5.5 * u, 19.5 * u, 2.5 * u, 17 * u, 2.5 * u, 13 * u);
    cup.closeSubpath();
    p.setPen(Qt::NoPen);
    p.setBrush(Qt::white);
    p.drawPath(cup);
    // The heart on it.
    QPainterPath heart;
    heart.moveTo(10.25 * u, 16.2 * u);
    heart.cubicTo(4.5 * u, 12.5 * u, 6.5 * u, 7.6 * u, 10.25 * u, 10.3 * u);
    heart.cubicTo(14 * u, 7.6 * u, 16 * u, 12.5 * u, 10.25 * u, 16.2 * u);
    p.setBrush(QColor(0xFF, 0x5E, 0x5B));
    p.drawPath(heart);
    return QIcon(pix);
}

} // namespace

AboutDialog::AboutDialog(QWidget* parent) : QDialog(parent) {
    setWindowTitle(tr("About Wolf CE Linux"));
    auto* layout = new QVBoxLayout(this);
    tabs_ = new QTabWidget(this);
    layout->addWidget(tabs_);

    auto* about = new QLabel(QString(tr(
        "<h2 style='margin-bottom:2px'>Wolf CE</h2>"
        "<p style='margin-top:0'>Version %1</p>"
        "<p>A memory scanner, debugger and code injection tool for native Linux, "
        "Wine, Proton and Steam games, compatible with Cheat Engine tables.</p>"
        "<p>Free and open source under the MIT license.</p>"
        "<p>If Wolf CE is useful to you, you can support its development:</p>"))
        .arg(CECORE_VERSION));
    about->setTextFormat(Qt::RichText);
    about->setOpenExternalLinks(true);
    about->setWordWrap(true);
    about->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    // The logo beside the text.
    auto* aboutPage = new QWidget(this);
    auto* aboutRow = new QHBoxLayout(aboutPage);
    aboutRow->setContentsMargins(16, 16, 16, 16);
    aboutRow->setSpacing(16);
    auto* logo = new QLabel(aboutPage);
    QPixmap mark(QStringLiteral(":/icon.png"));
    if (!mark.isNull()) {
        const qreal ratio = devicePixelRatioF();
        mark = mark.scaled(QSize(96, 96) * ratio, Qt::KeepAspectRatio, Qt::SmoothTransformation);
        mark.setDevicePixelRatio(ratio);
        logo->setPixmap(mark);
    }
    logo->setAlignment(Qt::AlignTop);
    aboutRow->addWidget(logo);
    // The text, and under it the button to the Ko-fi page.
    auto* aboutColumn = new QVBoxLayout;
    aboutColumn->setSpacing(10);
    aboutColumn->addWidget(about);
    support_ = new QPushButton(tr("Support me on Ko-fi"), aboutPage);
    const int cup = fontMetrics().height() * 3 / 2;
    support_->setIcon(coffeeCupIcon(cup, devicePixelRatioF()));
    support_->setIconSize(QSize(cup, cup));
    support_->setCursor(Qt::PointingHandCursor);
    support_->setToolTip(QStringLiteral("https://ko-fi.com/wolfyrion"));
    // Its own colours in both themes, as a link out of the app and not one of
    // the app's own actions.
    support_->setStyleSheet(QStringLiteral(
        "QPushButton { background: #1F6FB5; color: white; border: none; border-radius: 8px;"
        " padding: 0.55em 1.2em; font-weight: 600; font-size: 110%; }"
        "QPushButton:hover { background: #2A80CB; }"
        "QPushButton:pressed { background: #185A94; }"
        "QPushButton:focus { outline: 2px solid palette(highlight); outline-offset: 2px; }"));
    connect(support_, &QPushButton::clicked, this,
            [] { QDesktopServices::openUrl(QUrl(QStringLiteral("https://ko-fi.com/wolfyrion"))); });
    aboutColumn->addWidget(support_, 0, Qt::AlignLeft);
    aboutColumn->addStretch(1);
    aboutRow->addLayout(aboutColumn, 1);
    tabs_->addTab(aboutPage, tr("About"));

    credits_ = QString(tr(
        "<p>Wolf CE began as <b>cheat-engine-linux</b> by Taceddin Sancak and its contributors, an "
        "MIT-licensed memory scanner for Linux, written from scratch in C++ and Qt. It is a separate "
        "project and not Cheat Engine itself. Wolf CE has been rewritten and extended since.</p>"
        "<p>It opens the cheat tables (.CT) of <b>Cheat Engine</b> by Eric \"Dark Byte\" Heijnen, the program "
        "that defined this kind of tool, and runs their Lua and Auto Assembler scripts. "
        "Wolf CE is independent: it is not affiliated with Cheat Engine and uses none of its code.</p>"
        "<p>Built with:</p>"
        "<ul>"
        "<li><a href='https://www.qt.io'>Qt</a> %1 (LGPL-3.0): the interface</li>"
        "<li><a href='https://www.capstone-engine.org'>Capstone</a> (BSD-3-Clause): the disassembler</li>"
        "<li><a href='https://www.keystone-engine.org'>Keystone</a> (GPL-2.0): the assembler</li>"
        "<li><a href='https://www.lua.org'>Lua</a> 5.3 (MIT): the scripting engine</li>"
        "<li><a href='https://github.com/leethomason/tinyxml2'>TinyXML-2</a> (zlib): cheat table files</li>"
        "<li><a href='https://sourceware.org/elfutils/'>elfutils libdw</a> (LGPL-3.0-or-later or GPL-2.0-or-later): "
        "debug information</li>"
        "<li><a href='https://zlib.net'>zlib</a> (zlib): compressed transfers</li>"
        "<li><a href='https://www.surina.net/soundtouch/'>SoundTouch</a> (LGPL-2.1), when present: "
        "pitch-corrected audio under the speedhack</li>"
        "</ul>"
        "<p>Tested on Wine and Proton, QEMU, RetroArch cores, Dolphin, DuckStation and PCSX2. "
        "Written by Wolfyrion with heavy use of an AI coding assistant (Claude, by Anthropic).</p>"
        "<p>The license texts of this program, Lua and TinyXML-2 are installed under "
        "<code>share/licenses/wolfce</code>.</p>")).arg(qVersion());
    auto* credits = new QTextBrowser(this);
    credits->setOpenExternalLinks(true);
    credits->setHtml(credits_);
    tabs_->addTab(credits, tr("Credits"));

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);
    resize(520, 420);
}

QString AboutDialog::creditsTextForTest() const { return credits_; }

} // namespace ce::gui

#include "gui/aboutdialog.hpp"
#include <QPixmap>
#include <QHBoxLayout>

#include <QDialogButtonBox>
#include <QLabel>
#include <QTabWidget>
#include <QTextBrowser>
#include <QVBoxLayout>

namespace ce::gui {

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
        "<p>If Wolf CE is useful to you, you can "
        "<a href='https://ko-fi.com/wolfyrion'>support its development</a>.</p>"))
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
    aboutRow->addWidget(about, 1);
    tabs_->addTab(aboutPage, tr("About"));

    credits_ = QString(tr(
        "<p>Wolf CE began as <b>cheat-engine-linux</b> by Taceddin Sancak and its contributors, an "
        "MIT-licensed memory scanner for Linux, and has been rewritten and extended since.</p>"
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

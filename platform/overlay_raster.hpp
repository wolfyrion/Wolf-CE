#pragma once
// The in-game overlay's text box, drawn on the CPU: lines of text in Wolf
// CE's 5x7 glyphs on a dark box, then packed into the game's swapchain format
// so the Vulkan layer only has to copy it into the frame. No Vulkan here, so
// the tests can check the pixels.

#include "platform/overlay_font.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace ce::overlay {

struct Rgba { uint8_t r, g, b, a; };

struct TextBox {
    int width = 0, height = 0;
    std::vector<Rgba> pixels;   // width * height, row by row
};

enum class PixelFormat { Bgra8, Rgba8, A2b10g10r10, A2r10g10b10 };

constexpr Rgba kBackground{21, 11, 15, 255};   // the Crimson theme: red on red-black
constexpr Rgba kTitle{232, 64, 90, 255};    // the first line
constexpr Rgba kText{232, 232, 232, 255};
constexpr Rgba kOn{120, 220, 140, 255};     // a line that starts with '+': a hotkey cheat that is on
constexpr Rgba kOff{150, 140, 143, 255};    // a line that starts with '-': one that is off

/// The overlay file's text as lines: at most `maxLines`, each cut to
/// `maxChars` printable ASCII characters (others become '?').
inline std::vector<std::string> overlayLines(const std::string& text, size_t maxLines = 34, size_t maxChars = 60) {
    std::vector<std::string> lines;
    std::string line;
    auto flush = [&] {
        while (!line.empty() && line.back() == ' ') line.pop_back();
        if (lines.size() < maxLines) lines.push_back(line);
        line.clear();
    };
    for (size_t i = 0; i < text.size() && lines.size() < maxLines; ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (c == '\r') continue;
        if (c == '\n') { flush(); continue; }
        if (line.size() >= maxChars) continue;
        if (c >= 0x80) {   // a UTF-8 sequence: one '?' for the whole character
            while (i + 1 < text.size() && (static_cast<unsigned char>(text[i + 1]) & 0xC0) == 0x80) ++i;
            line += '?';
            continue;
        }
        line += (c == '\t') ? ' ' : (c >= 32 && c < 127) ? static_cast<char>(c) : '?';
    }
    if (!line.empty() && lines.size() < maxLines) flush();
    while (!lines.empty() && lines.back().empty()) lines.pop_back();
    return lines;
}

/// Where the box sits. The overlay text may start with a line naming it:
/// "@top-center" (the default: most games keep their own bars in the top
/// left), "@top-left", "@top-right", "@bottom-left" or "@bottom-right".
enum class Placement { TopCenter, TopLeft, TopRight, BottomLeft, BottomRight };

inline Placement placementFromName(const std::string& name) {
    if (name == "top-left") return Placement::TopLeft;
    if (name == "top-right") return Placement::TopRight;
    if (name == "bottom-left") return Placement::BottomLeft;
    if (name == "bottom-right") return Placement::BottomRight;
    return Placement::TopCenter;
}

/// Takes a leading "@..." line off `text` and returns the placement it names.
/// The line may end in a size step, "@top-right -1" (smaller) or "+1"
/// (larger), given back in `sizeStep`.
inline Placement takePlacement(std::string& text, int* sizeStep = nullptr) {
    if (sizeStep) *sizeStep = 0;
    if (text.empty() || text[0] != '@') return Placement::TopCenter;
    const size_t end = text.find('\n');
    std::string name = text.substr(1, end == std::string::npos ? std::string::npos : end - 1);
    text.erase(0, end == std::string::npos ? text.size() : end + 1);
    if (const size_t space = name.find(' '); space != std::string::npos) {
        const std::string step = name.substr(space + 1);
        name.erase(space);
        if (sizeStep) *sizeStep = step == "-1" ? -1 : step == "+1" || step == "1" ? 1 : 0;
    }
    return placementFromName(name);
}

/// The top left corner of a box of that size in a frame, `margin` from the edges.
inline void placeBox(Placement where, int frameWidth, int frameHeight, int boxWidth, int boxHeight, int margin, int& x, int& y) {
    const bool right = where == Placement::TopRight || where == Placement::BottomRight;
    const bool bottom = where == Placement::BottomLeft || where == Placement::BottomRight;
    x = where == Placement::TopCenter ? (frameWidth - boxWidth) / 2 : right ? frameWidth - boxWidth - margin : margin;
    y = bottom ? frameHeight - boxHeight - margin : margin;
    if (x < 0) x = 0;
    if (y < 0) y = 0;
}

/// The text scale for a picture `height` pixels high: 2 up to 1440p, 3 at
/// 2160p (one glyph pixel per 720 lines), moved by `sizeStep` (-1 small,
/// +1 large), 1 to 6.
inline int overlayScaleFor(unsigned height, int sizeStep = 0) {
    int scale = static_cast<int>(height / 720);
    if (scale < 2) scale = 2;
    scale += sizeStep;
    return scale < 1 ? 1 : scale > 6 ? 6 : scale;
}

/// Lines drawn at `scale` (2: each glyph pixel is 2x2), with padding around them.
inline TextBox renderText(const std::vector<std::string>& lines, int scale = 2) {
    TextBox box;
    if (lines.empty()) return box;
    scale = std::clamp(scale, 1, 4);
    const int cellW = (kGlyphWidth + 1) * scale, cellH = (kGlyphHeight + 3) * scale, pad = 4 * scale;
    // A leading '+' or '-' colours the line (on, off) and is not drawn.
    auto marked = [](const std::string& l, size_t row) { return row > 0 && !l.empty() && (l[0] == '+' || l[0] == '-'); };
    size_t longest = 0;
    for (size_t row = 0; row < lines.size(); ++row) longest = std::max(longest, lines[row].size() - (marked(lines[row], row) ? 1 : 0));
    box.width = pad * 2 + static_cast<int>(longest) * cellW - scale;
    box.height = pad * 2 + static_cast<int>(lines.size()) * cellH - 3 * scale;
    box.width = std::max(box.width, pad * 2);
    box.pixels.assign(static_cast<size_t>(box.width) * box.height, kBackground);
    for (size_t row = 0; row < lines.size(); ++row) {
        const bool mark = marked(lines[row], row);
        const Rgba color = row == 0 ? kTitle : !mark ? kText : lines[row][0] == '+' ? kOn : kOff;
        const std::string line = mark ? lines[row].substr(1) : lines[row];
        for (size_t col = 0; col < line.size(); ++col) {
            const int ch = static_cast<unsigned char>(line[col]);
            if (ch < 32 || ch > 126) continue;
            const uint8_t* glyph = kGlyphs[ch - 32];
            const int x0 = pad + static_cast<int>(col) * cellW, y0 = pad + static_cast<int>(row) * cellH;
            for (int gy = 0; gy < kGlyphHeight; ++gy)
                for (int gx = 0; gx < kGlyphWidth; ++gx) {
                    if (!((glyph[gy] >> (kGlyphWidth - 1 - gx)) & 1)) continue;
                    for (int sy = 0; sy < scale; ++sy)
                        for (int sx = 0; sx < scale; ++sx)
                            box.pixels[static_cast<size_t>(y0 + gy * scale + sy) * box.width + x0 + gx * scale + sx] = color;
                }
        }
    }
    return box;
}

/// The box's pixels in a swapchain format, 4 bytes each, rows packed.
inline std::vector<uint8_t> packPixels(const TextBox& box, PixelFormat format) {
    std::vector<uint8_t> out(box.pixels.size() * 4);
    for (size_t i = 0; i < box.pixels.size(); ++i) {
        const Rgba p = box.pixels[i];
        uint8_t* o = out.data() + i * 4;
        auto ten = [](uint8_t v) { return static_cast<uint32_t>(v) * 1023u / 255u; };
        switch (format) {
        case PixelFormat::Bgra8: o[0] = p.b; o[1] = p.g; o[2] = p.r; o[3] = p.a; break;
        case PixelFormat::Rgba8: o[0] = p.r; o[1] = p.g; o[2] = p.b; o[3] = p.a; break;
        case PixelFormat::A2b10g10r10: {
            const uint32_t v = (3u << 30) | (ten(p.b) << 20) | (ten(p.g) << 10) | ten(p.r);
            std::memcpy(o, &v, 4);
            break;
        }
        case PixelFormat::A2r10g10b10: {
            const uint32_t v = (3u << 30) | (ten(p.r) << 20) | (ten(p.g) << 10) | ten(p.b);
            std::memcpy(o, &v, 4);
            break;
        }
        }
    }
    return out;
}

} // namespace ce::overlay

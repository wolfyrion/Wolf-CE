#include "core/table_files.hpp"

#include "third_party/tinyxml2/tinyxml2.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <strings.h>

#ifdef CECORE_HAVE_ZLIB
#include <zlib.h>
#endif

namespace ce {
namespace {

constexpr char kAlphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%()*+,-./:;=?@[]^_{}";

std::optional<std::string> inflateRaw(const std::string& compressed, size_t maxSize) {
#ifdef CECORE_HAVE_ZLIB
    z_stream z{};
    if (inflateInit2(&z, -15) != Z_OK) return std::nullopt;
    z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(compressed.data()));
    z.avail_in = static_cast<uInt>(compressed.size());
    std::string out;
    std::array<char, 65536> chunk{};
    int rc = Z_OK;
    while (rc == Z_OK) {
        z.next_out = reinterpret_cast<Bytef*>(chunk.data());
        z.avail_out = static_cast<uInt>(chunk.size());
        rc = inflate(&z, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) break;
        out.append(chunk.data(), chunk.size() - z.avail_out);
        if (out.size() > maxSize + 4) { rc = Z_MEM_ERROR; break; }
        if (rc == Z_OK && z.avail_in == 0 && z.avail_out != 0) break;   // truncated input
    }
    inflateEnd(&z);
    if (rc != Z_STREAM_END) return std::nullopt;
    return out;
#else
    (void)compressed; (void)maxSize;
    return std::nullopt;
#endif
}

std::optional<std::string> inflateZlib(const std::string& compressed, size_t maxSize) {
#ifdef CECORE_HAVE_ZLIB
    z_stream z{};
    if (inflateInit2(&z, 15) != Z_OK) return std::nullopt;
    z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(compressed.data()));
    z.avail_in = static_cast<uInt>(compressed.size());
    std::string out;
    std::array<char, 65536> chunk{};
    int rc = Z_OK;
    while (rc == Z_OK) {
        z.next_out = reinterpret_cast<Bytef*>(chunk.data());
        z.avail_out = static_cast<uInt>(chunk.size());
        rc = inflate(&z, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) break;
        out.append(chunk.data(), chunk.size() - z.avail_out);
        if (out.size() > maxSize + 4) { rc = Z_MEM_ERROR; break; }
        if (rc == Z_OK && z.avail_in == 0 && z.avail_out != 0) break;
    }
    inflateEnd(&z);
    if (rc != Z_STREAM_END) return std::nullopt;
    return out;
#else
    (void)compressed; (void)maxSize;
    return std::nullopt;
#endif
}

std::optional<std::string> deflateRaw(const std::string& data) {
#ifdef CECORE_HAVE_ZLIB
    z_stream z{};
    if (deflateInit2(&z, Z_BEST_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) return std::nullopt;
    std::string out(deflateBound(&z, static_cast<uLong>(data.size())), '\0');
    z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(data.data()));
    z.avail_in = static_cast<uInt>(data.size());
    z.next_out = reinterpret_cast<Bytef*>(out.data());
    z.avail_out = static_cast<uInt>(out.size());
    const int rc = deflate(&z, Z_FINISH);
    out.resize(out.size() - z.avail_out);
    deflateEnd(&z);
    if (rc != Z_STREAM_END) return std::nullopt;
    return out;
#else
    (void)data;
    return std::nullopt;
#endif
}

} // namespace

std::string encodeCeBase85(const std::string& bytes) {
    std::string out;
    out.reserve((bytes.size() + 3) / 4 * 5);
    for (size_t at = 0; at < bytes.size(); at += 4) {
        const size_t have = std::min<size_t>(4, bytes.size() - at);
        uint32_t word = 0;
        for (size_t i = 0; i < 4; ++i)
            word = word << 8 | (i < have ? static_cast<unsigned char>(bytes[at + i]) : 0u);
        char digits[5];
        for (int i = 4; i >= 0; --i) { digits[i] = kAlphabet[word % 85]; word /= 85; }
        out.append(digits, have + 1);
    }
    return out;
}

std::optional<std::string> encodeTableFile(const std::string& data) {
    if (data.size() > 0xffffffffull) return std::nullopt;
    std::string sized(4, '\0');
    for (int i = 0; i < 4; ++i) sized[static_cast<size_t>(i)] = static_cast<char>((data.size() >> (8 * i)) & 0xff);
    sized += data;
    auto compressed = deflateRaw(sized);
    if (!compressed) return std::nullopt;
    return encodeCeBase85(*compressed);
}

std::optional<std::string> decodeEncodedText(const std::string& text, size_t maxSize) {
    if (auto data = decodeTableFile({"", "Ascii85", text}, maxSize)) return data;
    auto compressed = decodeCeBase85(text);
    if (!compressed) return std::nullopt;
    auto data = inflateZlib(*compressed, maxSize);
    if (!data) return std::nullopt;
    // A size in front, when it matches what follows.
    if (data->size() >= 4) {
        uint32_t size = 0;
        for (int i = 3; i >= 0; --i) size = size << 8 | static_cast<unsigned char>((*data)[static_cast<size_t>(i)]);
        if (size == data->size() - 4) return data->substr(4);
    }
    return data;
}

std::optional<std::string> decodeCeBase85(const std::string& text) {
    std::array<int, 256> value{};
    value.fill(-1);
    for (int i = 0; i < 85; ++i) value[static_cast<unsigned char>(kAlphabet[i])] = i;
    std::string digits;
    digits.reserve(text.size());
    for (unsigned char c : text) {
        if (std::isspace(c)) continue;
        if (value[c] < 0) return std::nullopt;
        digits.push_back(static_cast<char>(c));
    }
    if (digits.size() % 5 == 1) return std::nullopt;   // a single digit cannot carry a byte
    std::string out;
    out.reserve(digits.size() / 5 * 4 + 4);
    for (size_t at = 0; at < digits.size(); at += 5) {
        const size_t have = std::min<size_t>(5, digits.size() - at);
        uint64_t v = 0;
        for (size_t i = 0; i < 5; ++i)
            v = v * 85 + static_cast<uint64_t>(i < have ? value[static_cast<unsigned char>(digits[at + i])] : 84);
        if (v > 0xffffffffull && have == 5) return std::nullopt;
        const uint32_t word = static_cast<uint32_t>(v);
        const char bytes[4] = {char(word >> 24), char(word >> 16), char(word >> 8), char(word)};
        out.append(bytes, have == 5 ? 4 : have - 1);
    }
    return out;
}

std::map<std::string, EmbeddedTableFile> tableFilesFromXml(const std::string& rawSectionsXml) {
    std::map<std::string, EmbeddedTableFile> files;
    if (rawSectionsXml.find("<Files") == std::string::npos) return files;
    tinyxml2::XMLDocument doc;
    const std::string wrapped = "<sections>" + rawSectionsXml + "</sections>";
    if (doc.Parse(wrapped.c_str(), wrapped.size()) != tinyxml2::XML_SUCCESS) return files;
    for (auto* section = doc.RootElement()->FirstChildElement("Files"); section; section = section->NextSiblingElement("Files"))
        for (auto* file = section->FirstChildElement(); file; file = file->NextSiblingElement()) {
            EmbeddedTableFile f;
            f.name = file->Name();
            if (const char* name = file->Attribute("Name")) f.name = name;   // other writers name it this way
            if (const char* encoding = file->Attribute("Encoding")) f.encoding = encoding;
            if (const char* text = file->GetText()) f.text = text;
            files[f.name] = std::move(f);
        }
    return files;
}

static bool isXmlName(const std::string& name) {
    if (name.empty() || !(std::isalpha(static_cast<unsigned char>(name[0])) || name[0] == '_')) return false;
    if (name.size() >= 3 && strncasecmp(name.c_str(), "xml", 3) == 0) return false;
    return std::all_of(name.begin(), name.end(), [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.';
    });
}

std::optional<std::string> withTableFile(const std::string& rawSectionsXml, const std::string& name,
                                         const std::optional<std::string>& data) {
    tinyxml2::XMLDocument doc;
    const std::string wrapped = "<sections>" + rawSectionsXml + "</sections>";
    if (doc.Parse(wrapped.c_str(), wrapped.size()) != tinyxml2::XML_SUCCESS) return std::nullopt;
    auto* root = doc.RootElement();
    // Remove the file wherever it is (by element name or Name attribute).
    for (auto* section = root->FirstChildElement("Files"); section; section = section->NextSiblingElement("Files"))
        for (auto* file = section->FirstChildElement(); file;) {
            auto* next = file->NextSiblingElement();
            const char* attribute = file->Attribute("Name");
            if ((attribute && name == attribute) || (!attribute && name == file->Name())) section->DeleteChild(file);
            file = next;
        }
    if (data) {
        auto text = encodeTableFile(*data);
        if (!text) return std::nullopt;
        auto* section = root->FirstChildElement("Files");
        if (!section) section = root->InsertNewChildElement("Files");
        // CE names the element after the file; a name that is not an XML
        // name goes in a Name attribute, which tableFilesFromXml also reads.
        auto* file = section->InsertNewChildElement(isXmlName(name) ? name.c_str() : "File");
        if (!isXmlName(name)) file->SetAttribute("Name", name.c_str());
        file->SetAttribute("Encoding", "Ascii85");
        file->SetText(text->c_str());
    }
    std::string out;
    for (auto* node = root->FirstChild(); node; node = node->NextSibling()) {
        tinyxml2::XMLPrinter printer;
        node->Accept(&printer);
        out += printer.CStr();
    }
    return out;
}

std::optional<std::string> decodeTableFile(const EmbeddedTableFile& file, size_t maxSize) {
    if (!file.encoding.empty() && file.encoding != "Ascii85") return std::nullopt;
    if (file.text.size() > maxSize * 2) return std::nullopt;
    auto compressed = decodeCeBase85(file.text);
    if (!compressed) return std::nullopt;
    auto data = inflateRaw(*compressed, maxSize);
    if (!data || data->size() < 4) return std::nullopt;
    uint32_t size = 0;
    for (int i = 3; i >= 0; --i) size = size << 8 | static_cast<unsigned char>((*data)[static_cast<size_t>(i)]);
    if (size > data->size() - 4 || size > maxSize) return std::nullopt;
    return data->substr(4, size);
}

} // namespace ce

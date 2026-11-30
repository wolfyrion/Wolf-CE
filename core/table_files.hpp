#pragma once
/// Files embedded in a Cheat Engine table (<Files><Main.lua Encoding="Ascii85">).
///
/// Cheat Engine stores each file as text in its own Base85 alphabet
/// ("0-9A-Za-z!#$%()*+,-./:;=?@[]^_{}"), big-endian groups of five characters
/// for four bytes. The bytes are a raw deflate stream whose output starts with
/// the file's size as a 32-bit little-endian number, then the file itself.
/// Tables are untrusted: sizes are checked and capped.

#include <map>
#include <optional>
#include <string>

namespace ce {

/// The files of a table's <Files> section (in CheatTable::rawSectionsXml):
/// file name -> its encoded text and encoding, in table order.
struct EmbeddedTableFile { std::string name, encoding, text; };
std::map<std::string, EmbeddedTableFile> tableFilesFromXml(const std::string& rawSectionsXml);
/// rawSectionsXml with the file `name` set to `data` (added at the end of
/// <Files>, or replaced), or removed when `data` is nullopt; nullopt when
/// the sections are not valid XML or the data cannot be encoded.
std::optional<std::string> withTableFile(const std::string& rawSectionsXml, const std::string& name,
                                         const std::optional<std::string>& data);

/// The contents of one embedded file, or nullopt when it cannot be decoded
/// (unknown encoding, damaged text, larger than `maxSize`).
std::optional<std::string> decodeTableFile(const EmbeddedTableFile& file, size_t maxSize = 64u << 20);

/// The Base85 step alone (exposed for tests).
std::optional<std::string> decodeCeBase85(const std::string& text);
/// The inverse: bytes as Cheat Engine's Base85 text (a final partial group
/// of n bytes as n + 1 characters).
std::string encodeCeBase85(const std::string& bytes);

/// Bytes as an embedded file's text (the size, raw deflate, Base85), which
/// decodeTableFile reads back; CE's encodeFunction strings use it too.
std::optional<std::string> encodeTableFile(const std::string& data);
/// Text from encodeTableFile, or Base85 of a zlib stream (with or without
/// the size in front), as other writers make it; nullopt when neither.
std::optional<std::string> decodeEncodedText(const std::string& text, size_t maxSize = 64u << 20);

} // namespace ce

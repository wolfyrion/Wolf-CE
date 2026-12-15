#include "core/ruby_marshal.hpp"

#include "core/json.hpp"

#include <unordered_map>

namespace ce {

namespace {

constexpr size_t kMaxInput = size_t(64) << 20;
constexpr int kMaxDepth = 200;
constexpr size_t kMaxDumps = 64;

struct Reader {
    const std::string& s;
    size_t pos = 0;
    RubyData& data;
    std::vector<std::string> symbols;
    std::string error;
    int dump = 0;

    bool fail(std::string why) {
        if (error.empty()) error = std::move(why) + " at byte " + std::to_string(pos);
        return false;
    }
    size_t left() const { return s.size() - pos; }

    bool byte(uint8_t& out) {
        if (!left()) return fail("the data ends early");
        out = static_cast<uint8_t>(s[pos++]);
        return true;
    }
    // Ruby's packed integer (r_long).
    bool packed(int64_t& out) {
        uint8_t b;
        if (!byte(b)) return false;
        const int c = static_cast<int8_t>(b);
        if (c == 0) { out = 0; return true; }
        if (c > 0) {
            if (c > 4) { out = c - 5; return true; }
            if (left() < size_t(c)) return fail("the data ends early");
            uint64_t x = 0;
            for (int i = 0; i < c; ++i) x |= uint64_t(uint8_t(s[pos++])) << (8 * i);
            out = int64_t(x);
            return true;
        }
        if (c < -4) { out = c + 5; return true; }
        const int n = -c;
        if (left() < size_t(n)) return fail("the data ends early");
        int64_t x = -1;
        for (int i = 0; i < n; ++i) {
            x &= ~(int64_t(0xff) << (8 * i));
            x |= int64_t(uint8_t(s[pos++])) << (8 * i);
        }
        out = x;
        return true;
    }
    bool count(int64_t& out, size_t perItem) {
        if (!packed(out)) return false;
        if (out < 0 || uint64_t(out) > left() / perItem) return fail("a count larger than the data");
        return true;
    }
    bool bytes(std::string& out) {
        int64_t n;
        if (!count(n, 1)) return false;
        out.assign(s, pos, size_t(n));
        pos += size_t(n);
        return true;
    }
    bool symbol(std::string& out) {
        uint8_t t;
        if (!byte(t)) return false;
        if (t == ':') {
            if (!bytes(out)) return false;
            symbols.push_back(out);
            return true;
        }
        if (t == ';') {
            int64_t i;
            if (!packed(i)) return false;
            if (i < 0 || uint64_t(i) >= symbols.size()) return fail("a symbol link to no symbol");
            out = symbols[size_t(i)];
            return true;
        }
        if (t == 'I') return fail("a symbol with an encoding (not read)");
        return fail("a symbol expected");
    }
    int add(RubyNode node) {
        data.nodes.push_back(std::move(node));
        return int(data.nodes.size() - 1);
    }
    void entry(int node) { data.objects[size_t(dump)].push_back(node); }

    bool ivarList(int node, int depth) {
        int64_t n;
        if (!count(n, 2)) return false;
        for (int64_t i = 0; i < n; ++i) {
            std::string name;
            if (!symbol(name)) return false;
            const int v = value(depth + 1);
            if (v < 0) return false;
            data.nodes[size_t(node)].ivars.emplace_back(std::move(name), v);
        }
        return true;
    }

    // One value; its node, or -1.
    int value(int depth) {
        if (depth > kMaxDepth) { fail("values nested too deep"); return -1; }
        uint8_t t;
        if (!byte(t)) return -1;
        RubyNode node;
        node.type = char(t);
        switch (t) {
        case '0': case 'T': case 'F': return add(std::move(node));
        case 'i': if (!packed(node.integer)) return -1; return add(std::move(node));
        case ':': {
            if (!bytes(node.bytes)) return -1;
            symbols.push_back(node.bytes);
            return add(std::move(node));
        }
        case ';': {
            int64_t i;
            if (!packed(i)) return -1;
            if (i < 0 || uint64_t(i) >= symbols.size()) { fail("a symbol link to no symbol"); return -1; }
            node.type = ':';
            node.bytes = symbols[size_t(i)];
            return add(std::move(node));
        }
        case '@': {
            if (!packed(node.integer)) return -1;
            if (node.integer < 0 || uint64_t(node.integer) >= data.objects[size_t(dump)].size()) { fail("a link to no object"); return -1; }
            return add(std::move(node));
        }
        case 'f': case '"': case 'c': case 'm': case 'M': {
            if (!bytes(node.bytes)) return -1;
            const int n = add(std::move(node));
            entry(n);
            return n;
        }
        case 'l': {
            uint8_t sign;
            if (!byte(sign)) return -1;
            if (sign != '+' && sign != '-') { fail("a big integer without its sign"); return -1; }
            int64_t words;
            if (!count(words, 2)) return -1;
            node.bytes.assign(1, char(sign));
            node.bytes.append(s, pos, size_t(words) * 2);
            pos += size_t(words) * 2;
            const int n = add(std::move(node));
            entry(n);
            return n;
        }
        case '/': {
            if (!bytes(node.bytes)) return -1;
            uint8_t options;
            if (!byte(options)) return -1;
            node.integer = options;
            const int n = add(std::move(node));
            entry(n);
            return n;
        }
        case '[': case '{': case '}': {
            const int n = add(std::move(node));
            entry(n);
            int64_t count_;
            if (!count(count_, t == '[' ? 1 : 2)) return -1;
            for (int64_t i = 0; i < count_ * (t == '[' ? 1 : 2); ++i) {
                const int v = value(depth + 1);
                if (v < 0) return -1;
                data.nodes[size_t(n)].items.push_back(v);
            }
            if (t == '}') {
                const int d = value(depth + 1);
                if (d < 0) return -1;
                data.nodes[size_t(n)].hashDefault = d;
            }
            return n;
        }
        case 'o': case 'S': {
            if (!symbol(node.className)) return -1;
            const int n = add(std::move(node));
            entry(n);
            if (!ivarList(n, depth)) return -1;
            return n;
        }
        case 'u': {
            if (!symbol(node.className)) return -1;
            if (!bytes(node.bytes)) return -1;
            const int n = add(std::move(node));
            entry(n);
            return n;
        }
        case 'U': {
            if (!symbol(node.className)) return -1;
            const int n = add(std::move(node));
            entry(n);
            const int v = value(depth + 1);
            if (v < 0) return -1;
            data.nodes[size_t(n)].items.push_back(v);
            return n;
        }
        case 'I': {
            const size_t at = pos;
            const int n = value(depth + 1);
            if (n < 0) return -1;
            const char inner = data.nodes[size_t(n)].type;
            if (inner == 'o' || inner == 'S' || inner == '@' || data.nodes[size_t(n)].ivarWrapped) {
                pos = at;
                fail("instance variables around a value that cannot have them");
                return -1;
            }
            data.nodes[size_t(n)].ivarWrapped = true;
            if (!ivarList(n, depth)) return -1;
            return n;
        }
        case 'e': {
            std::string module;
            if (!symbol(module)) return -1;
            const int n = value(depth + 1);
            if (n < 0) return -1;
            if (data.nodes[size_t(n)].type == '@') { fail("a module around a link"); return -1; }
            auto& ext = data.nodes[size_t(n)].extendedBy;
            ext.insert(ext.begin(), module);
            return n;
        }
        case 'C': {
            std::string cls;
            if (!symbol(cls)) return -1;
            const int n = value(depth + 1);
            if (n < 0) return -1;
            auto& inner = data.nodes[size_t(n)];
            if (std::string("\"[{}/").find(inner.type) == std::string::npos || !inner.className.empty() || !inner.extendedBy.empty()) {
                fail("a user class around a value that cannot have one");
                return -1;
            }
            inner.className = cls;
            return n;
        }
        default:
            --pos;
            fail(std::string("an unknown type byte 0x") + "0123456789abcdef"[t >> 4] + "0123456789abcdef"[t & 15]);
            return -1;
        }
    }
};

struct Writer {
    const RubyData& data;
    std::string out;
    std::unordered_map<std::string, int64_t> symbols;

    void packed(int64_t x) {
        if (x == 0) { out += char(0); return; }
        if (x > 0 && x < 123) { out += char(x + 5); return; }
        if (x < 0 && x > -124) { out += char((x - 5) & 0xff); return; }
        char buf[9];
        int i = 1;
        for (; i <= 8; ++i) {
            buf[i] = char(x & 0xff);
            x >>= 8;   // arithmetic: int64 right shift keeps the sign
            if (x == 0) { buf[0] = char(i); break; }
            if (x == -1) { buf[0] = char(-i); break; }
        }
        out.append(buf, size_t(i) + 1);
    }
    void bytes(const std::string& b) { packed(int64_t(b.size())); out += b; }
    void symbol(const std::string& name) {
        auto it = symbols.find(name);
        if (it != symbols.end()) { out += ';'; packed(it->second); return; }
        const int64_t index = int64_t(symbols.size());
        symbols.emplace(name, index);
        out += ':';
        bytes(name);
    }
    void ivarList(const RubyNode& n) {
        packed(int64_t(n.ivars.size()));
        for (const auto& [name, v] : n.ivars) { symbol(name); value(v); }
    }
    void value(int index) {
        const RubyNode& n = data.nodes[size_t(index)];
        if (n.ivarWrapped) out += 'I';
        for (const auto& m : n.extendedBy) { out += 'e'; symbol(m); }
        const bool userClass = !n.className.empty() && std::string("\"[{}/").find(n.type) != std::string::npos;
        if (userClass) { out += 'C'; symbol(n.className); }
        switch (n.type) {
        case '0': case 'T': case 'F': out += n.type; break;
        case 'i': out += 'i'; packed(n.integer); break;
        case ':': symbol(n.bytes); break;
        case '@': out += '@'; packed(n.integer); break;
        case 'f': case '"': case 'c': case 'm': case 'M': out += n.type; bytes(n.bytes); break;
        case 'l':
            out += 'l';
            out += n.bytes.empty() ? '+' : n.bytes[0];
            packed(int64_t(n.bytes.size() > 1 ? (n.bytes.size() - 1) / 2 : 0));
            if (n.bytes.size() > 1) out.append(n.bytes, 1, (n.bytes.size() - 1) / 2 * 2);
            break;
        case '/': out += '/'; bytes(n.bytes); out += char(n.integer & 0xff); break;
        case '[':
            out += '[';
            packed(int64_t(n.items.size()));
            for (int v : n.items) value(v);
            break;
        case '{': case '}':
            out += n.type;
            packed(int64_t(n.items.size() / 2));
            for (size_t i = 0; i + 1 < n.items.size(); i += 2) { value(n.items[i]); value(n.items[i + 1]); }
            if (n.type == '}') {
                if (n.hashDefault >= 0) value(n.hashDefault);
                else out += '0';
            }
            break;
        case 'o': case 'S':
            out += n.type;
            symbol(n.className);
            ivarList(n);
            return;   // the members are the ivars
        case 'u': out += 'u'; symbol(n.className); bytes(n.bytes); break;
        case 'U':
            out += 'U';
            symbol(n.className);
            if (!n.items.empty()) value(n.items[0]);
            else out += '0';
            break;
        default: out += '0'; break;
        }
        if (n.ivarWrapped) ivarList(n);
    }
};

}  // namespace

std::optional<RubyData> parseRubyMarshal(const std::string& bytes, std::string* error) {
    auto failed = [&](const std::string& why) -> std::optional<RubyData> {
        if (error) *error = why;
        return std::nullopt;
    };
    if (bytes.size() > kMaxInput) return failed("larger than 64 MiB");
    RubyData data;
    Reader r{bytes, 0, data, {}, {}, 0};
    while (r.pos < bytes.size()) {
        if (data.roots.size() >= kMaxDumps) return failed("more than 64 parts");
        if (r.left() < 2 || uint8_t(bytes[r.pos]) != 4 || uint8_t(bytes[r.pos + 1]) != 8) {
            if (data.roots.empty()) return failed("not Ruby Marshal 4.8 data");
            r.fail("not Ruby Marshal 4.8 data after part " + std::to_string(data.roots.size()));
            return failed(r.error);
        }
        r.pos += 2;
        r.symbols.clear();
        r.dump = int(data.roots.size());
        data.objects.emplace_back();
        const int root = r.value(0);
        if (root < 0) return failed(r.error.empty() ? "unreadable" : r.error);
        data.roots.push_back(root);
    }
    if (data.roots.empty()) return failed("empty");
    return data;
}

std::string writeRubyMarshal(const RubyData& data) {
    std::string out;
    for (int root : data.roots) {
        Writer w{data, {}, {}};
        w.out = "\x04\x08";
        w.value(root);
        out += w.out;
    }
    return out;
}

int rubyResolve(const RubyData& data, int dump, int node) {
    for (int hops = 0; node >= 0 && size_t(node) < data.nodes.size() && data.nodes[size_t(node)].type == '@'; ++hops) {
        if (hops > 4 || dump < 0 || size_t(dump) >= data.objects.size()) return -1;
        const auto& objs = data.objects[size_t(dump)];
        const int64_t i = data.nodes[size_t(node)].integer;
        if (i < 0 || uint64_t(i) >= objs.size()) return -1;
        node = objs[size_t(i)];
    }
    return node >= 0 && size_t(node) < data.nodes.size() ? node : -1;
}

int rubyIvar(const RubyData& data, int node, const std::string& name) {
    if (node < 0 || size_t(node) >= data.nodes.size()) return -1;
    const std::string at = name.empty() || name[0] == '@' ? name : "@" + name;
    for (const auto& [n, v] : data.nodes[size_t(node)].ivars)
        if (n == at || n == name) return v;
    return -1;
}

std::optional<int64_t> rubyInteger(const RubyData& data, int node) {
    if (node < 0 || size_t(node) >= data.nodes.size()) return std::nullopt;
    const RubyNode& n = data.nodes[size_t(node)];
    if (n.type == 'i') return n.integer;
    if (n.type == 'l' && n.bytes.size() > 1 && n.bytes.size() <= 9) {
        uint64_t x = 0;
        for (size_t i = 1; i < n.bytes.size(); ++i) x |= uint64_t(uint8_t(n.bytes[i])) << (8 * (i - 1));
        if (x > uint64_t(INT64_MAX)) return std::nullopt;
        return n.bytes[0] == '-' ? -int64_t(x) : int64_t(x);
    }
    return std::nullopt;
}

std::optional<std::string> rubyString(const RubyData& data, int node) {
    if (node < 0 || size_t(node) >= data.nodes.size()) return std::nullopt;
    const RubyNode& n = data.nodes[size_t(node)];
    if (n.type == '"' || n.type == ':') return n.bytes;
    return std::nullopt;
}

static std::string keyText(const RubyData& data, int dump, int key) {
    key = rubyResolve(data, dump, key);
    if (key < 0) return {};
    const RubyNode& k = data.nodes[size_t(key)];
    if (k.type == '"' || k.type == ':') return k.bytes;
    if (auto i = rubyInteger(data, key)) return std::to_string(*i);
    return {};
}

int rubyHashValue(const RubyData& data, int dump, int node, const std::string& key) {
    node = rubyResolve(data, dump, node);
    if (node < 0) return -1;
    const RubyNode& h = data.nodes[size_t(node)];
    if (h.type != '{' && h.type != '}') return -1;
    for (size_t i = 0; i + 1 < h.items.size(); i += 2)
        if (keyText(data, dump, h.items[i]) == key) return h.items[i + 1];
    return -1;
}

static void toJson(const RubyData& data, int dump, int index, int depth, std::string& out) {
    if (index < 0 || size_t(index) >= data.nodes.size()) { out += "null"; return; }
    const RubyNode& n = data.nodes[size_t(index)];
    auto str = [&](const std::string& s) { out += '"'; out += json::escape(s); out += '"'; };
    switch (n.type) {
    case '0': out += "null"; return;
    case 'T': out += "true"; return;
    case 'F': out += "false"; return;
    case 'i': out += std::to_string(n.integer); return;
    case 'l': {
        if (auto v = rubyInteger(data, index)) out += std::to_string(*v);
        else str("(big integer)");
        return;
    }
    case 'f': {
        const bool number = !n.bytes.empty() && n.bytes.find_first_not_of("0123456789.-+e") == std::string::npos;
        if (number) out += n.bytes; else str(n.bytes);
        return;
    }
    case '"': case ':': str(n.bytes); return;
    case '@': out += "{\"@link\":" + std::to_string(n.integer) + "}"; return;
    default: break;
    }
    if (depth <= 0) { out += "\"...\""; return; }
    if (n.type == '[') {
        out += '[';
        for (size_t i = 0; i < n.items.size(); ++i) {
            if (i) out += ',';
            toJson(data, dump, n.items[i], depth - 1, out);
        }
        out += ']';
        return;
    }
    out += '{';
    bool first = true;
    auto member = [&](const std::string& name) {
        if (!first) out += ',';
        first = false;
        str(name);
        out += ':';
    };
    if (!n.className.empty()) { member("@class"); str(n.className); }
    if (n.type == '{' || n.type == '}') {
        for (size_t i = 0; i + 1 < n.items.size(); i += 2) {
            member(keyText(data, dump, n.items[i]));
            toJson(data, dump, n.items[i + 1], depth - 1, out);
        }
    }
    if (n.type == 'u') { member("@bytes"); out += std::to_string(n.bytes.size()); }
    for (const auto& [name, v] : n.ivars) {
        member(name.size() > 1 && name[0] == '@' ? name.substr(1) : name);
        toJson(data, dump, v, depth - 1, out);
    }
    out += '}';
}

std::string rubyToJson(const RubyData& data, int dump, int node, int depth) {
    std::string out;
    toJson(data, dump, node, depth, out);
    return out;
}

}  // namespace ce

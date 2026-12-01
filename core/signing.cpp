// Ed25519 signatures for trainers: see signing.hpp.
#include "core/signing.hpp"

#include <cctype>
#include <cstring>
#include <memory>
#include <sstream>

#ifdef CECORE_HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

namespace ce::sign {

std::string toHex(const uint8_t* data, size_t size) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (size_t i = 0; i < size; ++i) {
        out += digits[data[i] >> 4];
        out += digits[data[i] & 15];
    }
    return out;
}

template <size_t N> std::optional<std::array<uint8_t, N>> fromHex(const std::string& text) {
    if (text.size() != 2 * N) return std::nullopt;
    std::array<uint8_t, N> out{};
    for (size_t i = 0; i < N; ++i) {
        int v = 0;
        for (int k = 0; k < 2; ++k) {
            const char c = static_cast<char>(std::tolower(static_cast<unsigned char>(text[2 * i + k])));
            const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
            if (d < 0) return std::nullopt;
            v = v * 16 + d;
        }
        out[i] = static_cast<uint8_t>(v);
    }
    return out;
}
template std::optional<std::array<uint8_t, 32>> fromHex<32>(const std::string&);
template std::optional<std::array<uint8_t, 64>> fromHex<64>(const std::string&);

std::string keyText(const SecretKey& secret, const std::string& author) {
    std::string name;
    for (char c : author) if (c != '\n' && c != '\r') name += c;
    return "wolfce-signing-key 1\n" + toHex(secret) + "\n" + name.substr(0, 100) + "\n";
}

bool parseKeyText(const std::string& text, SecretKey& secret, std::string& author) {
    std::istringstream in(text);
    std::string head, hex;
    if (!std::getline(in, head) || head != "wolfce-signing-key 1" || !std::getline(in, hex)) return false;
    auto parsed = fromHex<32>(hex);
    if (!parsed) return false;
    secret = *parsed;
    std::getline(in, author);
    if (author.size() > 100) author.resize(100);
    return true;
}

#ifdef CECORE_HAVE_OPENSSL

namespace {
struct PkeyFree { void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); } };
struct CtxFree { void operator()(EVP_MD_CTX* c) const { EVP_MD_CTX_free(c); } };
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using Ctx = std::unique_ptr<EVP_MD_CTX, CtxFree>;
} // namespace

bool available() { return true; }

std::optional<KeyPair> generate(std::string* error) {
    KeyPair pair;
    if (RAND_bytes(pair.secretKey.data(), static_cast<int>(pair.secretKey.size())) != 1) {
        if (error) *error = "no random numbers from OpenSSL";
        return std::nullopt;
    }
    auto pub = publicKeyOf(pair.secretKey);
    if (!pub) {
        if (error) *error = "OpenSSL could not make an Ed25519 key";
        return std::nullopt;
    }
    pair.publicKey = *pub;
    return pair;
}

std::optional<PublicKey> publicKeyOf(const SecretKey& secret) {
    Pkey key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, secret.data(), secret.size()));
    if (!key) return std::nullopt;
    PublicKey pub{};
    size_t len = pub.size();
    if (EVP_PKEY_get_raw_public_key(key.get(), pub.data(), &len) != 1 || len != pub.size()) return std::nullopt;
    return pub;
}

std::optional<Signature> sign(const SecretKey& secret, const std::vector<uint8_t>& message) {
    Pkey key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, secret.data(), secret.size()));
    Ctx ctx(EVP_MD_CTX_new());
    if (!key || !ctx || EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) return std::nullopt;
    Signature sig{};
    size_t len = sig.size();
    if (EVP_DigestSign(ctx.get(), sig.data(), &len, message.data(), message.size()) != 1 || len != sig.size()) return std::nullopt;
    return sig;
}

namespace {
bool verifyRaw(const PublicKey& pub, const uint8_t* message, size_t size, const Signature& signature) {
    Pkey key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub.data(), pub.size()));
    Ctx ctx(EVP_MD_CTX_new());
    if (!key || !ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) return false;
    return EVP_DigestVerify(ctx.get(), signature.data(), signature.size(), message, size) == 1;
}

// A public key that is no key: one of the curve's few points of small order
// (all zero bytes is one). For such a "key" a signature anyone can write,
// the neutral point and zero, verifies for one message in eight or more,
// and OpenSSL does not refuse it. Found by fuzz_app_update. A real key
// never verifies that signature, so it is the test: 128 messages miss a
// weak key with a chance below one in ten million.
bool weakPublicKey(const PublicKey& pub) {
    Signature neutral{};
    neutral[0] = 1;   // R: the neutral point (y = 1); S: zero
    for (uint8_t i = 0; i < 128; ++i)
        if (verifyRaw(pub, &i, 1, neutral)) return true;
    return false;
}
} // namespace

bool verify(const PublicKey& pub, const std::vector<uint8_t>& message, const Signature& signature) {
    if (weakPublicKey(pub)) return false;
    return verifyRaw(pub, message.data(), message.size(), signature);
}

std::optional<Digest> sha256(const uint8_t* data, size_t size) {
    Digest out{};
    unsigned int len = 0;
    if (EVP_Digest(data, size, out.data(), &len, EVP_sha256(), nullptr) != 1 || len != out.size()) return std::nullopt;
    return out;
}

#else

bool available() { return false; }
std::optional<KeyPair> generate(std::string* error) {
    if (error) *error = "this Wolf CE was built without OpenSSL, so it cannot sign";
    return std::nullopt;
}
std::optional<PublicKey> publicKeyOf(const SecretKey&) { return std::nullopt; }
std::optional<Signature> sign(const SecretKey&, const std::vector<uint8_t>&) { return std::nullopt; }
bool verify(const PublicKey&, const std::vector<uint8_t>&, const Signature&) { return false; }
std::optional<Digest> sha256(const uint8_t*, size_t) { return std::nullopt; }

#endif

std::string fingerprint(const PublicKey& key) {
    auto digest = sha256(key.data(), key.size());
    const std::string hex = digest ? toHex(digest->data(), 8) : toHex(key.data(), 8);
    std::string out;
    for (size_t i = 0; i < hex.size(); ++i) {
        if (i && i % 4 == 0) out += ' ';
        out += static_cast<char>(std::toupper(static_cast<unsigned char>(hex[i])));
    }
    return out;
}

} // namespace ce::sign

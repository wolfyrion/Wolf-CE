#pragma once
/// Ed25519 signatures (OpenSSL) for trainers: an author signs what a trainer
/// does, and anyone can check that it is unchanged and who signed it. A
/// signature says who made a file, not that they are honest.
/// Without OpenSSL at build time, available() is false and signing fails.

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ce::sign {

using PublicKey = std::array<uint8_t, 32>;
using SecretKey = std::array<uint8_t, 32>;
using Signature = std::array<uint8_t, 64>;
using Digest = std::array<uint8_t, 32>;

bool available();

struct KeyPair {
    PublicKey publicKey{};
    SecretKey secretKey{};
};

std::optional<KeyPair> generate(std::string* error = nullptr);
std::optional<PublicKey> publicKeyOf(const SecretKey& secret);
std::optional<Signature> sign(const SecretKey& secret, const std::vector<uint8_t>& message);
bool verify(const PublicKey& key, const std::vector<uint8_t>& message, const Signature& signature);
std::optional<Digest> sha256(const uint8_t* data, size_t size);

/// A short name for a key, to compare by eye: "3F2A 91C0 5D17 E8B4"
/// (the first 8 bytes of its SHA-256).
std::string fingerprint(const PublicKey& key);

std::string toHex(const uint8_t* data, size_t size);
template <size_t N> std::string toHex(const std::array<uint8_t, N>& a) { return toHex(a.data(), a.size()); }
/// Exactly 2*N hex digits, else nothing.
template <size_t N> std::optional<std::array<uint8_t, N>> fromHex(const std::string& text);

/// A signing key as text, for a key file or the keyring:
/// "wolfce-signing-key 1\n<secret hex>\n<author name>\n".
std::string keyText(const SecretKey& secret, const std::string& author);
bool parseKeyText(const std::string& text, SecretKey& secret, std::string& author);

} // namespace ce::sign

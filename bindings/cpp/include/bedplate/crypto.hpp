#ifndef BEDPLATE_CRYPTO_HPP
#define BEDPLATE_CRYPTO_HPP

#include <bedplate_crypto.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>
#if __cplusplus >= 202002L || (defined(_MSVC_LANG) && _MSVC_LANG >= 202002L)
#include <span>
#endif

namespace bedplate::crypto {

template<class T>
struct [[nodiscard]] Result {
    BpStatus status;
    std::optional<T> value;
    explicit operator bool() const noexcept { return status == BP_OK && value.has_value(); }
    const T* operator->() const noexcept { return value ? &*value : nullptr; }
    T* operator->() noexcept { return value ? &*value : nullptr; }
};

/// Borrowed binary input. Keep the referenced storage alive for the call.
struct Bytes {
    const std::uint8_t* data;
    std::size_t size;
    Bytes(const std::uint8_t* ptr, std::size_t len) noexcept : data(ptr), size(len) {}
    Bytes(std::string_view text) noexcept
        : data(reinterpret_cast<const std::uint8_t*>(text.data())), size(text.size()) {}
#if defined(__cpp_lib_span)
    Bytes(std::span<const std::uint8_t> bytes) noexcept : data(bytes.data()), size(bytes.size()) {}
#endif
};

/// Shared secret wiped when released. Copying is disabled.
class SharedSecret {
public:
    SharedSecret() = default;
    SharedSecret(const SharedSecret&) = delete;
    SharedSecret& operator=(const SharedSecret&) = delete;
    SharedSecret(SharedSecret&& other) noexcept : bytes_(other.bytes_) { other.clear(); }
    SharedSecret& operator=(SharedSecret&& other) noexcept {
        if (this != &other) {
            clear();
            bytes_ = other.bytes_;
            other.clear();
        }
        return *this;
    }
    ~SharedSecret() { clear(); }
    [[nodiscard]] Bytes expose() const noexcept { return {bytes_.data(), bytes_.size()}; }

private:
    friend class MlKem768;
    void clear() noexcept { bp_wipe(bytes_.data(), bytes_.size()); }
    std::array<std::uint8_t, BP_SHARED_SECRET_LEN> bytes_{};
};

/// FIPS 203 ML-KEM-768 operations. Each operation reports a stable ABI status.
class MlKem768 {
public:
    struct PublicKey { std::array<std::uint8_t, BP_MLKEM768_PUBLIC_LEN> bytes{}; };
    struct Ciphertext { std::array<std::uint8_t, BP_MLKEM768_CIPHERTEXT_LEN> bytes{}; };
    struct Encapsulation { Ciphertext ciphertext; SharedSecret shared_secret; };

    class KeyPair {
    public:
        KeyPair(KeyPair&&) noexcept = default;
        KeyPair& operator=(KeyPair&&) noexcept = default;
        [[nodiscard]] Result<PublicKey> public_key() const noexcept {
            PublicKey key;
            const auto code = bp_mlkem768_public_key(handle_.get(), key.bytes.data(), key.bytes.size());
            return {code, code == BP_OK ? std::optional<PublicKey>{key} : std::nullopt};
        }
    private:
        friend class MlKem768;
        explicit KeyPair(BpKemKeyPair* key) noexcept : handle_(key, bp_mlkem768_keypair_free) {}
        std::unique_ptr<BpKemKeyPair, decltype(&bp_mlkem768_keypair_free)> handle_;
    };

    [[nodiscard]] static Result<KeyPair> generate_keypair() noexcept {
        BpKemKeyPair* key = nullptr;
        const auto code = bp_mlkem768_keypair_generate(&key);
        if (code != BP_OK) return {code, std::nullopt};
        return {code, KeyPair{key}};
    }

    [[nodiscard]] static Result<Encapsulation> encapsulate(const PublicKey& key) noexcept {
        Encapsulation result;
        auto& ct = result.ciphertext.bytes;
        auto& secret = result.shared_secret.bytes_;
        const auto code = bp_mlkem768_encapsulate(key.bytes.data(), key.bytes.size(),
                                                  ct.data(), ct.size(), secret.data(), secret.size());
        if (code != BP_OK) return {code, std::nullopt};
        return {code, std::move(result)};
    }

    /// FIPS 203 implicit rejection requires key confirmation in the caller's protocol.
    [[nodiscard]] static Result<SharedSecret> decapsulate(const KeyPair& key, const Ciphertext& ciphertext) noexcept {
        SharedSecret secret;
        const auto& ct = ciphertext.bytes;
        const auto code = bp_mlkem768_decapsulate(key.handle_.get(), ct.data(), ct.size(),
                                                 secret.bytes_.data(), secret.bytes_.size());
        if (code != BP_OK) return {code, std::nullopt};
        return {code, std::move(secret)};
    }
};

/// Pure FIPS 204 ML-DSA-65 with an empty context string.
class MlDsa65 {
public:
    struct PublicKey { std::array<std::uint8_t, BP_MLDSA65_PUBLIC_LEN> bytes{}; };
    struct Signature { std::array<std::uint8_t, BP_MLDSA65_SIGNATURE_LEN> bytes{}; };

    class KeyPair {
    public:
        KeyPair(KeyPair&&) noexcept = default;
        KeyPair& operator=(KeyPair&&) noexcept = default;
        [[nodiscard]] Result<PublicKey> public_key() const noexcept {
            PublicKey key;
            const auto code = bp_mldsa65_public_key(handle_.get(), key.bytes.data(), key.bytes.size());
            return {code, code == BP_OK ? std::optional<PublicKey>{key} : std::nullopt};
        }
    private:
        friend class MlDsa65;
        explicit KeyPair(BpSignKeyPair* key) noexcept : handle_(key, bp_mldsa65_keypair_free) {}
        std::unique_ptr<BpSignKeyPair, decltype(&bp_mldsa65_keypair_free)> handle_;
    };

    [[nodiscard]] static Result<KeyPair> generate_keypair() noexcept {
        BpSignKeyPair* key = nullptr;
        const auto code = bp_mldsa65_keypair_generate(&key);
        if (code != BP_OK) return {code, std::nullopt};
        return {code, KeyPair{key}};
    }

    [[nodiscard]] static Result<Signature> sign(const KeyPair& key, Bytes message) noexcept {
        Signature signature;
        auto& sig = signature.bytes;
        const auto code = bp_mldsa65_sign(key.handle_.get(), message.data, message.size, sig.data(), sig.size());
        if (code != BP_OK) return {code, std::nullopt};
        return {code, signature};
    }

    [[nodiscard]] static BpStatus verify(const PublicKey& key, Bytes message, const Signature& signature) noexcept {
        const auto& pk = key.bytes;
        const auto& sig = signature.bytes;
        return bp_mldsa65_verify(pk.data(), pk.size(), message.data, message.size, sig.data(), sig.size());
    }
};

} // namespace bedplate::crypto
#endif

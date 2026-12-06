#include <bedplate/crypto.hpp>
#include <cstring>
#include <type_traits>

int main() {
    using namespace bedplate::crypto;
    static_assert(!std::is_copy_constructible_v<MlKem768::KeyPair>);
    static_assert(!std::is_copy_constructible_v<SharedSecret>);
    const auto keys = MlKem768::generate_keypair();
    if (!keys) return 1;
    const auto public_key = keys->public_key();
    if (!public_key) return 2;
    const auto encapsulation = MlKem768::encapsulate(*public_key.value);
    if (!encapsulation) return 3;
    const auto recovered = MlKem768::decapsulate(*keys.value, encapsulation->ciphertext);
    if (!recovered) return 4;
    const auto expected = encapsulation->shared_secret.expose();
    if (std::memcmp(expected.data, recovered->expose().data, expected.size) != 0) return 5;

    const auto signing_keys = MlDsa65::generate_keypair();
    if (!signing_keys) return 6;
    const auto verification_key = signing_keys->public_key();
    const auto signature = MlDsa65::sign(*signing_keys.value, std::string_view("Bedplate Crypto"));
    if (!signature || !verification_key) return 7;
    if (MlDsa65::verify(*verification_key.value, std::string_view("Bedplate Crypto"), *signature.value) != BP_OK) return 8;
    if (MlDsa65::verify(*verification_key.value, std::string_view("modified"), *signature.value) != BP_AUTHENTICATION) return 9;
    return 0;
}

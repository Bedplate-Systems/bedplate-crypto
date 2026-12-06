# Native SDK

Build and install matching headers, import library and shared/static libraries using CMake.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
cmake --install build --config Release --prefix ./install
```

Point `CMAKE_PREFIX_PATH` at the installation prefix. DLL consumers must make the installed DLL available to the Windows loader (for example, colocate it with the executable). Choose static linkage by setting `BedplateCrypto_USE_STATIC_LIBS` before the first `find_package` call.

```cmake
find_package(BedplateCrypto CONFIG REQUIRED)
target_link_libraries(my_application PRIVATE Bedplate::Crypto)
```

## C ABI v1

The [generated header](../bindings/c/include/bedplate_crypto.h) defines function signatures, byte sizes and stable status codes. See the [C example](../tests/interoperability/native.c) for the complete ML-KEM round trip.

- Call `bp_abi_version()` to verify that the major ABI matches the header.
- Key generation transfers a handle through the writable output pointer, initializing it to null on failure. Free it once using its matching function. The free function accepts null.
- Public key export writes an exact-size raw FIPS public key. ML-KEM encapsulation takes raw public key bytes and writes fixed-size ciphertext and shared secret. Decapsulation takes a key-pair handle and fixed-size ciphertext. Valid-length ciphertext has implicit rejection semantics as defined by FIPS 203.
- ML-DSA signing accepts a key-pair handle and verification accepts raw public key bytes. Signatures use raw FIPS 204 encoding and pure mode with empty context. Verify returns `BP_AUTHENTICATION` if validation fails. Message size is bounded to 64 MiB.
- Input buffers remain readable and unchanged during a call. Output buffers are initialized on success and must be writable and disjoint from inputs, handles and other output buffers. Match the precise size constants, and use null for a zero-length message only. Check status before reading an output.
- A live handle may be shared for read-only operations. Synchronize ownership and destruction externally. Resources allocated by Rust must be released by Bedplate. Call `bp_wipe` for caller-owned secret byte buffers when their final use ends.
- Null pointers, invalid lengths and provider errors produce status codes. Forged pointers or handles outside their lifetime violate the ABI memory contract. Rust unwinds are caught at exported operation boundaries. Process aborts are outside the status-code model.

Regenerate the header with `cbindgen --config cbindgen.toml --crate bedplate-crypto-ffi --output bindings/c/include/bedplate_crypto.h`.

## C++

Include `<bedplate/crypto.hpp>`. The [C++ example](../tests/interoperability/native.cpp) covers key generation, encapsulation, decapsulation and signature verification. Check `Result<T>` before dereferencing and inspect its `status` on failure. Key pairs own their ABI handle and are move-only. Shared secrets are move-only and wipe owned bytes on release. The wrapper uses no exceptions. Pass `Bytes` from a pointer and size, a string view or a C++20 byte span. All crypto methods use the C ownership and error rules above.

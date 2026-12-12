import CBedplateCrypto
import Foundation

/// Stable native status or lifecycle failure.
public enum BedplateError: Error, Equatable {
    case native(UInt32)
    case unsupportedABI
    case closedKey
}

private func check(_ status: UInt32) throws {
    if status != UInt32(BP_OK) { throw BedplateError.native(status) }
}

private func checkABI() throws {
    if bp_abi_version() != 1 { throw BedplateError.unsupportedABI }
}

/// A wiping buffer holding a shared secret. Release it after its final use.
public final class SharedSecret {
    private let lock = NSLock()
    private var bytes: [UInt8]

    fileprivate init(_ value: [UInt8]) { bytes = value }
    deinit { close() }

    /// Exports a copy. Wipe exported storage after its final use.
    public func export() throws -> [UInt8] {
        lock.lock()
        defer { lock.unlock() }
        guard !bytes.isEmpty else { throw BedplateError.closedKey }
        // Force a copy so exports do not retain the owned buffer through copy-on-write.
        return bytes.withUnsafeBufferPointer { Array($0) }
    }

    /// Wipes the buffer. Repeated calls are safe.
    public func close() {
        lock.lock()
        defer { lock.unlock() }
        bytes.withUnsafeMutableBufferPointer { _ = bp_wipe($0.baseAddress, $0.count) }
        bytes.removeAll()
    }
}

private final class NativeKey {
    private let lock = NSLock()
    private var handle: OpaquePointer?
    private let free: (OpaquePointer?) -> Void

    init(_ handle: OpaquePointer?, release: @escaping (OpaquePointer?) -> Void) {
        self.handle = handle
        free = release
    }

    deinit { close() }

    func close() {
        lock.lock()
        defer { lock.unlock() }
        if let handle = handle {
            free(handle)
            self.handle = nil
        }
    }

    func withHandle<T>(_ action: (OpaquePointer) throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        guard let handle = handle else { throw BedplateError.closedKey }
        return try action(handle)
    }
}

/// Pure FIPS 203 ML-KEM-768 operations.
public enum MlKem768 {
    /// Generates a fresh native private key and corresponding public key.
    public static func generateKeyPair() throws -> KemKeyPair {
        try checkABI()
        var handle: OpaquePointer?
        try check(bp_mlkem768_keypair_generate(&handle))
        return KemKeyPair(handle)
    }

    /// Encapsulates to a raw FIPS 203 public key.
    public static func encapsulate(publicKey: [UInt8]) throws -> (ciphertext: [UInt8], secret: SharedSecret) {
        try checkABI()
        var ciphertext = [UInt8](repeating: 0, count: Int(BP_MLKEM768_CIPHERTEXT_LEN))
        var bytes = [UInt8](repeating: 0, count: Int(BP_SHARED_SECRET_LEN))
        try publicKey.withUnsafeBufferPointer { pk in
            try ciphertext.withUnsafeMutableBufferPointer { ct in
                try bytes.withUnsafeMutableBufferPointer { ss in
                    try check(bp_mlkem768_encapsulate(pk.baseAddress, pk.count,
                        ct.baseAddress, ct.count, ss.baseAddress, ss.count))
                }
            }
        }
        return (ciphertext, SharedSecret(bytes))
    }
}

/// A native ML-KEM key handle. Close it once finished.
public final class KemKeyPair {
    private let key: NativeKey
    fileprivate init(_ handle: OpaquePointer?) { key = NativeKey(handle, release: bp_mlkem768_keypair_free) }

    /// Exports the standardized raw public key.
    public func publicKey() throws -> [UInt8] {
        var output = [UInt8](repeating: 0, count: Int(BP_MLKEM768_PUBLIC_LEN))
        try key.withHandle { handle in
            try output.withUnsafeMutableBufferPointer { try check(bp_mlkem768_public_key(handle, $0.baseAddress, $0.count)) }
        }
        return output
    }

    /// Recovers a shared secret. Use protocol-level key confirmation with implicit rejection.
    public func decapsulate(ciphertext: [UInt8]) throws -> SharedSecret {
        var bytes = [UInt8](repeating: 0, count: Int(BP_SHARED_SECRET_LEN))
        try key.withHandle { handle in
            try ciphertext.withUnsafeBufferPointer { ct in
                try bytes.withUnsafeMutableBufferPointer { ss in
                    try check(bp_mlkem768_decapsulate(handle, ct.baseAddress, ct.count, ss.baseAddress, ss.count))
                }
            }
        }
        return SharedSecret(bytes)
    }

    /// Releases the native key. Repeated closes are safe.
    public func close() { key.close() }
}

/// Pure FIPS 204 ML-DSA-65 signatures, with empty context.
public enum MlDsa65 {
    /// Generates a fresh native signing key pair.
    public static func generateKeyPair() throws -> SigningKeyPair {
        try checkABI()
        var handle: OpaquePointer?
        try check(bp_mldsa65_keypair_generate(&handle))
        return SigningKeyPair(handle)
    }

    /// Verifies a raw signature. Authentication failures return false.
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) throws -> Bool {
        try checkABI()
        let status = publicKey.withUnsafeBufferPointer { key in
            message.withUnsafeBufferPointer { msg in
                signature.withUnsafeBufferPointer { sig in
                    bp_mldsa65_verify(key.baseAddress, key.count, msg.baseAddress, msg.count, sig.baseAddress, sig.count)
                }
            }
        }
        if status == UInt32(BP_AUTHENTICATION) { return false }
        try check(status)
        return true
    }
}

/// A native ML-DSA signing key handle. Close it once finished.
public final class SigningKeyPair {
    private let key: NativeKey
    fileprivate init(_ handle: OpaquePointer?) { key = NativeKey(handle, release: bp_mldsa65_keypair_free) }

    /// Exports the raw FIPS 204 verification key.
    public func publicKey() throws -> [UInt8] {
        var output = [UInt8](repeating: 0, count: Int(BP_MLDSA65_PUBLIC_LEN))
        try key.withHandle { handle in
            try output.withUnsafeMutableBufferPointer { try check(bp_mldsa65_public_key(handle, $0.baseAddress, $0.count)) }
        }
        return output
    }

    /// Signs a message of at most 64 MiB with an empty context string.
    public func sign(message: [UInt8]) throws -> [UInt8] {
        var signature = [UInt8](repeating: 0, count: Int(BP_MLDSA65_SIGNATURE_LEN))
        try key.withHandle { handle in
            try message.withUnsafeBufferPointer { msg in
                try signature.withUnsafeMutableBufferPointer { sig in
                    try check(bp_mldsa65_sign(handle, msg.baseAddress, msg.count, sig.baseAddress, sig.count))
                }
            }
        }
        return signature
    }

    /// Releases the native key. Repeated closes are safe.
    public func close() { key.close() }
}

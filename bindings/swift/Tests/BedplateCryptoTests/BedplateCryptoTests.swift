import BedplateCrypto
import Foundation
import XCTest

final class BedplateCryptoTests: XCTestCase {
    func testKemRoundTripAndClosedKey() throws {
        let keys = try MlKem768.generateKeyPair()
        let (ciphertext, original) = try MlKem768.encapsulate(publicKey: keys.publicKey())
        defer { original.close() }
        let recovered = try keys.decapsulate(ciphertext: ciphertext)
        defer { recovered.close() }
        XCTAssertEqual(try original.export(), try recovered.export())
        keys.close()
        XCTAssertThrowsError(try keys.publicKey()) {
            XCTAssertEqual($0 as? BedplateError, BedplateError.closedKey)
        }
    }

    func testSignatureValidation() throws {
        let keys = try MlDsa65.generateKeyPair()
        defer { keys.close() }
        let publicKey = try keys.publicKey()
        let message = Array("Bedplate Crypto".utf8)
        let signature = try keys.sign(message: message)
        XCTAssertTrue(try MlDsa65.verify(publicKey: publicKey, message: message, signature: signature))
        XCTAssertFalse(try MlDsa65.verify(publicKey: publicKey, message: [], signature: signature))
    }

    #if os(macOS) || os(Linux)
    func testRustInterop() throws {
        guard let cli = ProcessInfo.processInfo.environment["BPCRYPTO_BIN"] else {
            throw XCTSkip("Set BPCRYPTO_BIN for CLI interoperability.")
        }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }

        func file(_ name: String) -> URL { directory.appendingPathComponent(name) }
        func run(_ arguments: [String]) throws {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: cli)
            process.arguments = arguments
            process.currentDirectoryURL = directory
            try process.run()
            process.waitUntilExit()
            XCTAssertEqual(process.terminationStatus, 0)
        }

        let keys = try MlDsa65.generateKeyPair()
        let message = Array("Rust and Swift".utf8)
        try Data(message).write(to: file("message"))
        try Data(keys.publicKey()).write(to: file("swift.raw"))
        try Data(keys.sign(message: message)).write(to: file("swift.sig"))
        try run(["verify", "message", "--key", "swift.raw", "--signature", "swift.sig"])
        try run(["key", "generate", "--algorithm", "ml-dsa-65", "--public-out", "rust.raw", "--secret-out", "rust.der"])
        try run(["sign", "message", "--key", "rust.der", "--output", "rust.sig"])
        XCTAssertTrue(try MlDsa65.verify(publicKey: Array(Data(contentsOf: file("rust.raw"))),
            message: message, signature: Array(Data(contentsOf: file("rust.sig")))))
    }
    #endif
}

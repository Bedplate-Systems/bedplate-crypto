// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "BedplateCrypto",
    platforms: [.macOS(.v12), .iOS(.v15)],
    products: [.library(name: "BedplateCrypto", targets: ["BedplateCrypto"])],
    targets: [
        .systemLibrary(name: "CBedplateCrypto"),
        .target(name: "BedplateCrypto", dependencies: ["CBedplateCrypto"]),
        .testTarget(name: "BedplateCryptoTests", dependencies: ["BedplateCrypto"]),
    ]
)

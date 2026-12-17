// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "MacLoadly",
    platforms: [.macOS(.v13)],
    products: [.library(name: "MacLoadlyCore", targets: ["MacLoadlyCore"])],
    targets: [
        .systemLibrary(name: "CArchive"),
        .target(name: "MacLoadlyCore", dependencies: ["CArchive"]),
        .executableTarget(name: "MacLoadly", dependencies: ["MacLoadlyCore"]),
        .executableTarget(name: "MacLoadlyDevice", dependencies: ["MacLoadlyCore"]),
        .testTarget(name: "MacLoadlyTests", dependencies: ["MacLoadly", "MacLoadlyCore"])
    ]
)

// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "PapzIosRunner",
    platforms: [
        .iOS(.v15),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "PapzIosRunner",
            targets: ["PapzIosRunner"]
        ),
    ],
    targets: [
        .target(
            name: "PapzIosRunner",
            path: "Sources/PapzIosRunner"
        ),
    ]
)

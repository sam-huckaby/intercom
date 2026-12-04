// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "Intercom",
    platforms: [.iOS("26.0"), .macOS("26.0")],
    products: [.library(name: "Intercom", targets: ["Intercom"]), .executable(name: "IntercomProbe", targets: ["IntercomProbe"])],
    targets: [
        .target(name: "Intercom"),
        .executableTarget(name: "IntercomProbe", dependencies: ["Intercom"]),
        .testTarget(name: "IntercomTests", dependencies: ["Intercom"]),
    ]
)

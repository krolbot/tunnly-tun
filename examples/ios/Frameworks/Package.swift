// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "TunnlyTunApple",
    platforms: [.iOS(.v15)],
    products: [.library(name: "TunnlyTunApple", targets: ["TunnlyTunApple"])],
    targets: [.binaryTarget(name: "TunnlyTunApple", path: "TunnlyTunApple.xcframework")]
)
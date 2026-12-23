// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "TunnlyTunApple",
    platforms: [.iOS(.v15)],
    products: [
        .library(name: "TunnlyTunApple", targets: ["TunnlyTunApple"]),
    ],
    targets: [
        .binaryTarget(
            name: "TunnlyTunApple",
            url: "https://github.com/krolbot/tunnly-tun/releases/download/v0.1.2/TunnlyTunApple.zip",
            checksum: "ad85c662e3829430617447204678eeed156e86bc23ac94f576465c17064de02e"
        ),
    ]
)

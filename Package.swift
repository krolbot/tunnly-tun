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
            url: "https://github.com/krolbot/tunnly-tun/releases/download/v0.1.1/TunnlyTunApple.zip",
            checksum: "b88f0e0d27e2c228736a6182c1ad75f8997f7e0c25a8b5ca849905ff4c4e636a"
        ),
    ]
)

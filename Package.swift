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
            url: "https://github.com/krolbot/tunnly-tun/releases/download/v0.1.0/TunnlyTunApple.zip",
            checksum: "fab3089d8e6a405368fcb8da32a8998ae881c3958030b6d3fb0a0a3ad067bc78"
        ),
    ]
)

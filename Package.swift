// swift-tools-version:5.7
import PackageDescription

let package = Package(
    name: "AlertKey",
    platforms: [
        .iOS(.v14)
    ],
    products: [
        .library(
            name: "AlertKey",
            targets: ["AlertKey"]
        )
    ],
    targets: [
        .target(
            name: "AlertKey",
            path: "Sources/AlertKey",
            publicHeadersPath: "include",
            linkerSettings: [
                .linkedFramework("UIKit"),
                .linkedFramework("Security")
            ]
        )
    ]
)

// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "app_fortress",
    platforms: [
        .iOS("14.0")
    ],
    products: [
        .library(name: "app-fortress", targets: ["app_fortress"])
    ],
    dependencies: [
        .package(name: "FlutterFramework", path: "../FlutterFramework")
    ],
    targets: [
        .target(
            name: "app_fortress",
            dependencies: [
                .product(name: "FlutterFramework", package: "FlutterFramework")
            ],
            resources: [
                .process("PrivacyInfo.xcprivacy")
            ]
        )
    ]
)

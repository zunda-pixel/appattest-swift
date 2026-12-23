// swift-tools-version: 6.3

import PackageDescription

// A program instead of a test target, because Swift Testing does not support Embedded Swift.
let package = Package(
  name: "EmbeddedTests",
  platforms: [
    .macOS(.v26)
  ],
  dependencies: [
    .package(name: "appattest-swift", path: "..", traits: [])
  ],
  targets: [
    .executableTarget(
      name: "EmbeddedTests",
      dependencies: [
        .product(name: "AppAttest", package: "appattest-swift")
      ],
      swiftSettings: [
        .enableUpcomingFeature("NonisolatedNonsendingByDefault")
      ]
    )
  ]
)

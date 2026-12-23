// swift-tools-version: 6.3
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
  name: "AppAttest-Server",
  platforms: [
    .macOS(.v26)
  ],
  dependencies: [
    .package(url: "https://github.com/hummingbird-project/hummingbird.git", from: "2.0.1"),
    .package(name: "appattest-swift", path: "../../../appattest-swift"),
  ],
  targets: [
    .executableTarget(
      name: "Server",
      dependencies: [
        .product(name: "Hummingbird", package: "hummingbird"),
        .product(name: "AppAttest", package: "appattest-swift"),
        .product(name: "AppAttestSwiftCrypto", package: "appattest-swift"),
      ]
    )
  ]
)

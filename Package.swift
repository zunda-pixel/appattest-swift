// swift-tools-version: 6.3
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let settings: [SwiftSetting] = [
  .enableUpcomingFeature("NonisolatedNonsendingByDefault")
]

let package = Package(
  name: "appattest-swift",
  platforms: [
    .macOS(.v26),
    .iOS(.v26),
  ],
  products: [
    .library(name: "AppAttest", targets: ["AppAttest"])
  ],
  traits: [
    .trait(name: "SwiftCrypto", description: "Verifies with swift-crypto."),
    .trait(name: "WebCrypto", description: "Verifies with Web Crypto of a JavaScript host."),
    .default(enabledTraits: ["SwiftCrypto"]),
  ],
  dependencies: [
    // The fork is release 1.8.1 with the changes that Embedded Swift needs.
    .package(
      url: "https://github.com/zunda-pixel/swift-asn1.git",
      revision: "c0e01cbbbec1eaa5266e9e1f846c3cd0d73e4270"
    ),
    .package(url: "https://github.com/apple/swift-crypto.git", "4.5.0"..<"6.0.0"),
    .package(url: "https://github.com/zunda-pixel/swift-webcrypto.git", from: "0.2.0"),
  ],
  targets: [
    .target(
      name: "AppAttest",
      dependencies: [
        .product(name: "SwiftASN1", package: "swift-asn1"),
        .product(
          name: "Crypto", package: "swift-crypto", condition: .when(traits: ["SwiftCrypto"])),
        .product(
          name: "WebCrypto", package: "swift-webcrypto", condition: .when(traits: ["WebCrypto"])),
      ],
      swiftSettings: settings
    ),
    .testTarget(
      name: "AppAttestTests",
      dependencies: [
        "AppAttest",
        .product(name: "SwiftASN1", package: "swift-asn1"),
        .product(
          name: "Crypto", package: "swift-crypto", condition: .when(traits: ["SwiftCrypto"])),
      ],
      swiftSettings: settings
    ),
  ]
)

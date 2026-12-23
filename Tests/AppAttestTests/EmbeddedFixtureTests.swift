import Foundation
import Testing

@testable import AppAttest

private let path = ProcessInfo.processInfo.environment["EMBEDDED_FIXTURE"]

/// Writes the input of `EmbeddedTests`, which cannot create signatures itself. The times are fixed,
/// so the input does not expire.
///
/// EMBEDDED_FIXTURE=EmbeddedTests/Sources/EmbeddedTests/Fixture.swift swift test --filter writesEmbeddedFixture
@Test(.enabled(if: path != nil))
func writesEmbeddedFixture() throws {
  let device = SyntheticDevice()
  let statement = device.statement()
  let assertion = device.assertion(counter: 1)
  let clientDataHash = sha256(device.clientData)
  let hashed = [
    Array(device.appID.utf8), device.publicKey, device.clientData,
    statement.authenticatorData + clientDataHash,
  ]

  var source = """
    // Written by `writesEmbeddedFixture`. Do not edit.
    // swift-format-ignore-file

    let appID = "\(device.appID)"
    let now: Int64 = \(device.now)

    """
  for (name, bytes) in [
    ("clientData", device.clientData), ("keyID", device.keyID), ("publicKey", device.publicKey),
    ("attestation", statement.encoded), ("assertion", assertion),
    ("attestationRoot", device.root.signed(by: device.root.key)),
    ("receiptRoot", device.receipt.rootDER),
  ] {
    source += "let \(name): [UInt8] = \(literal(bytes))\n"
  }
  source += "/// The input and the SHA-256 of everything that valid data needs.\n"
  source += "let hashes: [(input: [UInt8], hash: [UInt8])] = [\n"
  for input in hashed { source += "(\(literal(input)), \(literal(sha256(input)))),\n" }
  source += "]\n"
  try source.write(toFile: #require(path), atomically: true, encoding: .utf8)
}

private func literal(_ bytes: [UInt8]) -> String {
  let lines = stride(from: 0, to: bytes.count, by: 24).map {
    bytes[$0..<min($0 + 24, bytes.count)].map { "\($0)" }.joined(separator: ",")
  }
  return "[\n" + lines.joined(separator: ",\n") + "\n]"
}

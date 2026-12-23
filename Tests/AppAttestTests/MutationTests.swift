import Testing

@testable import AppAttest

/// Changes valid input at random. A trap would end the test process, so finishing is the main
/// result. In a Wasm host it would end every request in the instance.
@Suite struct MutationTests {
  /// Accepts every signature, so that changed certificates and receipts reach the later checks.
  private struct AcceptingCrypto: AppAttestCryptography {
    func sha256(_ data: [UInt8]) -> [UInt8] { AppAttestTests.sha256(data) }
    func sha384(_ data: [UInt8]) -> [UInt8] { SwiftCrypto().sha384(data) }
    func isValidSignature(
      _ signature: [UInt8],
      for message: [UInt8],
      publicKey: [UInt8],
      curve: AppAttestCurve,
      hash: AppAttestHash
    ) -> Bool { true }
  }

  @Test func attestations() async throws {
    var generator = SeededGenerator()
    var device = SyntheticDevice()
    device.receipt.signedAttributes = SyntheticReceipt.standardAttributes
    // Nothing checks the signature of an included root, so changes to it would be accepted.
    device.receipt.omitsRoot = true
    let valid = device.statement()
    let object = valid.encoded
    let expected = try await device.verifier.verifyAttestation(
      object,
      keyID: device.keyID,
      clientData: device.clientData,
      now: SyntheticDevice.now
    )
    let accepting = device.verifier(using: AcceptingCrypto())
    var acceptedCount = 0
    for round in 0..<6000 {
      var changed = object
      // Change a part inside valid CBOR most of the time, or the CBOR decoder rejects it all.
      var statement = valid
      switch round % 5 {
      case 0: changed = mutated(object, using: &generator)
      case 1: statement.certificates[0] = mutated(valid.certificates[0], using: &generator)
      case 2: statement.certificates[1] = mutated(valid.certificates[1], using: &generator)
      case 3:
        statement.authenticatorData = mutated(valid.authenticatorData, using: &generator)
      default: statement.receipt = mutated(valid.receipt, using: &generator)
      }
      if round % 5 != 0 { changed = statement.encoded }
      do {
        let result = try await device.verifier.verifyAttestation(
          changed,
          keyID: device.keyID,
          clientData: device.clientData,
          now: SyntheticDevice.now
        )
        // Nothing signs some fields around the signature in a receipt, such as the CMS version.
        #expect(result.publicKey == expected.publicKey)
        #expect(result.extensions == expected.extensions)
        #expect(result.receipt != expected.receipt)
        acceptedCount += 1
      } catch {}
      _ = try? await accepting.verifyAttestation(
        changed,
        keyID: device.keyID,
        clientData: device.clientData,
        now: SyntheticDevice.now
      )
    }
    #expect(acceptedCount < 10)
  }

  @Test func assertions() async throws {
    var generator = SeededGenerator()
    let device = SyntheticDevice()
    let object = device.assertion(counter: 1)
    for _ in 0..<4000 {
      let changed = mutated(object, using: &generator)
      guard changed != object else { continue }
      await #expect(throws: InvalidAssertion.self) {
        try await device.verifier.verifyAssertion(
          changed,
          publicKey: device.publicKey,
          previousCounter: 0,
          clientData: device.clientData
        )
      }
    }
  }

  @Test func everyTruncation() async throws {
    let device = SyntheticDevice()
    let attestation = device.statement().encoded
    for count in attestation.indices {
      await #expect(throws: InvalidAttestation.self) {
        try await device.verifier.verifyAttestation(
          Array(attestation[..<count]),
          keyID: device.keyID,
          clientData: device.clientData,
          now: SyntheticDevice.now
        )
      }
    }
    let receipt = device.statement().receipt
    for count in receipt.indices {
      #expect(throws: (any Error).self) { try SignedData(receipt[..<count]) }
    }
  }

  /// Mixes random bytes with extreme numbers, where conversions and arithmetic could trap.
  @Test func randomCBOR() {
    let extremes: [UInt64] = [
      0, 1 << 31 - 1, 1 << 31, 1 << 32 - 1, 1 << 32, 1 << 53 - 1, 1 << 53, 1 << 63 - 1, 1 << 63,
      .max,
    ]
    var generator = SeededGenerator()
    for _ in 0..<100_000 {
      var bytes: [UInt8] = []
      for _ in 0..<Int.random(in: 1..<8, using: &generator) {
        bytes.append(.random(in: .min ... .max, using: &generator))
        if Bool.random(using: &generator) {
          bytes[bytes.count - 1] |= 0x1b
          let extreme = extremes.randomElement(using: &generator)!
          bytes += (0..<8).reversed().map { UInt8(truncatingIfNeeded: extreme >> ($0 * 8)) }
        }
      }
      _ = try? CBOR.decode(bytes[...])
    }
  }
}

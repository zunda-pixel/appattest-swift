@_spi(Testing) import AppAttest

/// Runs verification in Wasm, where `Int` has 32 bits, on valid and on changed input. A trap ends
/// the program with an error, as it would end every request in a Wasm host.
@main
struct EmbeddedTests {
  static let verifier = AppAttest(
    appID: appID,
    environment: .development,
    cryptography: StubCryptography(),
    trustAnchors: TrustAnchors(attestation: attestationRoot, receipt: receiptRoot)
  )

  static func main() async {
    await acceptsValidInput()
    await rejectsOtherInput()
    await survivesChangedInput()
    print("passed")
  }

  static func acceptsValidInput() async {
    guard let result = try? await verify(attestation) else { fatalError("attestation") }
    precondition(result.publicKey == publicKey)
    precondition(result.extensions.validationCategory == .development)
    guard let result = try? await verify(assertion: assertion) else { fatalError("assertion") }
    precondition(result.counter == 1)
  }

  static func rejectsOtherInput() async {
    do throws(InvalidAttestation) {
      _ = try await verify(attestation, clientData: [1])
      fatalError("nonce")
    } catch {
      precondition(error.stage == .nonce)
    }
    do throws(InvalidAssertion) {
      _ = try await verify(assertion: assertion, previousCounter: 1)
      fatalError("counter")
    } catch {
      precondition(error.stage == .counter)
    }
  }

  static func survivesChangedInput() async {
    var generator = SeededGenerator()
    for _ in 0..<20_000 {
      _ = try? await verify(mutated(attestation, using: &generator))
      _ = try? await verify(assertion: mutated(assertion, using: &generator))
      // Without tail calls, awaits that never suspend make the stack grow.
      await Task.yield()
    }
    for count in attestation.indices {
      await requireRejection(Array(attestation[..<count]))
      await Task.yield()
    }
    // Nested deeper than either parser allows.
    for item: [UInt8] in [[0x81], [0x30, 0x80]] {
      let nested = (0..<30_000).flatMap { _ in item }
      await requireRejection(nested)
      await requireRejection(replacingReceipt(with: nested))
    }
  }

  static func requireRejection(_ object: [UInt8]) async {
    if (try? await verify(object)) != nil { fatalError("accepted") }
  }

  static func replacingReceipt(with receipt: [UInt8]) -> [UInt8] {
    let key = Array("receipt".utf8)
    guard
      let start = attestation.indices.first(where: { attestation[$0...].starts(with: key) })
    else { fatalError("receipt") }
    // The key, then a byte string with a length of two bytes.
    let header = start + key.count
    precondition(attestation[header] == 0x59)
    let count = Int(attestation[header + 1]) << 8 | Int(attestation[header + 2])
    let length = [UInt8(receipt.count >> 8), UInt8(receipt.count & 0xff)]
    return attestation[...header] + length + receipt + attestation[(header + 3 + count)...]
  }

  static func verify(
    _ object: [UInt8],
    clientData: [UInt8] = clientData
  ) async throws(InvalidAttestation) -> VerifiedAttestation {
    try await verifier.verifyAttestation(object, keyID: keyID, clientData: clientData, now: now)
  }

  static func verify(
    assertion object: [UInt8],
    previousCounter: UInt32 = 0
  ) async throws(InvalidAssertion) -> VerifiedAssertion {
    try await verifier.verifyAssertion(
      object,
      publicKey: publicKey,
      previousCounter: previousCounter,
      clientData: clientData
    )
  }
}

/// Accepts every signature, so that changed input reaches as many checks as possible.
struct StubCryptography: AppAttestCryptography {
  func sha256(_ data: [UInt8]) async throws -> [UInt8] {
    hashes.first { $0.input == data }?.hash ?? [UInt8](repeating: 0, count: 32)
  }

  func sha384(_ data: [UInt8]) async throws -> [UInt8] { [UInt8](repeating: 0, count: 48) }

  func isValidSignature(
    _ signature: [UInt8],
    for message: [UInt8],
    publicKey: [UInt8],
    curve: AppAttestCurve,
    hash: AppAttestHash
  ) async throws -> Bool { true }
}

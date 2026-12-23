import Testing

@testable import AppAttest

@Suite struct AssertionTests {
  private func expectFailure(
    _ device: SyntheticDevice,
    _ stage: InvalidAssertion.Stage,
    object: [UInt8]? = nil,
    publicKey: [UInt8]? = nil,
    previousCounter: UInt32 = 0,
    clientData: [UInt8]? = nil
  ) async {
    await #expect(throws: InvalidAssertion(stage: stage)) {
      try await device.verifier.verifyAssertion(
        object ?? device.assertion(counter: 1),
        publicKey: publicKey ?? device.publicKey,
        previousCounter: previousCounter,
        clientData: clientData ?? device.clientData
      )
    }
  }

  @Test(arguments: [0x00, 0x80, 0xc0] as [UInt8])
  func acceptsAssertion(_ flags: UInt8) async throws {
    var device = SyntheticDevice()
    device.assertionFlags = flags
    let result = try await device.verifier.verifyAssertion(
      device.assertion(counter: 7),
      publicKey: device.publicKey,
      previousCounter: 6,
      clientData: device.clientData
    )
    #expect(result.counter == 7)
    #expect(result.extensions.validationCategory == .development)
    #expect(result.extensions.bundleVersion == "42")
  }

  @Test(arguments: [0x40, 0x81, 0xc1, 0xff] as [UInt8])
  func rejectsFlags(_ flags: UInt8) async {
    var device = SyntheticDevice()
    device.assertionFlags = flags
    await expectFailure(device, .authenticator)
  }

  @Test func rejectsOtherObjects() async {
    let device = SyntheticDevice()
    let valid = device.assertion(counter: 1)
    await expectFailure(device, .decode, object: [])
    await expectFailure(device, .decode, object: valid + [0])
    await expectFailure(device, .decode, object: Array(valid.dropLast()))
    await expectFailure(device, .decode, object: [UInt8](repeating: 0, count: 8193))
    await expectFailure(device, .decode, object: CBORItem.map([]))
    let signature = (CBORItem.text("signature"), CBORItem.bytes([1]))
    let data = (CBORItem.text("authenticatorData"), CBORItem.bytes([1]))
    await expectFailure(device, .decode, object: CBORItem.map([signature]))
    await expectFailure(
      device,
      .decode,
      object: CBORItem.map([signature, data, (CBORItem.text("x"), CBORItem.integer(1))])
    )
    await expectFailure(
      device,
      .decode,
      object: CBORItem.map([signature, (data.0, CBORItem.text("a"))])
    )
    await expectFailure(device, .authenticator, object: CBORItem.map([signature, data]))
  }

  @Test func rejectsLongObjects() async {
    var device = SyntheticDevice()
    // A valid CBOR object, so that only the limit rejects it at this stage.
    device.editAssertionSignature = { _ in [UInt8](repeating: 0, count: 8192) }
    await expectFailure(device, .decode)
  }

  @Test func rejectsAuthenticatorData() async {
    var device = SyntheticDevice()
    await expectFailure(device, .authenticator, object: device.assertion(counter: 0))
    device.signedAppID = "OTHERTEAM1.com.example.attest"
    await expectFailure(device, .authenticator)
    device = SyntheticDevice()
    device.extensions = SyntheticDevice.extensions(category: 4)
    await expectFailure(device, .authenticator)
    device.extensions = []
    await expectFailure(device, .authenticator)
    device = SyntheticDevice()
    device.extraAuthenticatorData = [0]
    await expectFailure(device, .authenticator)
  }

  @Test func rejectsReusedCounters() async {
    let device = SyntheticDevice()
    await expectFailure(device, .counter, previousCounter: 1)
    await expectFailure(device, .counter, previousCounter: 2)
    await expectFailure(device, .counter, previousCounter: .max)
  }

  @Test func rejectsSignatureEncodings() async {
    let one = integer(1)
    let long = tlv(0x02, [1], [UInt8](repeating: 0, count: 32))
    for signature in [
      [], sequence(), sequence(one), sequence(one, one, one), sequence(one, long),
      sequence(one, integer(-1)), sequence(one, tlv(0x02, [0, 1])), sequence(one, tlv(0x02)),
      sequence(one, octets([1])), sequence(one, one) + [0], indefinite(0x30, one, one),
      [0x30, 0x81, 0x06] + one + one, tlv(0x31, one, one),
    ] {
      var device = SyntheticDevice()
      device.editAssertionSignature = { _ in signature }
      await expectFailure(device, .signatureFormat)
    }
  }

  @Test func rejectsSignatures() async {
    var device = SyntheticDevice()
    await expectFailure(device, .signatureCheck, clientData: [1])
    await expectFailure(device, .signatureCheck, publicKey: SyntheticDevice().publicKey)
    await expectFailure(device, .signatureCheck, publicKey: [])
    // Not on the curve.
    await expectFailure(device, .signatureCheck, publicKey: changedLast(device.publicKey))
    for signature in [sequence(integer(0), integer(0)), sequence(integer(1), integer(1))] {
      device.editAssertionSignature = { _ in signature }
      await expectFailure(device, .signatureCheck)
    }
    device.editAssertionSignature = { changedLast($0) }
    await expectFailure(device, .signatureCheck)
    device = SyntheticDevice()
    device.signsNonce = false
    await expectFailure(device, .signatureCheck)
  }

  @Test func rejectsChangedAuthenticatorData() async {
    let device = SyntheticDevice()
    var object = device.assertion(counter: 1)
    let range = object.firstRange(of: CBORItem.text("42"))!
    object[range.upperBound - 1] += 1
    await expectFailure(device, .signatureCheck, object: object)
  }
}

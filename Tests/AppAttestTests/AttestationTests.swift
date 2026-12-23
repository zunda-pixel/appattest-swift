import AppAttestSwiftCrypto
import SwiftASN1
import Testing

@testable import AppAttest

struct RejectedDevice: CustomTestStringConvertible, Sendable {
  let testDescription: String
  let reason: String
  let edit: @Sendable (inout SyntheticDevice) -> Void

  init(
    _ name: String, _ reason: String, _ edit: @escaping @Sendable (inout SyntheticDevice) -> Void
  ) {
    testDescription = name
    self.reason = reason
    self.edit = edit
  }
}

private func attest(_ device: SyntheticDevice, _ object: [UInt8]? = nil) async throws
  -> VerifiedAttestation
{
  try await device.verifier.attestation(
    object ?? device.statement().encoded, keyID: device.keyID, clientData: device.clientData,
    now: SyntheticDevice.now)
}

private func expectRejection(
  _ device: SyntheticDevice, _ reason: String, object: [UInt8]? = nil, keyID: [UInt8]? = nil,
  clientData: [UInt8]? = nil, now: Int64 = SyntheticDevice.now
) async {
  let object = object ?? device.statement().encoded
  let keyID = keyID ?? device.keyID
  let clientData = clientData ?? device.clientData
  let actual = await rejection {
    _ = try await device.verifier.attestation(
      object, keyID: keyID, clientData: clientData, now: now)
  }
  #expect(actual == reason)
  await #expect(throws: InvalidAttestation.self) {
    try await device.verifier.verifyAttestation(
      object, keyID: keyID, clientData: clientData, now: now)
  }
}

@Suite struct AttestationTests {
  @Test(
    arguments: [
      (AppAttestEnvironment.development, 3), (.production, 2), (.production, 4),
    ] as [(AppAttestEnvironment, UInt8)], [0x40, 0xc0] as [UInt8])
  func acceptsAttestation(
    _ distribution: (environment: AppAttestEnvironment, category: UInt8), flags: UInt8
  ) async throws {
    var device = SyntheticDevice(environment: distribution.environment)
    device.extensions = SyntheticDevice.extensions(category: distribution.category)
    device.attestationFlags = flags
    let statement = device.statement()
    let result = try await device.verifier.verifyAttestation(
      statement.encoded, keyID: device.keyID, clientData: device.clientData,
      now: SyntheticDevice.now)
    #expect(result.publicKey == device.publicKey)
    #expect(result.receipt == statement.receipt)
    #expect(result.extensions.validationCategory.rawValue == UInt32(distribution.category))
    #expect(result.extensions.bundleVersion == "42")
  }

  @Test func rejectsOtherRoots() async {
    let device = SyntheticDevice()
    let object = device.statement().encoded
    let apple = AppAttest(
      appID: device.appID, environment: .development, cryptography: SwiftCrypto())
    // The other synthetic root has the same name but another key.
    for (verifier, reason) in [
      (SyntheticDevice().verifier, "certificateSignature"), (apple, "certificateIssuer"),
    ] {
      let actual = await rejection {
        _ = try await verifier.attestation(
          object, keyID: device.keyID, clientData: device.clientData, now: SyntheticDevice.now)
      }
      #expect(actual == reason)
    }

    var receiptOnly = device
    receiptOnly.receipt.root.key = .p384()
    await expectRejection(receiptOnly, "certificateSignature", object: object)
  }

  @Test func rejectsWrongInput() async {
    let device = SyntheticDevice()
    await expectRejection(device, "nonce", clientData: [1])
    await expectRejection(device, "keyID", keyID: [UInt8](repeating: 0, count: 32))
    await expectRejection(device, "size", keyID: Array(device.keyID.dropLast()))
    await expectRejection(device, "size", object: [UInt8](repeating: 0, count: 65537))
    await expectRejection(device, "cbor", object: device.statement().encoded + [0])
    await expectRejection(device, "time", now: .min)
    await expectRejection(device, "time", now: .max)

    var other = device
    other.environment = .production
    await expectRejection(other, "aaguid", object: device.statement().encoded)
    other = device
    other.appID = "OTHERTEAM1.com.example.attest"
    await expectRejection(other, "relyingPartyID", object: device.statement().encoded)
  }

  @Test(arguments: [
    RejectedDevice("flags without AT", "flags") { $0.attestationFlags = 0x00 },
    RejectedDevice("flags with UP", "flags") { $0.attestationFlags = 0x41 },
    RejectedDevice("flags with ED, AT and UP", "flags") { $0.attestationFlags = 0xc1 },
    RejectedDevice("all flags", "flags") { $0.attestationFlags = 0xff },
    RejectedDevice("counter", "counter") { $0.attestationCounter = [0, 0, 0, 1] },
    RejectedDevice("app ID", "relyingPartyID") { $0.signedAppID = "OTHERTEAM1.com.example" },
    RejectedDevice("AAGUID", "aaguid") { $0.aaguid = [UInt8](repeating: 0, count: 16) },
    RejectedDevice("credential ID", "keyID") {
      $0.credentialID = [UInt8](repeating: 0, count: 32)
    },
    RejectedDevice("credential ID length", "credentialID") { $0.credentialIDLength = [0, 31] },
    RejectedDevice("COSE key type", "coseKey") { $0.coseKey[0].1 = CBORItem.integer(1) },
    RejectedDevice("COSE algorithm", "coseKey") { $0.coseKey[1].1 = CBORItem.integer(-35) },
    RejectedDevice("COSE curve", "coseKey") { $0.coseKey[2].1 = CBORItem.integer(2) },
    RejectedDevice("COSE extra entry", "coseKey") {
      $0.coseKey.append((CBORItem.integer(4), CBORItem.integer(1)))
    },
    RejectedDevice("COSE missing y", "coseKey") { $0.coseKey.removeLast() },
    RejectedDevice("COSE short x", "coseKey") {
      $0.coseKey[3].1 = CBORItem.bytes([UInt8](repeating: 1, count: 31))
    },
    RejectedDevice("COSE short y", "coseKey") {
      $0.coseKey[4].1 = CBORItem.bytes([UInt8](repeating: 1, count: 31))
    },
    RejectedDevice("COSE other key", "publicKey") {
      $0.coseKey[3].1 = CBORItem.bytes([UInt8](repeating: 1, count: 32))
    },
    RejectedDevice("no category", "extensions") { $0.extensions.removeLast() },
    RejectedDevice("integer category", "extensions") { $0.extensions[1].1 = CBORItem.integer(3) },
    RejectedDevice("short category", "extensions") { $0.extensions[1].1 = CBORItem.bytes([3]) },
    RejectedDevice("integer extension key", "extensions") {
      $0.extensions.append((CBORItem.integer(1), CBORItem.integer(1)))
    },
    RejectedDevice("data after the extensions", "cbor") { $0.extraAuthenticatorData = [0] },
    RejectedDevice("long authenticator data", "authenticatorDataSize") {
      $0.extraAuthenticatorData = [UInt8](repeating: 0, count: 4096)
    },
    RejectedDevice("no nonce", "nonceExtension") { $0.editNonceExtension = { _ in nil } },
    RejectedDevice("other nonce", "nonce") {
      $0.editNonceExtension = { _ in
        SyntheticDevice.nonceExtension([UInt8](repeating: 0, count: 32))
      }
    },
    RejectedDevice("short nonce", "nonceExtension") {
      $0.editNonceExtension = { SyntheticDevice.nonceExtension(Array($0.dropLast())) }
    },
    RejectedDevice("nonce with another tag", "ASN1Error") {
      $0.editNonceExtension = { sequence(tlv(0xa2, octets($0))) }
    },
    RejectedDevice("two nonces", "ASN1Error") {
      $0.editNonceExtension = { sequence(tlv(0xa1, octets($0)), tlv(0xa1, octets($0))) }
    },
    RejectedDevice("two octet strings in the nonce", "ASN1Error") {
      $0.editNonceExtension = { sequence(tlv(0xa1, octets($0), octets($0))) }
    },
    RejectedDevice("data after the nonce", "ASN1Error") {
      $0.editNonceExtension = { SyntheticDevice.nonceExtension($0) + [0] }
    },
  ])
  func rejects(_ test: RejectedDevice) async {
    var device = SyntheticDevice()
    test.edit(&device)
    await expectRejection(device, test.reason)
  }

  @Test(arguments: [0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 255] as [UInt8])
  func rejectsCategoryInDevelopment(_ category: UInt8) async {
    var device = SyntheticDevice()
    device.extensions = SyntheticDevice.extensions(category: category)
    await expectRejection(device, "validationCategory")
  }

  @Test(arguments: [0, 1, 3, 5, 6, 7, 8, 9, 10, 255] as [UInt8])
  func rejectsCategoryInProduction(_ category: UInt8) async {
    var device = SyntheticDevice(environment: .production)
    device.extensions = SyntheticDevice.extensions(category: category)
    await expectRejection(device, "validationCategory")
  }

  @Test func readsTheCategoryAsLittleEndian() async {
    var device = SyntheticDevice()
    device.extensions[1].1 = CBORItem.bytes([0, 0, 0, 3])
    await expectRejection(device, "validationCategory")
  }

  @Test func rejectsShortAuthenticatorData() async {
    let device = SyntheticDevice()
    var statement = device.statement()
    for count in [0, 36, 37, 86] {
      statement.authenticatorData = Array(device.attestationData.prefix(count))
      await expectRejection(device, "authenticatorDataSize", object: statement.encoded)
    }
  }

  @Test func rejectsChangedAuthenticatorData() async {
    let device = SyntheticDevice()
    var statement = device.statement()
    // Another bundle version, in a place that only the nonce protects.
    let range = statement.authenticatorData.firstRange(of: CBORItem.text("42"))!
    statement.authenticatorData[range.upperBound - 1] += 1
    await expectRejection(device, "nonce", object: statement.encoded)
  }

  @Test func rejectsOtherStatements() async {
    let device = SyntheticDevice()
    let valid = device.statement()
    let edits: [(inout SyntheticDevice.Statement) -> Void] = [
      { $0.format = CBORItem.text("packed") },
      { $0.format = CBORItem.bytes(Array("apple-appattest".utf8)) },
      { $0.certificates.removeLast() },
      { $0.certificates.append($0.certificates[1]) },
      { $0.certificates = [] },
      { $0.extraStatement = [(CBORItem.text("x"), CBORItem.integer(1))] },
      { $0.extra = [(CBORItem.text("x"), CBORItem.integer(1))] },
    ]
    for edit in edits {
      var statement = valid
      edit(&statement)
      await expectRejection(device, "attestationFormat", object: statement.encoded)
    }
    await expectRejection(device, "attestationFormat", object: CBORItem.integer(1))
    await expectRejection(device, "attestationFormat", object: CBORItem.map([]))
  }
}

// MARK: - Certificates

@Suite struct CertificateChainTests {
  private static let anyExtension = SyntheticCertificate.extension([1, 2, 3], [0x05, 0x00])

  @Test func acceptsGeneralizedTimeAndNoKeyUsageOnTheLeaf() async throws {
    var device = SyntheticDevice()
    device.leaf.notAfter = tlv(0x18, Array("20500101000000Z".utf8))
    device.leaf.keyUsage = nil
    device.leaf.basicConstraints = nil
    device.leaf.otherExtensions = [Self.anyExtension]
    _ = try await attest(device)
  }

  @Test func acceptsTheValidityBounds() async throws {
    var device = SyntheticDevice()
    device.leaf.notBefore = utcTime(1_780_272_000_000)
    device.leaf.notAfter = utcTime(1_780_272_001_000)
    _ = try await attest(device)
    let object = device.statement().encoded
    for now: Int64 in [1_780_271_999_999, 1_780_272_001_001] {
      await expectRejection(device, "certificateValidity", object: object, now: now)
    }
  }

  @Test(arguments: [
    // Validity
    RejectedDevice("expired leaf", "certificateValidity") {
      $0.leaf.notAfter = utcTime($0.now - 1000)
    },
    RejectedDevice("future leaf", "certificateValidity") {
      $0.leaf.notBefore = utcTime($0.now + 1000)
    },
    RejectedDevice("expired intermediate", "certificateValidity") {
      $0.intermediate.notAfter = utcTime($0.now - 1000)
    },
    RejectedDevice("future intermediate", "certificateValidity") {
      $0.intermediate.notBefore = utcTime($0.now + 1000)
    },
    RejectedDevice("expired root", "certificateValidity") {
      $0.root.notAfter = utcTime($0.now - 1000)
    },
    RejectedDevice("future root", "certificateValidity") {
      $0.root.notBefore = utcTime($0.now + 1000)
    },
    RejectedDevice("time with an offset", "time") {
      $0.leaf.notAfter = tlv(0x17, Array("260701000000+0000".utf8))
    },
    RejectedDevice("time without seconds", "time") {
      $0.leaf.notAfter = tlv(0x17, Array("2607010000Z".utf8))
    },
    RejectedDevice("time with a fraction", "time") {
      $0.leaf.notAfter = tlv(0x18, Array("20260701000000.5Z".utf8))
    },
    RejectedDevice("30 February", "time") {
      $0.leaf.notAfter = tlv(0x17, Array("270230000000Z".utf8))
    },
    RejectedDevice("time with another tag", "time") {
      $0.leaf.notAfter = tlv(0x0c, Array("270201000000Z".utf8))
    },

    // Authorities
    RejectedDevice("intermediate is not a CA", "certificateAuthority") {
      $0.intermediate.basicConstraints = sequence()
    },
    RejectedDevice("intermediate without constraints", "certificateAuthority") {
      $0.intermediate.basicConstraints = nil
    },
    RejectedDevice("root is not a CA", "certificateAuthority") {
      $0.root.basicConstraints = sequence()
    },
    RejectedDevice("root with path length 0", "certificateAuthority") {
      $0.root.basicConstraints = sequence(SyntheticCertificate.true, integer(0))
    },
    RejectedDevice("negative path length", "certificateExtensions") {
      $0.intermediate.basicConstraints = sequence(SyntheticCertificate.true, integer(-1))
    },
    RejectedDevice("huge path length", "ASN1Error") {
      $0.intermediate.basicConstraints = sequence(
        SyntheticCertificate.true, tlv(0x02, [UInt8](repeating: 0x7f, count: 9)))
    },
    RejectedDevice("path length without CA", "certificateExtensions") {
      $0.leaf.basicConstraints = sequence(integer(0))
    },
    RejectedDevice("explicit default", "ASN1Error") {
      $0.leaf.basicConstraints = sequence([0x01, 0x01, 0x00])
    },
    RejectedDevice("leaf is a CA", "certificateAuthority") {
      $0.leaf.basicConstraints = sequence(SyntheticCertificate.true)
    },
    RejectedDevice("intermediate cannot sign certificates", "certificateUsage") {
      $0.intermediate.keyUsage = SyntheticCertificate.digitalSignature
    },
    RejectedDevice("intermediate without key usage", "certificateUsage") {
      $0.intermediate.keyUsage = nil
    },
    RejectedDevice("root cannot sign certificates", "certificateUsage") {
      $0.root.keyUsage = SyntheticCertificate.digitalSignature
    },
    RejectedDevice("root without key usage", "certificateUsage") { $0.root.keyUsage = nil },
    RejectedDevice("leaf cannot sign data", "certificateUsage") {
      $0.leaf.keyUsage = SyntheticCertificate.certificateSigning
    },

    // Extensions
    RejectedDevice("unknown critical extension on the leaf", "certificateExtensions") {
      $0.leaf.otherExtensions = [
        SyntheticCertificate.extension([1, 2, 3], critical: true, [0x05, 0x00])
      ]
    },
    RejectedDevice("unknown critical extension on the intermediate", "certificateExtensions") {
      $0.intermediate.otherExtensions = [
        SyntheticCertificate.extension([1, 2, 3], critical: true, [0x05, 0x00])
      ]
    },
    RejectedDevice("duplicate extension", "certificateExtensions") {
      $0.leaf.otherExtensions = [anyExtension, anyExtension]
    },
    RejectedDevice("too many extensions", "certificateExtensions") {
      $0.leaf.otherExtensions = (0..<32).map {
        SyntheticCertificate.extension([1, 2, UInt($0)], [0x05, 0x00])
      }
    },
    RejectedDevice("name constraints", "certificateExtensions") {
      $0.intermediate.otherExtensions = [
        SyntheticCertificate.extension([2, 5, 29, 30], sequence())
      ]
    },
    RejectedDevice("policy mappings", "certificateExtensions") {
      $0.intermediate.otherExtensions = [
        SyntheticCertificate.extension([2, 5, 29, 33], sequence())
      ]
    },
    RejectedDevice("policy constraints", "certificateExtensions") {
      $0.intermediate.otherExtensions = [
        SyntheticCertificate.extension([2, 5, 29, 36], sequence())
      ]
    },
    RejectedDevice("inhibit anyPolicy", "certificateExtensions") {
      $0.intermediate.otherExtensions = [
        SyntheticCertificate.extension([2, 5, 29, 54], integer(0))
      ]
    },

    // Structure
    RejectedDevice("version 2", "certificateVersion") {
      $0.leaf.version = tlv(0xa0, integer(1))
    },
    RejectedDevice("no version", "ASN1Error") { $0.leaf.version = [] },
    RejectedDevice("serial number is not an integer", "certificateVersion") {
      $0.leaf.serialNumber = octets([1])
    },
    RejectedDevice("other algorithm inside", "certificateAlgorithm") {
      $0.leaf.innerAlgorithm = algorithm(.sha384)
    },
    RejectedDevice("other algorithm outside", "certificateAlgorithm") {
      $0.leaf.outerAlgorithm = algorithm(.sha384)
    },
    RejectedDevice("algorithm with parameters", "ASN1Error") {
      let value = sequence(oid(.ecdsaWithSHA256), [0x05, 0x00])
      $0.leaf.innerAlgorithm = value
      $0.leaf.outerAlgorithm = value
    },
    RejectedDevice("ECDSA with SHA-1", "certificateAlgorithm") {
      let value = sequence(oid([1, 2, 840, 10045, 4, 1]))
      $0.leaf.innerAlgorithm = value
      $0.leaf.outerAlgorithm = value
    },
    RejectedDevice("RSA key", "certificateKey") {
      $0.leaf.publicKeyInfo = sequence(
        sequence(oid([1, 2, 840, 113549, 1, 1, 1]), oid([1, 2, 840, 10045, 3, 1, 7])),
        tlv(0x03, [0], $0.publicKey))
    },
    RejectedDevice("P-521 key", "certificateKey") {
      $0.leaf.publicKeyInfo = sequence(
        sequence(oid([1, 2, 840, 10045, 2, 1]), oid([1, 3, 132, 0, 35])),
        tlv(0x03, [0], $0.publicKey))
    },
    RejectedDevice("compressed key", "certificateKey") {
      $0.leaf.publicKeyInfo = sequence(
        sequence(oid([1, 2, 840, 10045, 2, 1]), oid([1, 2, 840, 10045, 3, 1, 7])),
        tlv(0x03, [0, 2], Array($0.publicKey[1..<33])))
    },
    RejectedDevice("P-384 attested key", "publicKey") {
      $0.leaf.publicKeyInfo = SyntheticKey.p384().publicKeyInfo
    },

    // Names and signatures
    RejectedDevice("leaf from another issuer", "certificateIssuer") {
      $0.leaf.issuer = SyntheticCertificate.name("Other")
    },
    RejectedDevice("intermediate from another issuer", "certificateIssuer") {
      $0.intermediate.issuer = SyntheticCertificate.name("Other")
    },
    RejectedDevice("changed leaf signature", "certificateSignature") {
      $0.leaf.editSignature = { changedLast($0) }
    },
    RejectedDevice("changed intermediate signature", "certificateSignature") {
      $0.intermediate.editSignature = { changedLast($0) }
    },
    RejectedDevice("signature that is not whole bytes", "certificateSignature") {
      $0.leaf.editSignature = { $0 + [0] }
      $0.leaf.signaturePadding = 1
    },
    RejectedDevice("signature with data after it", "ASN1Error") {
      $0.leaf.editSignature = { $0 + [0] }
    },
  ])
  func rejects(_ test: RejectedDevice) async {
    var device = SyntheticDevice()
    test.edit(&device)
    await expectRejection(device, test.reason)
  }

  @Test(arguments: [0, 1]) func rejectsChangedCertificate(_ index: Int) async {
    let device = SyntheticDevice()
    var statement = device.statement()
    // The common name of the subject, which only the signature protects.
    let name = Array((index == 0 ? "Attested Key" : "Attestation CA").utf8)
    let ranges = statement.certificates[index].ranges(of: name)
    statement.certificates[index][ranges.last!.lowerBound] ^= 0x20
    await expectRejection(
      device, index == 0 ? "certificateSignature" : "certificateIssuer",
      object: statement.encoded)
  }

  @Test func rejectsCertificateFromAnUnknownKey() async {
    let device = SyntheticDevice()
    var statement = device.statement()
    statement.certificates[1] = device.intermediate.signed(by: .p384())
    await expectRejection(device, "certificateSignature", object: statement.encoded)
  }

  @Test func rejectsEncodingsOtherThanDER() async {
    let device = SyntheticDevice()
    let valid = device.statement()
    let leaf = valid.certificates[0]
    // The outer SEQUENCE has a length of two bytes.
    let content = Array(leaf.dropFirst(4))
    for certificate in [
      indefinite(0x30, content), [0x30, 0x83, 0x00] + leaf[2...], leaf + [0],
      Array(leaf.dropLast()),
      [],
    ] {
      var statement = valid
      statement.certificates[0] = certificate
      await expectRejection(device, "ASN1Error", object: statement.encoded)
    }
  }
}

func changedLast(_ bytes: [UInt8]) -> [UInt8] {
  var bytes = bytes
  bytes[bytes.count - 1] ^= 1
  return bytes
}

// MARK: - Receipt

@Suite struct ReceiptTests {
  private static let keyIdentifier = SyntheticCertificate.extension(
    .subjectKeyIdentifier, octets(SyntheticReceipt.keyIdentifier))

  @Test(arguments: [SyntheticReceipt.Encoding.apple, .der], [false, true])
  func acceptsBothForms(_ encoding: SyntheticReceipt.Encoding, hasAttributes: Bool) async throws {
    var device = SyntheticDevice()
    device.receipt.encoding = encoding
    if hasAttributes { device.receipt.signedAttributes = SyntheticReceipt.standardAttributes }
    device.receipt.unsignedAttributes = tlv(
      0xa1, SyntheticReceipt.attribute([1, 2, 3], [0x05, 0x00]))
    _ = try await attest(device)
  }

  @Test func acceptsSubjectKeyIdentifier() async throws {
    var device = SyntheticDevice()
    device.receipt.signer.otherExtensions.append(Self.keyIdentifier)
    device.receipt.signerIdentifier = tlv(0x80, SyntheticReceipt.keyIdentifier)
    _ = try await attest(device)
  }

  @Test func acceptsTheCreationTimeBounds() async throws {
    for offset: Int64 in [-300_000, 60_000] {
      var device = SyntheticDevice()
      device.receipt.attributes[2].value = receiptTime(device.now + offset)
      _ = try await attest(device)
    }
  }

  @Test func acceptsDigestAlgorithmWithoutParameters() async throws {
    var device = SyntheticDevice()
    let algorithm = sequence(oid([2, 16, 840, 1, 101, 3, 4, 2, 1]))
    device.receipt.digestAlgorithms = tlv(0x31, algorithm)
    device.receipt.signerDigestAlgorithm = algorithm
    _ = try await attest(device)
  }

  @Test(arguments: [
    // Structure
    RejectedDevice("other content info", "signedData") {
      $0.receipt.contentInfoType = [1, 2, 840, 113549, 1, 7, 3]
    },
    RejectedDevice("other content type", "signedData") {
      $0.receipt.contentType = [1, 2, 840, 113549, 1, 9, 16, 1, 4]
    },
    RejectedDevice("no signer", "ASN1Error") { $0.receipt.signerCount = 0 },
    RejectedDevice("two signers", "ASN1Error") { $0.receipt.signerCount = 2 },
    RejectedDevice("other digest algorithm", "signedData") {
      $0.receipt.digestAlgorithms = tlv(0x31, SyntheticReceipt.sha384)
    },
    RejectedDevice("no digest algorithm", "ASN1Error") {
      $0.receipt.digestAlgorithms = tlv(0x31)
    },
    RejectedDevice("two digest algorithms", "ASN1Error") {
      $0.receipt.digestAlgorithms = tlv(0x31, SyntheticReceipt.sha256, SyntheticReceipt.sha384)
    },
    RejectedDevice("other digest algorithm of the signer", "signedData") {
      $0.receipt.signerDigestAlgorithm = SyntheticReceipt.sha384
    },
    RejectedDevice("other signature algorithm", "signedData") {
      $0.receipt.signatureAlgorithm = algorithm(.sha384)
    },
    RejectedDevice("revocation lists", "ASN1Error") { $0.receipt.revocationLists = tlv(0xa1) },
    RejectedDevice("signer in BER", "ASN1Error") {
      $0.receipt.signatureAlgorithm = indefinite(0x30, oid(.ecdsaWithSHA256))
    },
    RejectedDevice("certificate in BER", "ASN1Error") {
      $0.receipt.extraCertificates = [indefinite(0x30, integer(1))]
    },

    // Signer
    RejectedDevice("signer not included", "signerCertificate") { $0.receipt.omitsSigner = true },
    RejectedDevice("other serial number", "signerCertificate") {
      $0.receipt.signerIdentifier = sequence($0.receipt.signer.issuer, integer(1 << 50))
    },
    RejectedDevice("other issuer", "signerCertificate") {
      $0.receipt.signerIdentifier = sequence(
        SyntheticCertificate.name("Other"), $0.receipt.signer.serialNumber)
    },
    RejectedDevice("other key identifier", "signerCertificate") {
      $0.receipt.signer.otherExtensions.append(keyIdentifier)
      $0.receipt.signerIdentifier = tlv(0x80, [1])
    },
    RejectedDevice("ambiguous signer", "signerCertificate") {
      $0.receipt.extraCertificates = [$0.receipt.signer.signed(by: .p256())]
    },
    RejectedDevice("no purpose extension", "receiptIssuer") {
      $0.receipt.signer.otherExtensions = []
    },

    // Chain
    RejectedDevice("intermediate not included", "signerCertificate") {
      $0.receipt.omitsIntermediate = true
    },
    RejectedDevice("ambiguous intermediate", "signerCertificate") {
      $0.receipt.extraCertificates = [$0.receipt.intermediate.signed(by: .p384())]
    },
    RejectedDevice("signer below the root", "certificateSignature") {
      $0.receipt.signer.issuer = $0.receipt.root.subject
    },
    RejectedDevice("expired signer", "certificateValidity") {
      $0.receipt.signer.notAfter = utcTime($0.now - 1000)
    },
    RejectedDevice("signer is a CA", "certificateAuthority") {
      $0.receipt.signer.basicConstraints = sequence(SyntheticCertificate.true)
    },
    RejectedDevice("intermediate is not a CA", "certificateAuthority") {
      $0.receipt.intermediate.basicConstraints = sequence()
    },
    RejectedDevice("changed signer certificate", "certificateSignature") {
      $0.receipt.signer.editSignature = { changedLast($0) }
    },
    RejectedDevice("changed intermediate certificate", "certificateSignature") {
      $0.receipt.intermediate.editSignature = { changedLast($0) }
    },

    // Signature
    RejectedDevice("changed signature", "receiptSignature") {
      $0.receipt.editSignature = { changedLast($0) }
    },
    RejectedDevice("changed content", "receiptSignature") {
      $0.receipt.tamperContent = { changedLast($0) }
    },
    RejectedDevice("changed content with attributes", "signedAttributes") {
      $0.receipt.signedAttributes = SyntheticReceipt.standardAttributes
      $0.receipt.tamperContent = { changedLast($0) }
    },
    RejectedDevice("changed attributes", "receiptSignature") {
      $0.receipt.signedAttributes = {
        SyntheticReceipt.standardAttributes($0) + [
          SyntheticReceipt.attribute([1, 2, 840, 113549, 1, 9, 100], octets([1]))
        ]
      }
      $0.receipt.tamperAttributes = { attributes in
        var attributes = attributes
        let range = attributes.firstRange(of: octets([1]))!
        attributes[range.upperBound - 1] = 2
        return attributes
      }
    },
    RejectedDevice("no content type", "signedAttributes") {
      $0.receipt.signedAttributes = { [SyntheticReceipt.digestAttribute($0)] }
    },
    RejectedDevice("two content types", "signedAttributes") {
      $0.receipt.signedAttributes = {
        SyntheticReceipt.standardAttributes($0) + [SyntheticReceipt.contentTypeAttribute]
      }
    },
    RejectedDevice("content type with two values", "signedAttributes") {
      $0.receipt.signedAttributes = {
        let data = oid([1, 2, 840, 113549, 1, 7, 1])
        return [
          SyntheticReceipt.attribute([1, 2, 840, 113549, 1, 9, 3], data, data),
          SyntheticReceipt.digestAttribute($0),
        ]
      }
    },
    RejectedDevice("other content type attribute", "signedAttributes") {
      $0.receipt.signedAttributes = {
        [
          SyntheticReceipt.attribute(
            [1, 2, 840, 113549, 1, 9, 3], oid([1, 2, 840, 113549, 1, 7, 2])),
          SyntheticReceipt.digestAttribute($0),
        ]
      }
    },
    RejectedDevice("no message digest", "signedAttributes") {
      $0.receipt.signedAttributes = { _ in [SyntheticReceipt.contentTypeAttribute] }
    },
    RejectedDevice("two message digests", "signedAttributes") {
      $0.receipt.signedAttributes = {
        SyntheticReceipt.standardAttributes($0) + [SyntheticReceipt.digestAttribute($0)]
      }
    },
    RejectedDevice("other message digest", "signedAttributes") {
      $0.receipt.signedAttributes = { SyntheticReceipt.standardAttributes(changedLast($0)) }
    },
    RejectedDevice("unsorted attributes", "ASN1Error") {
      $0.receipt.signedAttributes = {
        setElementsReversed(SyntheticReceipt.standardAttributes($0))
      }
      $0.receipt.sortsSignedAttributes = false
    },

    // Attributes
    RejectedDevice("other app", "receiptAppID") {
      $0.receipt.attributes[0].value = Array("OTHERTEAM1.com.example.attest".utf8)
    },
    RejectedDevice("other receipt type", "receiptType") {
      $0.receipt.attributes[1].value = Array("RECEIPT".utf8)
    },
    RejectedDevice("old receipt", "receiptCreationTime") {
      $0.receipt.attributes[2].value = receiptTime($0.now - 300_001)
    },
    RejectedDevice("future receipt", "receiptCreationTime") {
      $0.receipt.attributes[2].value = receiptTime($0.now + 60_001)
    },
    RejectedDevice("creation time without milliseconds", "time") {
      $0.receipt.attributes[2].value = Array("2026-06-01T00:00:00Z".utf8)
    },
    RejectedDevice("creation time with an offset", "time") {
      $0.receipt.attributes[2].value = Array("2026-06-01T00:00:00.000+".utf8)
    },
    RejectedDevice("data after the creation time", "time") {
      $0.receipt.attributes[2].value.append(0x20)
    },
    RejectedDevice("no app", "receiptAttributes") { $0.receipt.attributes.remove(at: 0) },
    RejectedDevice("no receipt type", "receiptAttributes") { $0.receipt.attributes.remove(at: 1) },
    RejectedDevice("no creation time", "receiptAttributes") {
      $0.receipt.attributes.remove(at: 2)
    },
    RejectedDevice("no attested key", "receiptAttributes") {
      $0.receipt.attributes[3].type = 3
      $0.receipt.editPayload = { payload in
        // Another type in place of 3.
        var payload = payload
        let range = payload.firstRange(of: integer(3) + integer(1))!
        payload[range.lowerBound + 2] = 4
        return payload
      }
    },
    RejectedDevice("other attested key", "receiptPublicKey") {
      let other = SyntheticDevice()
      $0.receipt.attributes.append((3, 1, other.leaf.signed(by: other.intermediate.key)))
    },
    RejectedDevice("attested key is not a certificate", "ASN1Error") {
      $0.receipt.attributes.append((3, 1, $0.publicKey))
    },
    RejectedDevice("duplicate attribute", "receiptAttributes") {
      $0.receipt.attributes.append($0.receipt.attributes[0])
    },
    RejectedDevice("other attribute version", "receiptAttributes") {
      $0.receipt.attributes[3].version = 2
    },
    RejectedDevice("too many attributes", "receiptAttributes") {
      $0.receipt.attributes += (100..<128).map { ($0, 1, []) }
    },
    RejectedDevice("data after the attributes", "ASN1Error") {
      $0.receipt.editPayload = { $0 + [0] }
    },
  ])
  func rejects(_ test: RejectedDevice) async {
    for encoding in [SyntheticReceipt.Encoding.apple, .der] {
      var device = SyntheticDevice()
      device.receipt.encoding = encoding
      test.edit(&device)
      await expectRejection(device, test.reason)
    }
  }

  @Test func rejectsEmptyAndTruncatedReceipts() async {
    let device = SyntheticDevice()
    let valid = device.statement()
    for (receipt, reason) in [
      ([], "size"), (Array(valid.receipt.dropLast()), "ASN1Error"),
      (valid.receipt + [0], "ASN1Error"),
    ] {
      var statement = valid
      statement.receipt = receipt
      await expectRejection(device, reason, object: statement.encoded)
    }
  }
}

private func setElementsReversed(_ elements: [[UInt8]]) -> [[UInt8]] {
  elements.sorted { $1.lexicographicallyPrecedes($0) }
}

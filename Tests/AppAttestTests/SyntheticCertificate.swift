import Crypto
import SwiftASN1

@testable import AppAttest

enum SyntheticKey {
  case p256(P256.Signing.PrivateKey)
  case p384(P384.Signing.PrivateKey)

  static func p256() -> Self { .p256(.init()) }
  static func p384() -> Self { .p384(.init()) }

  var point: [UInt8] {
    switch self {
    case .p256(let key): Array(key.publicKey.x963Representation)
    case .p384(let key): Array(key.publicKey.x963Representation)
    }
  }

  var publicKeyInfo: [UInt8] {
    let curve: ASN1ObjectIdentifier =
      switch self {
      case .p256: .NamedCurves.secp256r1
      case .p384: .NamedCurves.secp384r1
      }
    return sequence(
      sequence(oid(.AlgorithmIdentifier.idEcPublicKey), oid(curve)),
      tlv(0x03, [0], point)
    )
  }

  func signature(for message: [UInt8], hash: AppAttestHash = .sha256) -> [UInt8] {
    switch hash {
    case .sha256: signature(for: SHA256.hash(data: message))
    case .sha384: signature(for: SHA384.hash(data: message))
    }
  }

  private func signature(for digest: some Digest) -> [UInt8] {
    switch self {
    case .p256(let key): Array(try! key.signature(for: digest).derRepresentation)
    case .p384(let key): Array(try! key.signature(for: digest).derRepresentation)
    }
  }
}

func algorithm(_ hash: AppAttestHash) -> [UInt8] {
  sequence(oid(hash == .sha256 ? .ecdsaWithSHA256 : .ecdsaWithSHA384))
}

/// Everything in a certificate can be replaced, to test how the library handles a CA's mistakes.
struct SyntheticCertificate {
  var key: SyntheticKey
  var version = tlv(0xa0, integer(2))
  var serialNumber: [UInt8]
  var issuer: [UInt8]
  var subject: [UInt8]
  var notBefore: [UInt8]
  var notAfter: [UInt8]
  var publicKeyInfo: [UInt8]?
  var hash = AppAttestHash.sha256
  var innerAlgorithm: [UInt8]?
  var outerAlgorithm: [UInt8]?
  var basicConstraints: [UInt8]?
  var keyUsage: [UInt8]?
  var otherExtensions: [[UInt8]] = []
  var editSignature: ([UInt8]) -> [UInt8] = { $0 }
  var signaturePadding: UInt8 = 0

  init(_ name: String, issuer: String, key: SyntheticKey, isAuthority: Bool, now: Int64) {
    self.key = key
    serialNumber = integer(Int.random(in: 1..<1 << 40))
    self.issuer = Self.name(issuer)
    subject = Self.name(name)
    notBefore = utcTime(now - 3_600_000)
    notAfter = utcTime(now + 3_600_000)
    basicConstraints = isAuthority ? sequence(Self.true) : sequence()
    keyUsage = isAuthority ? Self.certificateSigning : Self.digitalSignature
  }

  static let `true`: [UInt8] = [0x01, 0x01, 0xff]
  static let certificateSigning: [UInt8] = [0x03, 0x02, 0x01, 0x06]
  static let digitalSignature: [UInt8] = [0x03, 0x02, 0x07, 0x80]

  static func name(_ value: String) -> [UInt8] {
    sequence(
      tlv(0x31, sequence(oid(.NameAttributes.commonName), tlv(0x0c, Array(value.utf8))))
    )
  }

  static func `extension`(
    _ id: ASN1ObjectIdentifier,
    critical: Bool = false,
    _ value: [UInt8]
  ) -> [UInt8] {
    sequence(oid(id), critical ? `true` : [], octets(value))
  }

  func signed(by issuer: SyntheticKey) -> [UInt8] {
    var extensions: [UInt8] = []
    if let basicConstraints {
      extensions += Self.extension(.basicConstraints, critical: true, basicConstraints)
    }
    if let keyUsage { extensions += Self.extension(.keyUsage, critical: true, keyUsage) }
    extensions += otherExtensions.flatMap { $0 }
    let body = sequence(
      version,
      serialNumber,
      innerAlgorithm ?? algorithm(hash),
      self.issuer,
      sequence(notBefore, notAfter),
      subject,
      publicKeyInfo ?? key.publicKeyInfo,
      tlv(0xa3, sequence(extensions))
    )
    let signature = editSignature(issuer.signature(for: body, hash: hash))
    return sequence(
      body,
      outerAlgorithm ?? algorithm(hash),
      tlv(0x03, [signaturePadding], signature)
    )
  }
}

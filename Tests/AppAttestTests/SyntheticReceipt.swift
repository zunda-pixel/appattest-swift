import Crypto
import SwiftASN1

@testable import AppAttest

struct SyntheticReceipt {
  enum Encoding { case apple, der }

  var root: SyntheticCertificate
  var intermediate: SyntheticCertificate
  var signer: SyntheticCertificate
  var encoding = Encoding.apple

  var attributes: [(type: Int, version: Int, value: [UInt8])]
  var editPayload: ([UInt8]) -> [UInt8] = { $0 }
  var extraCertificates: [[UInt8]] = []
  var omitsSigner = false
  var omitsIntermediate = false
  /// Apple includes the root, although the library uses its own copy.
  var omitsRoot = false

  var contentInfoType: ASN1ObjectIdentifier = [1, 2, 840, 113549, 1, 7, 2]
  var contentType: ASN1ObjectIdentifier = [1, 2, 840, 113549, 1, 7, 1]
  var digestAlgorithms = tlv(0x31, sha256)
  var revocationLists: [UInt8] = []
  var signerDigestAlgorithm = sha256
  var signerIdentifier: [UInt8]?
  var signatureAlgorithm = algorithm(.sha256)
  /// Builds the signed attributes from the digest of the content.
  var signedAttributes: (([UInt8]) -> [[UInt8]])?
  var sortsSignedAttributes = true
  var unsignedAttributes: [UInt8] = []
  var signerCount = 1
  /// Changes the content or the attributes after signing.
  var tamperContent: ([UInt8]) -> [UInt8] = { $0 }
  var tamperAttributes: ([UInt8]) -> [UInt8] = { $0 }
  var editSignature: ([UInt8]) -> [UInt8] = { $0 }

  static let sha256 = sequence(oid([2, 16, 840, 1, 101, 3, 4, 2, 1]), [0x05, 0x00])
  static let sha384 = sequence(oid([2, 16, 840, 1, 101, 3, 4, 2, 2]), [0x05, 0x00])
  static let signerExtension = SyntheticCertificate.extension(
    [1, 2, 840, 113635, 100, 12, 15], [0x05, 0x00])
  static let keyIdentifier: [UInt8] = Array(1...20)

  static func attribute(_ id: ASN1ObjectIdentifier, _ values: [UInt8]...) -> [UInt8] {
    sequence(oid(id), tlv(0x31, values.flatMap { $0 }))
  }
  static let contentTypeAttribute = attribute(
    [1, 2, 840, 113549, 1, 9, 3], oid([1, 2, 840, 113549, 1, 7, 1]))
  static func digestAttribute(_ digest: [UInt8]) -> [UInt8] {
    attribute([1, 2, 840, 113549, 1, 9, 4], octets(digest))
  }
  static func standardAttributes(_ digest: [UInt8]) -> [[UInt8]] {
    [contentTypeAttribute, digestAttribute(digest)]
  }

  init(appID: String, now: Int64) {
    root = .init(
      "Receipt Root", issuer: "Receipt Root", key: .p384(), isAuthority: true, now: now)
    intermediate = .init(
      "Receipt CA", issuer: "Receipt Root", key: .p256(), isAuthority: true, now: now)
    intermediate.hash = .sha384
    signer = .init(
      "Receipt Signer", issuer: "Receipt CA", key: .p256(), isAuthority: false, now: now)
    signer.otherExtensions = [Self.signerExtension]
    attributes = [
      (2, 1, Array(appID.utf8)),
      (6, 1, Array("ATTEST".utf8)),
      (12, 1, receiptTime(now)),
      (21, 1, receiptTime(now + 1_000_000)),
    ]
  }

  var rootDER: [UInt8] { root.signed(by: root.key) }

  /// - Parameter leaf: The attested certificate. Tests can replace it by adding attribute 3.
  func encoded(leaf: [UInt8]) -> [UInt8] {
    var attributes = attributes
    if !attributes.contains(where: { $0.type == 3 }) { attributes.insert((3, 1, leaf), at: 1) }
    let payload = editPayload(
      tlv(
        0x31,
        attributes.flatMap { sequence(integer($0.type), integer($0.version), octets($0.value)) }))

    let certificates =
      (omitsSigner ? [] : signer.signed(by: intermediate.key))
      + (omitsIntermediate ? [] : intermediate.signed(by: root.key))
      + (omitsRoot ? [] : rootDER) + extraCertificates.flatMap { $0 }

    let signerInfo = signerInfo(payload)
    let signers = tlv(0x31, Array(repeating: signerInfo, count: signerCount).flatMap { $0 })
    let content = tamperContent(payload)
    switch encoding {
    case .der:
      return sequence(
        oid(contentInfoType),
        tlv(
          0xa0,
          sequence(
            integer(1), digestAlgorithms,
            sequence(oid(contentType), tlv(0xa0, octets(content))),
            tlv(0xa0, certificates), revocationLists, signers)))
    case .apple:
      let half = content.count / 2
      return indefinite(
        0x30, oid(contentInfoType),
        indefinite(
          0xa0,
          indefinite(
            0x30, integer(1), digestAlgorithms,
            indefinite(
              0x30, oid(contentType),
              indefinite(
                0xa0,
                indefinite(
                  0x24, octets(Array(content[..<half])), octets(Array(content[half...]))))),
            indefinite(0xa0, certificates), revocationLists, signers)))
    }
  }

  private func signerInfo(_ payload: [UInt8]) -> [UInt8] {
    var signedBytes = payload
    var attributes: [UInt8] = []
    if let signedAttributes {
      let elements = signedAttributes(Array(SHA256.hash(data: payload)))
      signedBytes = sortsSignedAttributes ? setOf(elements) : tlv(0x31, elements.flatMap { $0 })
      attributes = tamperAttributes([0xa0] + signedBytes.dropFirst())
    }
    return sequence(
      integer(1), signerIdentifier ?? sequence(signer.issuer, signer.serialNumber),
      signerDigestAlgorithm, attributes, signatureAlgorithm,
      octets(editSignature(signer.key.signature(for: signedBytes))), unsignedAttributes)
  }
}

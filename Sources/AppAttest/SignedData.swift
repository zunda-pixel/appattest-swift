import SwiftASN1

/// The CMS `SignedData` (RFC 5652) of a receipt, with one ECDSA-SHA256 signer and its content.
///
/// Apple encodes the outer structures with indefinite lengths and splits the content into a
/// constructed OCTET STRING. Only those are read as BER. The digest algorithms, the signer and
/// every certificate must be DER.
struct SignedData {
  let content: ArraySlice<UInt8>
  let certificates: [Certificate]
  let signer: SignerInfo

  init(_ ber: ArraySlice<UInt8>) throws {
    let node = try BER.sequence(BER.parse(ber), identifier: .sequence) {
      try require(ASN1ObjectIdentifier(berEncoded: &$0) == .cmsSignedData, .signedData)
      return try BER.explicitlyTagged(&$0, tagNumber: 0, tagClass: .contextSpecific) { $0 }
    }
    (content, certificates, signer) = try BER.sequence(node, identifier: .sequence) { nodes in
      _ = try Int(berEncoded: &nodes)
      try DER.set(Self.der(nodes.required()), identifier: .set) {
        try require(isSHA256($0.required()), .signedData)
      }
      let content = try Self.content(nodes.required())
      let certificates = try Self.certificates(nodes.required())
      // Revocation lists could come next. Apple sends none, and ignoring one would be unsafe, so
      // this rejects them.
      let signer = try DER.set(Self.der(nodes.required()), identifier: .set) {
        try SignerInfo($0.required())
      }
      return (content, certificates, signer)
    }
  }

  func signerCertificate() throws -> Certificate {
    try onlyCertificate {
      switch signer.id {
      case .issuerAndSerialNumber(let issuer, let serialNumber):
        $0.issuer == issuer && $0.serialNumber == serialNumber
      case .subjectKeyIdentifier(let identifier):
        try $0.extensions[.subjectKeyIdentifier].map {
          try ASN1OctetString(derEncoded: DER.parse($0)).bytes == identifier
        } ?? false
      }
    }
  }

  func issuer(of certificate: Certificate) throws -> Certificate {
    try onlyCertificate { $0.subject == certificate.issuer }
  }

  private func onlyCertificate(where matches: (Certificate) throws -> Bool) throws -> Certificate {
    let found = try certificates.filter(matches)
    guard found.count == 1 else { throw Rejection.signerCertificate }
    return found[0]
  }

  private static func der(_ node: ASN1Node) throws -> ASN1Node {
    try DER.parse(node.encodedBytes)
  }

  private static func content(_ node: ASN1Node) throws -> ArraySlice<UInt8> {
    try BER.sequence(node, identifier: .sequence) {
      try require(ASN1ObjectIdentifier(berEncoded: &$0) == .cmsData, .signedData)
      return try BER.explicitlyTagged(&$0, tagNumber: 0, tagClass: .contextSpecific) {
        try ASN1OctetString(berEncoded: $0).bytes
      }
    }
  }

  private static func certificates(_ node: ASN1Node) throws -> [Certificate] {
    guard node.identifier == .context(0), case .constructed(let nodes) = node.content else {
      throw Rejection.signedData
    }
    return try nodes.map { try Certificate($0.encodedBytes) }
  }
}

struct SignerInfo {
  let id: ID
  let signedAttributes: SignedAttributes?
  let signature: ArraySlice<UInt8>

  enum ID {
    case issuerAndSerialNumber(ArraySlice<UInt8>, ArraySlice<UInt8>)
    case subjectKeyIdentifier(ArraySlice<UInt8>)
  }

  fileprivate init(_ node: ASN1Node) throws {
    (id, signedAttributes, signature) = try DER.sequence(node, identifier: .sequence) { nodes in
      _ = try Int(derEncoded: &nodes)
      let id = try Self.id(nodes.required())
      try require(isSHA256(nodes.required()), .signedData)
      let signedAttributes = try DER.optionalImplicitlyTagged(
        &nodes, tagNumber: 0, tagClass: .contextSpecific
      ) { try SignedAttributes($0) }
      let algorithm = try DER.sequence(nodes.required(), identifier: .sequence) {
        try ASN1ObjectIdentifier(derEncoded: &$0)
      }
      try require(algorithm == .ecdsaWithSHA256, .signedData)
      let signature = try ASN1OctetString(derEncoded: &nodes).bytes
      // Nothing authenticates the unsigned attributes, and nothing here uses them.
      _ = DER.optionalImplicitlyTagged(&nodes, tagNumber: 1, tagClass: .contextSpecific) { $0 }
      return (id, signedAttributes, signature)
    }
  }

  private static func id(_ node: ASN1Node) throws -> ID {
    if node.identifier == .context(0) {
      return .subjectKeyIdentifier(
        try ASN1OctetString(derEncoded: node, withIdentifier: .context(0)).bytes)
    }
    return try DER.sequence(node, identifier: .sequence) {
      .issuerAndSerialNumber(try $0.required().encodedBytes, try $0.required().encodedBytes)
    }
  }
}

struct SignedAttributes {
  let messageDigest: ArraySlice<UInt8>
  /// What the signature covers: the attributes with the tag of a SET OF instead of `[0]`.
  let signedBytes: [UInt8]

  fileprivate init(_ node: ASN1Node) throws {
    // Rejects attributes out of DER order, which RFC 5652 would have the verifier sort.
    let attributes = try DER.set(
      of: Attribute.self, identifier: .context(0), rootNode: node)
    let contentType = try Self.onlyValue(.cmsContentType, in: attributes)
    try require(ASN1ObjectIdentifier(derEncoded: contentType) == .cmsData, .signedAttributes)
    let messageDigest = try Self.onlyValue(.cmsMessageDigest, in: attributes)
    self.messageDigest = try ASN1OctetString(derEncoded: messageDigest).bytes
    signedBytes = [0x31] + node.encodedBytes.dropFirst()
  }

  private static func onlyValue(
    _ id: ASN1ObjectIdentifier, in attributes: [Attribute]
  ) throws -> ASN1Node {
    let found = attributes.filter { $0.id == id }
    guard found.count == 1, found[0].values.count == 1 else { throw Rejection.signedAttributes }
    return found[0].values[0]
  }

  private struct Attribute: DERParseable {
    let id: ASN1ObjectIdentifier
    let values: [ASN1Node]

    init(derEncoded node: ASN1Node) throws {
      (id, values) = try DER.sequence(node, identifier: .sequence) {
        let id = try ASN1ObjectIdentifier(derEncoded: &$0)
        let values = try DER.set($0.required(), identifier: .set) { nodes in
          var values: [ASN1Node] = []
          while let node = nodes.next() { values.append(node) }
          return values
        }
        return (id, values)
      }
    }
  }
}

/// RFC 5754 has verifiers accept both absent and NULL parameters.
private func isSHA256(_ node: ASN1Node) throws -> Bool {
  try DER.sequence(node, identifier: .sequence) {
    let algorithm = try ASN1ObjectIdentifier(derEncoded: &$0)
    if let parameters = $0.next() { _ = try ASN1Null(derEncoded: parameters) }
    return algorithm == .sha256
  }
}

extension ASN1Identifier {
  fileprivate static func context(_ number: UInt) -> Self {
    .init(tagWithNumber: number, tagClass: .contextSpecific)
  }
}

extension ASN1ObjectIdentifier {
  fileprivate static let cmsData: Self = [1, 2, 840, 113549, 1, 7, 1]
  fileprivate static let cmsSignedData: Self = [1, 2, 840, 113549, 1, 7, 2]
  fileprivate static let cmsContentType: Self = [1, 2, 840, 113549, 1, 9, 3]
  fileprivate static let cmsMessageDigest: Self = [1, 2, 840, 113549, 1, 9, 4]
  fileprivate static let sha256: Self = [2, 16, 840, 1, 101, 3, 4, 2, 1]
}

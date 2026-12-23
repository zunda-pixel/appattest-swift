import SwiftASN1

/// The CMS `SignedData` (RFC 5652) of a receipt, with one ECDSA signer and its content.
///
/// The structures around the content, the certificates and the signature are not signed, and CMS
/// allows BER for them. Apple uses indefinite lengths for the outer ones and splits the content
/// into a constructed OCTET STRING, so all of them are read as BER. Certificates, signed attributes
/// and the ECDSA signature itself must be DER.
struct SignedData {
  let content: ArraySlice<UInt8>
  /// The ones that this library can read. Others do not matter unless the chain needs them, and
  /// then it is missing a certificate.
  let certificates: [Certificate]
  let signer: SignerInfo

  // Input is untrusted. Apple sends 3 certificates, and each issuer to try costs two signature
  // checks.
  private static let maximumCertificateCount = 16
  private static let maximumIssuerCount = 4

  init(_ ber: ArraySlice<UInt8>) throws {
    let node = try BER.sequence(BER.parse(ber), identifier: .sequence) {
      try require(ASN1ObjectIdentifier(berEncoded: &$0) == .cmsSignedData, .signedData)
      return try BER.explicitlyTagged(&$0, tagNumber: 0, tagClass: .contextSpecific) { $0 }
    }
    (content, certificates, signer) = try BER.sequence(node, identifier: .sequence) { nodes in
      _ = try Int(berEncoded: &nodes)
      let hash = try BER.set(nodes.required(), identifier: .set) {
        try digestAlgorithm($0.required())
      }
      let content = try Self.content(nodes.required())
      let certificates = try Self.certificates(nodes.required())
      // Revocation lists could come next. Apple sends none, and ignoring one would be unsafe, so
      // this rejects them.
      let signer = try BER.set(nodes.required(), identifier: .set) {
        try SignerInfo($0.required())
      }
      try require(signer.hash == hash, .signedData)
      return (content, certificates, signer)
    }
  }

  func signerCertificate() throws -> Certificate {
    let found = certificates.filter {
      switch signer.id {
      case .issuerAndSerialNumber(let issuer, let serialNumber):
        $0.issuer == issuer && $0.serialNumber == serialNumber
      case .subjectKeyIdentifier(let identifier):
        $0.subjectKeyIdentifier == identifier
      }
    }
    guard found.count == 1 else { throw Rejection.signerCertificate }
    return found[0]
  }

  /// Certificates that could have issued `certificate`. A CA can have several with the same name,
  /// for example after a renewal, and only a signature check tells which one fits.
  func possibleIssuers(of certificate: Certificate) throws -> [Certificate] {
    let found = certificates.filter { $0.subject == certificate.issuer }
    try require((1...Self.maximumIssuerCount).contains(found.count), .signerCertificate)
    return found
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
    var certificates: [Certificate] = []
    var count = 0
    for node in nodes {
      count += 1
      try require(count <= maximumCertificateCount, .signedData)
      if let certificate = try? Certificate(node.encodedBytes) { certificates.append(certificate) }
    }
    return certificates
  }
}

extension Certificate {
  fileprivate var subjectKeyIdentifier: ArraySlice<UInt8>? {
    guard let value = extensions[.subjectKeyIdentifier] else { return nil }
    return try? ASN1OctetString(derEncoded: DER.parse(value)).bytes
  }
}

struct SignerInfo {
  let id: ID
  /// Hashes the content for the signed attributes, and what the signature covers.
  let hash: AppAttestHash
  let signedAttributes: SignedAttributes?
  let signature: ArraySlice<UInt8>

  /// The names and numbers keep their encoding. They match a certificate only in DER.
  enum ID {
    case issuerAndSerialNumber(ArraySlice<UInt8>, ArraySlice<UInt8>)
    case subjectKeyIdentifier(ArraySlice<UInt8>)
  }

  fileprivate init(_ node: ASN1Node) throws {
    (id, hash, signedAttributes, signature) = try BER.sequence(node, identifier: .sequence) {
      nodes in
      _ = try Int(berEncoded: &nodes)
      let id = try Self.id(nodes.required())
      let hash = try digestAlgorithm(nodes.required())
      let signedAttributes = try BER.optionalImplicitlyTagged(
        &nodes,
        tagNumber: 0,
        tagClass: .contextSpecific
      ) { try SignedAttributes(DER.parse($0.encodedBytes)) }
      let algorithm = try BER.sequence(nodes.required(), identifier: .sequence) {
        try ASN1ObjectIdentifier(berEncoded: &$0)
      }
      // CMS allows another hash here than for the content, but there is no reason to mix them.
      try require(
        algorithm == (hash == .sha256 ? .ecdsaWithSHA256 : .ecdsaWithSHA384),
        .signedData
      )
      let signature = try ASN1OctetString(berEncoded: &nodes).bytes
      // Nothing authenticates the unsigned attributes, and nothing here uses them.
      _ = BER.optionalImplicitlyTagged(&nodes, tagNumber: 1, tagClass: .contextSpecific) { $0 }
      return (id, hash, signedAttributes, signature)
    }
  }

  private static func id(_ node: ASN1Node) throws -> ID {
    if node.identifier == .context(0) {
      return .subjectKeyIdentifier(
        try ASN1OctetString(berEncoded: node, withIdentifier: .context(0)).bytes
      )
    }
    return try BER.sequence(node, identifier: .sequence) {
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
      of: Attribute.self,
      identifier: .context(0),
      rootNode: node
    )
    let contentType = try Self.onlyValue(.cmsContentType, in: attributes)
    try require(ASN1ObjectIdentifier(derEncoded: contentType) == .cmsData, .signedAttributes)
    let messageDigest = try Self.onlyValue(.cmsMessageDigest, in: attributes)
    self.messageDigest = try ASN1OctetString(derEncoded: messageDigest).bytes
    signedBytes = [0x31] + node.encodedBytes.dropFirst()
  }

  private static func onlyValue(
    _ id: ASN1ObjectIdentifier,
    in attributes: [Attribute]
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
private func digestAlgorithm(_ node: ASN1Node) throws -> AppAttestHash {
  let id = try BER.sequence(node, identifier: .sequence) {
    let id = try ASN1ObjectIdentifier(berEncoded: &$0)
    if let parameters = $0.next() { _ = try ASN1Null(berEncoded: parameters) }
    return id
  }
  switch id {
  case .sha256: return .sha256
  case .sha384: return .sha384
  default: throw Rejection.signedData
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
  fileprivate static let sha384: Self = [2, 16, 840, 1, 101, 3, 4, 2, 2]
}

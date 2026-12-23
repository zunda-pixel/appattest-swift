import SwiftASN1

struct CertificateExtensions {
  let isAuthority: Bool
  let pathLength: Int?
  let usage: Usage?
  private let values: [(id: ASN1ObjectIdentifier, value: ArraySlice<UInt8>)]

  struct Usage {
    let digitalSignature: Bool
    let certificateSigning: Bool
  }

  // Input is untrusted, and the search for duplicates is quadratic. Apple uses fewer than 10.
  private static let maximumCount = 32

  init(_ node: ASN1Node) throws {
    var values: [(id: ASN1ObjectIdentifier, value: ArraySlice<UInt8>)] = []
    try DER.sequence(node, identifier: .sequence) { nodes in
      while let node = nodes.next() {
        let (id, critical, value) = try DER.sequence(node, identifier: .sequence) {
          (
            try ASN1ObjectIdentifier(derEncoded: &$0),
            try DER.decodeDefault(&$0, defaultValue: false),
            try ASN1OctetString(derEncoded: &$0).bytes
          )
        }
        try require(
          values.count < Self.maximumCount
            && !values.contains { $0.id == id }
            && !Self.unsupportedConstraints.contains(id),
          .certificateExtensions
        )
        if critical { try Self.requireSupported(id, value) }
        values.append((id, value))
      }
    }
    self.values = values

    (isAuthority, pathLength) =
      try values.first { $0.id == .basicConstraints }
      .map { try Self.basicConstraints($0.value) } ?? (false, nil)
    usage = try values.first { $0.id == .keyUsage }.map { try Self.usage($0.value) }
  }

  subscript(_ id: ASN1ObjectIdentifier) -> ArraySlice<UInt8>? {
    values.first { $0.id == id }?.value
  }

  // These restrict what the certificates below may do. Ignoring one would accept a chain that its
  // issuer forbids, so reject them even when they are not marked critical.
  private static let unsupportedConstraints: [ASN1ObjectIdentifier] = [
    [2, 5, 29, 30],  // Name constraints
    [2, 5, 29, 33],  // Policy mappings
    [2, 5, 29, 36],  // Policy constraints
    [2, 5, 29, 54],  // Inhibit anyPolicy
  ]

  private static func requireSupported(
    _ id: ASN1ObjectIdentifier,
    _ value: ArraySlice<UInt8>
  ) throws {
    switch id {
    case .basicConstraints, .keyUsage:
      break  // `init` parses and `CertificateChain` checks these.
    case .extendedKeyUsage:
      // Only checks the form. No standard purpose covers App Attest, and Apple does not document
      // the ones it uses. The pinned root, the nonce extension and the receipt extension tie the
      // certificates to their purpose instead.
      try requireSequence(DER.parse(value)) { _ = try ASN1ObjectIdentifier(derEncoded: $0) }
    case .certificatePolicies:
      // Only checks the form. The caller accepts any policy, and `unsupportedConstraints` rejects
      // what could demand a particular one, so no policy here can make the chain invalid.
      try requireSequence(DER.parse(value)) { policy in
        try DER.sequence(policy, identifier: .sequence) {
          _ = try ASN1ObjectIdentifier(derEncoded: &$0)
          if let qualifiers = $0.next() { try requireSequence(qualifiers, requirePolicyQualifier) }
        }
      }
    default:
      throw Rejection.certificateExtensions
    }
  }

  /// RFC 5280 has a critical extension rejected when it has a qualifier other than these two.
  private static func requirePolicyQualifier(_ node: ASN1Node) throws {
    try DER.sequence(node, identifier: .sequence) {
      let id = try ASN1ObjectIdentifier(derEncoded: &$0)
      try require(
        id == .certificationPracticeStatement || id == .userNotice,
        .certificateExtensions
      )
      _ = try $0.required()
    }
  }

  /// Requires a SEQUENCE OF with at least one element.
  private static func requireSequence(
    _ node: ASN1Node,
    _ requireElement: (ASN1Node) throws -> Void
  ) throws {
    try DER.sequence(node, identifier: .sequence) { nodes in
      try requireElement(nodes.required())
      while let node = nodes.next() { try requireElement(node) }
    }
  }

  private static func basicConstraints(_ der: ArraySlice<UInt8>) throws -> (Bool, Int?) {
    let (isAuthority, pathLength) = try DER.sequence(DER.parse(der), identifier: .sequence) {
      (
        try DER.decodeDefault(&$0, defaultValue: false),
        try DER.optionalImplicitlyTagged(&$0, tag: .integer) as Int?
      )
    }
    if let pathLength {
      try require(isAuthority && pathLength >= 0, .certificateExtensions)
    }
    return (isAuthority, pathLength)
  }

  private static func usage(_ der: ArraySlice<UInt8>) throws -> Usage {
    let bits = try ASN1BitString(derEncoded: DER.parse(der)).bytes.first ?? 0
    return Usage(digitalSignature: bits & 0x80 != 0, certificateSigning: bits & 0x04 != 0)
  }
}

extension ASN1ObjectIdentifier {
  static let subjectKeyIdentifier: Self = [2, 5, 29, 14]
  static let keyUsage: Self = [2, 5, 29, 15]
  static let basicConstraints: Self = [2, 5, 29, 19]
  static let certificatePolicies: Self = [2, 5, 29, 32]
  static let extendedKeyUsage: Self = [2, 5, 29, 37]
  fileprivate static let certificationPracticeStatement: Self = [1, 3, 6, 1, 5, 5, 7, 2, 1]
  fileprivate static let userNotice: Self = [1, 3, 6, 1, 5, 5, 7, 2, 2]
}

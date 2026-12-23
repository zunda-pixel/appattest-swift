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
            && (!critical || id == .basicConstraints || id == .keyUsage)
            && !Self.unsupportedConstraints.contains(id),
          .certificateExtensions
        )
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
}

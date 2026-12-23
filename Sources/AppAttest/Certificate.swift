import SwiftASN1

/// An X.509 version 3 certificate with an ECDSA key and signature, in strict DER.
struct Certificate {
  let signedBytes: ArraySlice<UInt8>
  let signatureHash: AppAttestHash
  let signature: ArraySlice<UInt8>

  /// These keep their encoding, so that comparisons are byte for byte.
  let serialNumber: ArraySlice<UInt8>
  let issuer: ArraySlice<UInt8>
  let subject: ArraySlice<UInt8>

  let validity: Validity
  let publicKey: PublicKey
  let extensions: CertificateExtensions

  struct Validity {
    let notBefore: Int64
    let notAfter: Int64

    func contains(_ time: Int64) -> Bool { notBefore <= time && time <= notAfter }
  }

  struct PublicKey {
    let curve: AppAttestCurve
    /// An uncompressed point. Parsing does not check that it is on the curve.
    let point: [UInt8]
  }

  init(_ der: ArraySlice<UInt8>) throws {
    let (body, algorithm, signature) = try DER.sequence(DER.parse(der), identifier: .sequence) {
      (try $0.required(), try $0.required(), try ASN1BitString(derEncoded: &$0))
    }
    try require(signature.paddingBits == 0, .certificateSignature)
    signedBytes = body.encodedBytes
    signatureHash = try Self.signatureHash(algorithm)
    self.signature = signature.bytes

    (serialNumber, issuer, validity, subject, publicKey, extensions) =
      try DER.sequence(body, identifier: .sequence) { nodes in
        let version = try DER.explicitlyTagged(
          &nodes,
          tagNumber: 0,
          tagClass: .contextSpecific
        ) { try Int(derEncoded: $0) }
        try require(version == 2, .certificateVersion)
        let serialNumber = try nodes.required()
        try require(serialNumber.identifier == .integer, .certificateVersion)
        try require(
          nodes.required().encodedBytes == algorithm.encodedBytes,
          .certificateAlgorithm
        )
        return (
          serialNumber.encodedBytes,
          try nodes.required().encodedBytes,
          try Self.validity(nodes.required()),
          try nodes.required().encodedBytes,
          try Self.publicKey(nodes.required()),
          try DER.explicitlyTagged(&nodes, tagNumber: 3, tagClass: .contextSpecific) {
            try CertificateExtensions($0)
          }
        )
      }
  }

  private static func signatureHash(_ node: ASN1Node) throws -> AppAttestHash {
    // RFC 5758 leaves no parameters here.
    switch try DER.sequence(
      node,
      identifier: .sequence,
      { try ASN1ObjectIdentifier(derEncoded: &$0) }
    )
    {
    case .ecdsaWithSHA256: .sha256
    case .ecdsaWithSHA384: .sha384
    default: throw Rejection.certificateAlgorithm
    }
  }

  private static func validity(_ node: ASN1Node) throws -> Validity {
    try DER.sequence(node, identifier: .sequence) {
      Validity(notBefore: try time($0.required()), notAfter: try time($0.required()))
    }
  }

  private static func time(_ node: ASN1Node) throws -> Int64 {
    guard case .primitive(let content) = node.content else { throw Rejection.time }
    switch node.identifier {
    case .utcTime: return try Timestamp.utcTime(content)
    case .generalizedTime: return try Timestamp.generalizedTime(content)
    default: throw Rejection.time
    }
  }

  private static func publicKey(_ node: ASN1Node) throws -> PublicKey {
    let (algorithm, curve, key) = try DER.sequence(node, identifier: .sequence) {
      let (algorithm, curve) = try DER.sequence($0.required(), identifier: .sequence) {
        (try ASN1ObjectIdentifier(derEncoded: &$0), try ASN1ObjectIdentifier(derEncoded: &$0))
      }
      return (algorithm, curve, try ASN1BitString(derEncoded: &$0))
    }
    try require(algorithm == .AlgorithmIdentifier.idEcPublicKey, .certificateKey)
    let supported: AppAttestCurve =
      switch curve {
      case .NamedCurves.secp256r1: .p256
      case .NamedCurves.secp384r1: .p384
      default: throw Rejection.certificateKey
      }
    try require(
      key.paddingBits == 0 && key.bytes.first == 4
        && key.bytes.count == 1 + 2 * supported.coordinateByteCount,
      .certificateKey
    )
    return PublicKey(curve: supported, point: Array(key.bytes))
  }
}

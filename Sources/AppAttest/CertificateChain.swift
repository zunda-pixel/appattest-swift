/// Apple uses exactly these three certificates for attestations and for receipts, so there is no
/// path to search for. A leaf that the root issued directly is not valid.
struct CertificateChain {
  let leaf: Certificate
  let intermediate: Certificate
  /// The caller pins it, so its own signature is not checked.
  let root: Certificate

  func verify(at now: Int64, using cryptography: some AppAttestCryptography) async throws {
    for certificate in [leaf, intermediate, root] {
      try require(certificate.validity.contains(now), .certificateValidity)
    }
    // The root is self-issued, so this also rejects the root in place of the intermediate.
    try require(intermediate.issuer != intermediate.subject, .certificateIssuer)
    try require(!leaf.extensions.isAuthority, .certificateAuthority)
    try require(leaf.extensions.usage?.digitalSignature ?? true, .certificateUsage)
    try Self.requireAuthority(intermediate, intermediatesBelow: 0)
    try Self.requireAuthority(root, intermediatesBelow: 1)
    try await Self.verify(leaf, issuedBy: intermediate, using: cryptography)
    try await Self.verify(intermediate, issuedBy: root, using: cryptography)
  }

  private static func requireAuthority(
    _ certificate: Certificate,
    intermediatesBelow count: Int
  ) throws {
    let extensions = certificate.extensions
    try require(
      extensions.isAuthority && extensions.pathLength ?? count >= count,
      .certificateAuthority
    )
    try require(extensions.usage?.certificateSigning ?? false, .certificateUsage)
  }

  private static func verify(
    _ certificate: Certificate,
    issuedBy issuer: Certificate,
    using cryptography: some AppAttestCryptography
  ) async throws {
    try require(certificate.issuer == issuer.subject, .certificateIssuer)
    try await require(
      cryptography.isValidSignature(
        rawECDSASignature(der: certificate.signature, curve: issuer.publicKey.curve),
        for: Array(certificate.signedBytes),
        publicKey: issuer.publicKey.point,
        curve: issuer.publicKey.curve,
        hash: certificate.signatureHash
      ),
      .certificateSignature
    )
  }
}

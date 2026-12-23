import SwiftASN1

/// The receipt in an attestation, which Apple signs separately from the certificate chain.
struct Receipt {
  let appID: [UInt8]
  let publicKey: [UInt8]

  private static let maximumAge: Int64 = 5 * 60 * 1000
  private static let maximumClockSkew: Int64 = 60 * 1000

  func verify(
    _ receipt: ArraySlice<UInt8>,
    root: Certificate,
    at now: Int64,
    using cryptography: some AppAttestCryptography,
    stage: inout InvalidAttestation.Stage
  ) async throws {
    stage = .receiptFormat
    try require(!receipt.isEmpty && receipt.count <= 65536, .size)
    let signedData = try SignedData(receipt)

    stage = .receiptCertificate
    let signer = try signedData.signerCertificate()
    // Apple Root CA G3 issues certificates for many purposes. This extension marks the one for
    // receipts.
    try require(signer.extensions[.appAttestReceiptSigning] != nil, .receiptIssuer)
    try await Self.verifyChain(
      from: signer,
      through: signedData.possibleIssuers(of: signer),
      to: root,
      at: now,
      using: cryptography
    )

    stage = .receiptSignature
    try await Self.verifySignature(signedData, by: signer.publicKey, using: cryptography)

    stage = .receiptContent
    try verifyAttributes(signedData.content, at: now)
  }

  /// Succeeds if one of the intermediates completes the chain.
  private static func verifyChain(
    from signer: Certificate,
    through intermediates: [Certificate],
    to root: Certificate,
    at now: Int64,
    using cryptography: some AppAttestCryptography
  ) async throws {
    var rejection: any Error = Rejection.signerCertificate
    for intermediate in intermediates {
      do {
        return try await CertificateChain(leaf: signer, intermediate: intermediate, root: root)
          .verify(at: now, using: cryptography)
      } catch {
        rejection = error
      }
    }
    throw rejection
  }

  private static func verifySignature(
    _ signedData: SignedData,
    by key: Certificate.PublicKey,
    using cryptography: some AppAttestCryptography
  ) async throws {
    let content = Array(signedData.content)
    let hash = signedData.signer.hash
    var signedBytes = content
    // RFC 5652 lets a signer of plain data leave out the signed attributes, and Apple does. The
    // signature then covers the content. A receipt and signed attributes cannot be mistaken for
    // each other, because their first elements have different types.
    if let attributes = signedData.signer.signedAttributes {
      let digest =
        switch hash {
        case .sha256: try await cryptography.sha256(content)
        case .sha384: try await cryptography.sha384(content)
        }
      try require(digest.elementsEqual(attributes.messageDigest), .signedAttributes)
      signedBytes = attributes.signedBytes
    }
    try await require(
      cryptography.isValidSignature(
        rawECDSASignature(der: signedData.signer.signature, curve: key.curve),
        for: signedBytes,
        publicKey: key.point,
        curve: key.curve,
        hash: hash
      ),
      .receiptSignature
    )
  }

  private func verifyAttributes(_ content: ArraySlice<UInt8>, at now: Int64) throws {
    let attributes = try Self.attributes(content)
    func value(_ type: Int64) throws -> ArraySlice<UInt8> {
      guard let attribute = attributes.first(where: { $0.type == type }) else {
        throw Rejection.receiptAttributes
      }
      return attribute.value
    }
    try require(value(2).elementsEqual(appID), .receiptAppID)
    try require(value(6).elementsEqual("ATTEST".utf8), .receiptType)
    let creationTime = try Timestamp.receiptTime(value(12))
    try require(
      now - creationTime <= Self.maximumAge && creationTime - now <= Self.maximumClockSkew,
      .receiptCreationTime
    )
    let attested = try Certificate(value(3)).publicKey
    try require(attested.curve == .p256 && attested.point == publicKey, .receiptPublicKey)
  }

  private static func attributes(
    _ content: ArraySlice<UInt8>
  ) throws -> [(type: Int64, value: ArraySlice<UInt8>)] {
    // Apple does not sort this SET, so do not require the DER order.
    try DER.set(DER.parse(content), identifier: .set) { nodes in
      var attributes: [(type: Int64, value: ArraySlice<UInt8>)] = []
      while let node = nodes.next() {
        let (type, version, value) = try DER.sequence(node, identifier: .sequence) {
          (
            try Int64(derEncoded: &$0), try Int64(derEncoded: &$0),
            try ASN1OctetString(derEncoded: &$0).bytes
          )
        }
        try require(
          attributes.count < 32 && version == 1 && !attributes.contains { $0.type == type },
          .receiptAttributes
        )
        attributes.append((type, value))
      }
      return attributes
    }
  }
}

extension ASN1ObjectIdentifier {
  fileprivate static let appAttestReceiptSigning: Self = [1, 2, 840, 113635, 100, 12, 15]
}

import SwiftASN1

/// Verifies the attestations and assertions of one app.
public struct AppAttest<Cryptography: AppAttestCryptography>: Sendable {
  let appID: [UInt8]
  private let environment: AppAttestEnvironment
  let cryptography: Cryptography
  private let trustAnchors: TrustAnchors

  /// - Parameter appID: The App ID prefix, a period and the bundle ID, such as
  ///   `1234567890.com.example.myapp`.
  public init(appID: String, environment: AppAttestEnvironment, cryptography: Cryptography) {
    self.init(
      appID: appID,
      environment: environment,
      cryptography: cryptography,
      trustAnchors: .apple
    )
  }

  @_spi(Testing) public init(
    appID: String,
    environment: AppAttestEnvironment,
    cryptography: Cryptography,
    trustAnchors: TrustAnchors
  ) {
    self.appID = Array(appID.utf8)
    self.environment = environment
    self.cryptography = cryptography
    self.trustAnchors = trustAnchors
  }
}

// MARK: - Attestation

public struct VerifiedAttestation: Sendable, Hashable {
  /// The attested P-256 key as an uncompressed point. Keep it to verify assertions.
  public let publicKey: [UInt8]
  /// The receipt that Apple's server exchanges for a fraud metric.
  public let receipt: [UInt8]
  public let extensions: AuthenticatorExtensions
}

/// The attestation is not valid, or the cryptography failed.
public struct InvalidAttestation: Error, Hashable {
  /// Where verification stopped, without anything from the input. This is for the server's own
  /// records, to find out why it rejects genuine devices. Never return it to the client, because it
  /// tells an attacker which checks a forgery has passed.
  public let stage: Stage

  public enum Stage: String, Sendable, Hashable {
    /// The sizes, the time or the CBOR structure.
    case format
    /// The app ID, flags, counter, environment or credential.
    case authenticator
    /// The authenticator extensions are missing, as before iOS 27, or the environment does not allow
    /// the validation category.
    case extensions
    /// The attested certificate or its chain.
    case certificate
    /// The attested key does not match the credential or the key ID.
    case publicKey = "public_key"
    /// The certificate is for another challenge or other authenticator data.
    case nonce
    /// The CMS structure or the algorithms of the receipt.
    case receiptFormat = "receipt_format"
    /// The certificate that signed the receipt, or its chain.
    case receiptCertificate = "receipt_certificate"
    case receiptSignature = "receipt_signature"
    /// The app ID, attested key, type or creation time in the receipt.
    case receiptContent = "receipt_content"
  }
}

extension AppAttest {
  /// Follows https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
  /// and verifies the receipt. The first assertion must then have a counter above 0.
  ///
  /// - Parameters:
  ///   - keyID: The 32 bytes that the key ID holds in Base64.
  ///   - clientData: The bytes whose SHA-256 the app passed as `clientDataHash`. They must contain
  ///     a challenge that the server issued and accepts once.
  ///   - now: Unix milliseconds.
  public func verifyAttestation(
    _ object: [UInt8],
    keyID: [UInt8],
    clientData: [UInt8],
    now: Int64
  ) async throws(InvalidAttestation) -> VerifiedAttestation {
    var stage = InvalidAttestation.Stage.format
    do {
      return try await attestation(
        object,
        keyID: keyID,
        clientData: clientData,
        now: now,
        stage: &stage
      )
    } catch {
      throw InvalidAttestation(stage: stage)
    }
  }

  func attestation(
    _ object: [UInt8],
    keyID: [UInt8],
    clientData: [UInt8],
    now: Int64,
    stage: inout InvalidAttestation.Stage
  ) async throws -> VerifiedAttestation {
    try require(object.count <= 65536 && keyID.count == 32, .size)
    try require(Timestamp.range.contains(now), .time)
    let object = try AttestationObject(object)

    stage = .authenticator
    let credential = try AttestedCredential(
      AuthenticatorData(
        object.authenticatorData,
        relyingPartyID: await cryptography.sha256(appID),
        flags: [0x40, 0xc0]
      ),
      environment: environment
    )

    stage = .extensions
    let extensions = try AuthenticatorExtensions(
      credential.extensionData,
      environment: environment
    )

    stage = .certificate
    let leaf = try Certificate(object.leaf)
    try await CertificateChain(
      leaf: leaf,
      intermediate: Certificate(object.intermediate),
      root: Certificate(trustAnchors.attestation[...])
    ).verify(at: now, using: cryptography)

    stage = .publicKey
    let publicKey = leaf.publicKey.point
    try require(
      leaf.publicKey.curve == .p256 && publicKey == credential.publicKey,
      .publicKey
    )
    try await require(
      cryptography.sha256(publicKey) == keyID && credential.id.elementsEqual(keyID),
      .keyID
    )

    stage = .nonce
    let clientDataHash = try await cryptography.sha256(clientData)
    let nonce = try await cryptography.sha256(object.authenticatorData + clientDataHash)
    try require(leaf.appAttestNonce().elementsEqual(nonce), .nonce)

    try await Receipt(appID: appID, publicKey: publicKey).verify(
      object.receipt,
      root: Certificate(trustAnchors.receipt[...]),
      at: now,
      using: cryptography,
      stage: &stage
    )
    return VerifiedAttestation(
      publicKey: publicKey,
      receipt: Array(object.receipt),
      extensions: extensions
    )
  }
}

struct AttestationObject {
  let authenticatorData: ArraySlice<UInt8>
  let leaf: ArraySlice<UInt8>
  let intermediate: ArraySlice<UInt8>
  let receipt: ArraySlice<UInt8>

  init(_ data: [UInt8]) throws {
    let map = try CBOR.decode(data[...]).map(.attestationFormat)
    guard map.count == 3,
      case .text(let format) = map["fmt"], format.elementsEqual("apple-appattest".utf8),
      case .map(let statement) = map["attStmt"], statement.count == 2,
      case .array(let certificates) = statement["x5c"], certificates.count == 2
    else { throw Rejection.attestationFormat }
    leaf = try CBOR?.some(certificates[0]).bytes(.attestationFormat)
    intermediate = try CBOR?.some(certificates[1]).bytes(.attestationFormat)
    receipt = try statement["receipt"].bytes(.attestationFormat)
    authenticatorData = try map["authData"].bytes(.attestationFormat)
  }
}

extension Certificate {
  /// The extension holds a SEQUENCE with one OCTET STRING, tagged `[1]`.
  func appAttestNonce() throws -> ArraySlice<UInt8> {
    guard let value = extensions[[1, 2, 840, 113635, 100, 8, 2]] else {
      throw Rejection.nonceExtension
    }
    let nonce = try DER.sequence(DER.parse(value), identifier: .sequence) {
      try DER.explicitlyTagged(&$0, tagNumber: 1, tagClass: .contextSpecific) {
        try ASN1OctetString(derEncoded: $0).bytes
      }
    }
    try require(nonce.count == 32, .nonceExtension)
    return nonce
  }
}

// MARK: - Assertion

public struct VerifiedAssertion: Sendable, Hashable {
  /// Store it, and pass it as `previousCounter` for the next assertion of the same key.
  public let counter: UInt32
  public let extensions: AuthenticatorExtensions
}

/// The assertion is not valid, or the cryptography failed.
public struct InvalidAssertion: Error, Hashable {
  /// Where verification stopped, without anything from the input. This is for the server's own
  /// records. Never return it to the client.
  public let stage: Stage

  public enum Stage: String, Sendable, Hashable {
    case decode
    case authenticator
    case counter
    case signatureFormat = "signature_format"
    case signatureCheck = "signature_check"
  }
}

extension AppAttest {
  /// - Parameters:
  ///   - publicKey: `VerifiedAttestation.publicKey` of the same key.
  ///   - previousCounter: The counter of the last accepted assertion, or 0 after the attestation.
  ///     Replace it atomically, so that only one of two requests with the same counter succeeds.
  ///   - clientData: The bytes whose SHA-256 the app passed as `clientDataHash`.
  public func verifyAssertion(
    _ object: [UInt8],
    publicKey: [UInt8],
    previousCounter: UInt32,
    clientData: [UInt8]
  ) async throws(InvalidAssertion) -> VerifiedAssertion {
    var stage = InvalidAssertion.Stage.decode
    do {
      return try await assertion(
        object,
        publicKey: publicKey,
        previousCounter: previousCounter,
        clientData: clientData,
        stage: &stage
      )
    } catch {
      throw InvalidAssertion(stage: stage)
    }
  }

  func assertion(
    _ object: [UInt8],
    publicKey: [UInt8],
    previousCounter: UInt32,
    clientData: [UInt8],
    stage: inout InvalidAssertion.Stage
  ) async throws -> VerifiedAssertion {
    try require(object.count <= 8192, .size)
    let map = try CBOR.decode(object[...]).map(.attestationFormat)
    try require(map.count == 2, .attestationFormat)
    let authenticatorData = try map["authenticatorData"].bytes(.attestationFormat)
    let signature = try map["signature"].bytes(.attestationFormat)

    stage = .authenticator
    let data = try AuthenticatorData(
      authenticatorData,
      relyingPartyID: await cryptography.sha256(appID),
      flags: [0x00, 0x80, 0xc0]
    )
    try require(data.counter > 0, .counter)
    let extensions = try AuthenticatorExtensions(data.rest, environment: environment)

    stage = .counter
    try require(data.counter > previousCounter, .counter)

    stage = .signatureFormat
    let rawSignature = try rawECDSASignature(der: signature, curve: .p256)

    stage = .signatureCheck
    let clientDataHash = try await cryptography.sha256(clientData)
    // Apple signs the nonce as a message, so ECDSA hashes it once more.
    let nonce = try await cryptography.sha256(authenticatorData + clientDataHash)
    try await require(
      cryptography.isValidSignature(
        rawSignature,
        for: nonce,
        publicKey: publicKey,
        curve: .p256,
        hash: .sha256
      ),
      .signature
    )
    return VerifiedAssertion(counter: data.counter, extensions: extensions)
  }
}

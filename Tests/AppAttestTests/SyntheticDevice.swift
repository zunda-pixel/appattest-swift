import Crypto
import SwiftASN1

@_spi(Testing) @testable import AppAttest

/// Plays the device and Apple's servers: creates attestations and assertions under synthetic roots.
struct SyntheticDevice {
  static let now: Int64 = 1_780_272_000_123  // 2026-06-01

  var now = Self.now
  var appID = "TESTTEAM01.com.example.attest"
  var clientData = Array("one-time challenge".utf8)
  var environment = AppAttestEnvironment.development

  var root: SyntheticCertificate
  var intermediate: SyntheticCertificate
  var leaf: SyntheticCertificate
  var receipt: SyntheticReceipt

  var signedAppID: String?
  var attestationFlags: UInt8 = 0x40
  var attestationCounter: [UInt8] = [0, 0, 0, 0]
  var aaguid: [UInt8]?
  var credentialID: [UInt8]?
  var credentialIDLength: [UInt8] = [0, 32]
  var coseKey: [([UInt8], [UInt8])]
  var extensions: [([UInt8], [UInt8])]
  var extraAuthenticatorData: [UInt8] = []
  var editNonceExtension: ([UInt8]) -> [UInt8]? = { nonceExtension($0) }

  var assertionFlags: UInt8 = 0x00
  var signsNonce = true
  var editAssertionSignature: ([UInt8]) -> [UInt8] = { $0 }

  init(environment: AppAttestEnvironment = .development) {
    self.environment = environment
    root = .init(
      "Attestation Root",
      issuer: "Attestation Root",
      key: .p384(),
      isAuthority: true,
      now: now
    )
    intermediate = .init(
      "Attestation CA",
      issuer: "Attestation Root",
      key: .p384(),
      isAuthority: true,
      now: now
    )
    intermediate.hash = .sha384
    intermediate.basicConstraints = sequence(SyntheticCertificate.true, integer(0))
    leaf = .init(
      "Attested Key",
      issuer: "Attestation CA",
      key: .p256(),
      isAuthority: false,
      now: now
    )
    receipt = .init(appID: appID, now: now)
    let point = leaf.key.point
    coseKey = [
      (CBORItem.integer(1), CBORItem.integer(2)),
      (CBORItem.integer(3), CBORItem.integer(-7)),
      (CBORItem.integer(-1), CBORItem.integer(1)),
      (CBORItem.integer(-2), CBORItem.bytes(Array(point[1..<33]))),
      (CBORItem.integer(-3), CBORItem.bytes(Array(point[33...]))),
    ]
    extensions = Self.extensions(category: environment == .production ? 4 : 3)
  }

  static func extensions(category: UInt8) -> [([UInt8], [UInt8])] {
    [
      (CBORItem.text("apple_bundle_version_01"), CBORItem.text("42")),
      (CBORItem.text("apple_validation_category_01"), CBORItem.bytes([category, 0, 0, 0])),
    ]
  }

  static func nonceExtension(_ nonce: [UInt8]) -> [UInt8] { sequence(tlv(0xa1, octets(nonce))) }

  var publicKey: [UInt8] { leaf.key.point }
  var keyID: [UInt8] { sha256(publicKey) }

  var verifier: AppAttest<SwiftCrypto> { verifier(using: SwiftCrypto()) }

  func verifier<C: AppAttestCryptography>(using cryptography: C) -> AppAttest<C> {
    AppAttest(
      appID: appID,
      environment: environment,
      cryptography: cryptography,
      trustAnchors: TrustAnchors(
        attestation: root.signed(by: root.key),
        receipt: receipt.rootDER
      )
    )
  }

  private func header(flags: UInt8, counter: [UInt8]) -> [UInt8] {
    sha256(Array((signedAppID ?? appID).utf8)) + [flags] + counter
  }

  var attestationData: [UInt8] {
    header(flags: attestationFlags, counter: attestationCounter)
      + (aaguid ?? environment.aaguid) + credentialIDLength + (credentialID ?? keyID)
      + CBORItem.map(coseKey) + CBORItem.map(extensions) + extraAuthenticatorData
  }

  struct Statement {
    var format = CBORItem.text("apple-appattest")
    var certificates: [[UInt8]]
    var receipt: [UInt8]
    var authenticatorData: [UInt8]
    var extraStatement: [([UInt8], [UInt8])] = []
    var extra: [([UInt8], [UInt8])] = []

    var encoded: [UInt8] {
      CBORItem.map(
        [
          (CBORItem.text("fmt"), format),
          (
            CBORItem.text("attStmt"),
            CBORItem.map(
              [
                (CBORItem.text("x5c"), CBORItem.array(certificates.map(CBORItem.bytes))),
                (CBORItem.text("receipt"), CBORItem.bytes(receipt)),
              ] + extraStatement
            )
          ),
          (CBORItem.text("authData"), CBORItem.bytes(authenticatorData)),
        ] + extra
      )
    }
  }

  func statement() -> Statement {
    let authenticatorData = attestationData
    var leaf = leaf
    if let nonce = editNonceExtension(sha256(authenticatorData + sha256(clientData))) {
      leaf.otherExtensions.append(
        SyntheticCertificate.extension([1, 2, 840, 113635, 100, 8, 2], nonce)
      )
    }
    let leafDER = leaf.signed(by: intermediate.key)
    return Statement(
      certificates: [leafDER, intermediate.signed(by: root.key)],
      receipt: receipt.encoded(leaf: leafDER),
      authenticatorData: authenticatorData
    )
  }

  func assertion(counter: UInt8) -> [UInt8] {
    let authenticatorData =
      header(flags: assertionFlags, counter: [0, 0, 0, counter])
      + CBORItem.map(extensions) + extraAuthenticatorData
    let composite = authenticatorData + sha256(clientData)
    let signature = leaf.key.signature(for: signsNonce ? sha256(composite) : composite)
    return CBORItem.map([
      (CBORItem.text("signature"), CBORItem.bytes(editAssertionSignature(signature))),
      (CBORItem.text("authenticatorData"), CBORItem.bytes(authenticatorData)),
    ])
  }
}

func sha256(_ data: [UInt8]) -> [UInt8] { Array(SHA256.hash(data: data)) }

/// Names why `body` fails: a `Rejection`, or the type of any other error.
func rejection(_ body: () async throws -> Void) async -> String {
  do {
    try await body()
    return "accepted"
  } catch let error as Rejection {
    return "\(error)"
  } catch {
    return "\(type(of: error))"
  }
}

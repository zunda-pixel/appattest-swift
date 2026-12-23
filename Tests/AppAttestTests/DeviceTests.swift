#if canImport(DeviceCheck)
  import AppAttest
  import CryptoKit
  import DeviceCheck
  import Foundation
  import Testing

  /// Needs an app host with the App Attest entitlement on a device that supports it.
  @Test(.enabled(if: DCAppAttestService.shared.isSupported))
  func verifiesThisDevice() async throws {
    let service = DCAppAttestService.shared
    let appIDPrefix = try #require(
      Bundle.main.infoDictionary?["AppIdentifierPrefix"] as? String
    )  // Ends with a period.
    let bundleID = try #require(Bundle.main.bundleIdentifier)
    let appAttest = AppAttest(
      appID: appIDPrefix + bundleID,
      environment: .development,
      cryptography: SwiftCrypto()
    )

    let clientData = Data(AES.GCM.Nonce())
    let clientDataHash = Data(CryptoKit.SHA256.hash(data: clientData))
    let keyID = try await service.generateKey()
    let attestation = try await appAttest.verifyAttestation(
      Array(service.attestKey(keyID, clientDataHash: clientDataHash)),
      keyID: Array(#require(Data(base64Encoded: keyID))),
      clientData: Array(clientData),
      now: Int64(Date.now.timeIntervalSince1970 * 1000)
    )
    let assertion = try await appAttest.verifyAssertion(
      Array(service.generateAssertion(keyID, clientDataHash: clientDataHash)),
      publicKey: attestation.publicKey,
      previousCounter: 0,
      clientData: Array(clientData)
    )
    #expect(assertion.counter > 0)
    #expect(assertion.extensions == attestation.extensions)
  }
#endif

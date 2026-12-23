# AppAttest

[![](https://img.shields.io/endpoint?url=https%3A%2F%2Fswiftpackageindex.com%2Fapi%2Fpackages%2Fzunda-pixel%2Fappattest-swift%2Fbadge%3Ftype%3Dswift-versions)](https://swiftpackageindex.com/zunda-pixel/appattest-swift)
[![](https://img.shields.io/endpoint?url=https%3A%2F%2Fswiftpackageindex.com%2Fapi%2Fpackages%2Fzunda-pixel%2Fappattest-swift%2Fbadge%3Ftype%3Dplatforms)](https://swiftpackageindex.com/zunda-pixel/appattest-swift)


Verifies App Attest attestations, their receipts and assertions on a server.

- `AppAttest` is the verifier. It has no dependency on Foundation or on a cryptography library, and compiles with Embedded Swift for Wasm.
- `AppAttestSwiftCrypto` supplies the cryptography from swift-crypto, for ordinary servers.

Verification requires the [authenticator extensions](https://developer.apple.com/documentation/devicecheck/attestation-object-validation-guide) of iOS 27 and later. Older systems do not send them, so their attestations and assertions are rejected.

## 1. [Server] Generate challenge and return to Client(iOS)

```swift
import Foundation
import Crypto

@main
struct App {
  // DB or Server session data
  var challenges: [Challenge] = []

  mutating func generateChallenge(userId: UUID, sessionId: UUID) -> Data {
    let challenge = Challenge(
      userId: userId,
      sessionId: sessionId,
      expiredAt: Date.now.addingTimeInterval(5 * 60), // expired after 5 minutes.
      value: Data(AES.GCM.Nonce())
    )

    challenges.append(challenge)
    return challenge.value
  }
}

struct Challenge {
  var userId: UUID
  var sessionId: UUID
  var expiredAt: Date
  var value: Data
}
```

## 2. [Client(iOS)] Send Data to Server

```swift
import Crypto
import DeviceCheck
import Foundation

func sendData(
  challenge: Data,
  userId: UUID,
  sessionId: UUID
) async throws {
  let service = DCAppAttestService.shared
  let keyId = try await service.generateKey()

  let attestation = try await service.attestKey(
    keyId,
    clientDataHash: Data(SHA256.hash(data: challenge))
  )

  let body = Body(
    name: "sample name",
    age: 25,
    challenge: challenge,
    keyId: keyId
  )

  let bodyData = try JSONEncoder().encode(body)
  let assertion = try await service.generateAssertion(
    keyId,
    clientDataHash: Data(SHA256.hash(data: bodyData))
  )

  return (userId, sessionId, attestation, assertion, bodyData)
}

struct Body: Codable {
  let name: String
  let age: Int
  let challenge: Data
  let keyId: String
}
```

## 3. [Server] Verify data and Handle Body

```swift
import AppAttest
import AppAttestSwiftCrypto
import Foundation

@main
actor App {
  var challenges: [Challenge] = []
  var countersByKeyId: [String: UInt32] = [:]

  func verifyAndHandleBody(
    userId: UUID,
    sessionId: UUID,
    attestation: Data,
    assertion: Data,
    bodyData: Data
  ) async throws {
    let appAttest = AppAttest(
      appID: ProcessInfo.processInfo.environment["APP_ID"]!, // PH3HCZ4AK6.com.example.memo
      environment: .development,
      cryptography: SwiftCrypto()
    )

    let body = try JSONDecoder().decode(Body.self, from: bodyData)

    try verifyChallenge(
      userId: userId,
      sessionId: sessionId,
      challengeData: body.challenge
    )

    guard let keyId = Data(base64Encoded: body.keyId) else {
      throw AppAttestError.invalidKeyId
    }

    let attestation = try await appAttest.verifyAttestation(
      Array(attestation),
      keyID: Array(keyId),
      clientData: Array(body.challenge),
      now: Int64(Date.now.timeIntervalSince1970 * 1000)
    )

    // Keep `attestation.publicKey` to verify later assertions of the same key.
    let previousCounter = countersByKeyId[body.keyId] ?? 0
    let assertion = try await appAttest.verifyAssertion(
      Array(assertion),
      publicKey: attestation.publicKey,
      previousCounter: previousCounter,
      clientData: Array(bodyData)
    )

    // Another request can finish during the verification. Accept only one with this counter.
    guard countersByKeyId[body.keyId] ?? 0 == previousCounter else {
      throw AppAttestError.counterReused
    }
    countersByKeyId[body.keyId] = assertion.counter

    print(body.name)
    print(body.age)
  }

  func verifyChallenge(userId: UUID, sessionId: UUID, challengeData: Data) throws {
    guard let challenge = challenges.first(where: { $0.userId == userId && $0.sessionId == sessionId && $0.value == challengeData }) else {
      throw AppAttestError.challengeNotFound
    }

    guard Date.now <= challenge.expiredAt else {
      throw AppAttestError.challengeExpired
    }

    challenges.removeAll { $0.userId == userId && $0.sessionId == sessionId && $0.value == challengeData }
  }
}
```

`verifyAttestation` throws `InvalidAttestation`, and `verifyAssertion` throws `InvalidAssertion`. Their `stage` says where verification stopped, with a fixed `rawValue` and nothing from the input. Log it to find out why genuine devices are rejected, but never return it to the client, because it tells an attacker which checks a forgery has passed.

## 4. [Server] What verification checks

| Part | Checks |
| --- | --- |
| Certificates | Strict DER. Exactly leaf, intermediate and Apple's root, which is built in and never part of `x5c`. Signatures, names, validity, CA constraints and key usage. |
| Authenticator data | App ID, environment, counter, credential ID, public key and flags. |
| Nonce | The certificate contains the hash of the authenticator data and `clientData`. |
| Validation category | `.development` allows only development builds. `.production` allows only TestFlight and the App Store. |
| Receipt | Apple's signature, with exactly one intermediate between the signer and Apple Root CA G3, the App ID, the attested key, the type `ATTEST`, and creation at most 5 minutes ago. |
| Assertion | App ID, validation category, signature, and a counter above the previous one. |

Your server issues the challenges, accepts each one once, and stores the counter. Both results carry `extensions`, with the validation category and the bundle version of the running app.

A receipt is CMS. Apple writes its outer structures in BER, with indefinite lengths and a split content string, and CMS allows it for every structure that is not signed, so those are read as BER. The certificates, the signed attributes and the ECDSA signatures in it must be DER. The signer can use SHA-256 or SHA-384, for both the digest and the signature.

The purposes in a critical extended key usage extension are not evaluated. The roots, the nonce extension of the attested certificate and the receipt extension of the signer decide what a certificate is for.

## 5. Embedded Swift and Wasm

Turn off the default traits, so that SwiftPM does not fetch swift-crypto:

```swift
.package(url: "https://github.com/zunda-pixel/appattest-swift", revision: "...", traits: [])
```

The package pins a [fork of swift-asn1](https://github.com/zunda-pixel/swift-asn1/tree/embedded) by revision, because no release of swift-asn1 compiles with Embedded Swift. SwiftPM therefore accepts this package only by revision or branch, not by version.

Implement `AppAttestCryptography` with the cryptography of the host. The following uses [swift-webcrypto](https://github.com/zunda-pixel/swift-webcrypto) 0.2.0 or later. For Embedded Swift, it also needs JavaScriptKit from its `main` branch, because the latest release, 0.65.0, leaves out `JSThrowingFunction` there.

```swift
import AppAttest
import WebCrypto

struct HostCryptography: AppAttestCryptography {
  func sha256(_ data: [UInt8]) async throws -> [UInt8] {
    try await SHA256.hash(data)
  }

  func sha384(_ data: [UInt8]) async throws -> [UInt8] {
    try await SHA384.hash(data)
  }

  func isValidSignature(
    _ signature: [UInt8],
    for message: [UInt8],
    publicKey: [UInt8],
    curve: AppAttestCurve,
    hash: AppAttestHash
  ) async throws -> Bool {
    switch (curve, hash) {
    case (.p256, .sha256):
      try await ECDSA<P256, SHA256>.PublicKey(x963: publicKey).isValid(signature, for: message)
    case (.p256, .sha384):
      try await ECDSA<P256, SHA384>.PublicKey(x963: publicKey).isValid(signature, for: message)
    case (.p384, .sha256):
      try await ECDSA<P384, SHA256>.PublicKey(x963: publicKey).isValid(signature, for: message)
    case (.p384, .sha384):
      try await ECDSA<P384, SHA384>.PublicKey(x963: publicKey).isValid(signature, for: message)
    }
  }
}
```

`EmbeddedTests` is a program that verifies valid and changed input in Wasm:

```sh
swift build --package-path EmbeddedTests -c release --swift-sdk swift-6.4.4-RELEASE_wasm-embedded
wasmkit run "$(swift build --package-path EmbeddedTests -c release --swift-sdk swift-6.4.4-RELEASE_wasm-embedded --show-bin-path)/EmbeddedTests.wasm"
```

#if SwiftCrypto
  import Crypto
  import Foundation

  /// Runs the cryptography of `AppAttest` with swift-crypto.
  public struct SwiftCrypto: AppAttestCryptography {
    public init() {}

    public func sha256(_ data: [UInt8]) -> [UInt8] {
      Array(SHA256.hash(data: data))
    }

    public func sha384(_ data: [UInt8]) -> [UInt8] {
      Array(SHA384.hash(data: data))
    }

    public func isValidSignature(
      _ signature: [UInt8],
      for message: [UInt8],
      publicKey: [UInt8],
      curve: AppAttestCurve,
      hash: AppAttestHash
    ) throws -> Bool {
      switch hash {
      case .sha256:
        try isValidSignature(signature, for: SHA256.hash(data: message), publicKey, curve)
      case .sha384:
        try isValidSignature(signature, for: SHA384.hash(data: message), publicKey, curve)
      }
    }

    private func isValidSignature(
      _ signature: [UInt8],
      for digest: some Digest,
      _ publicKey: [UInt8],
      _ curve: AppAttestCurve
    ) throws -> Bool {
      switch curve {
      case .p256:
        try P256.Signing.PublicKey(x963Representation: publicKey)
          .isValidSignature(.init(rawRepresentation: signature), for: digest)
      case .p384:
        try P384.Signing.PublicKey(x963Representation: publicKey)
          .isValidSignature(.init(rawRepresentation: signature), for: digest)
      }
    }
  }

  extension AppAttest where Cryptography == SwiftCrypto {
    public init(appID: String, environment: AppAttestEnvironment) {
      self.init(appID: appID, environment: environment, cryptography: SwiftCrypto())
    }
  }
#endif

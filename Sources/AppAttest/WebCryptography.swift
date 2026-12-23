#if WebCrypto
  import WebCrypto

  /// Runs the cryptography of `AppAttest` with Web Crypto of a JavaScript host. It rejects public keys
  /// that are not on the curve.
  public struct WebCryptography: AppAttestCryptography {
    public init() {}

    public func sha256(_ data: [UInt8]) async throws -> [UInt8] {
      try await SHA256.hash(data)
    }

    public func sha384(_ data: [UInt8]) async throws -> [UInt8] {
      try await SHA384.hash(data)
    }

    public func isValidSignature(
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

  extension AppAttest where Cryptography == WebCryptography {
    public init(appID: String, environment: AppAttestEnvironment) {
      self.init(appID: appID, environment: environment, cryptography: WebCryptography())
    }
  }
#endif

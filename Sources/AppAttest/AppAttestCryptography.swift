/// The cryptographic operations that verification needs. The core library brings no implementation,
/// so that a Wasm host can supply Web Crypto. Servers can use `AppAttestSwiftCrypto`.
public protocol AppAttestCryptography: Sendable {
  func sha256(_ data: [UInt8]) async throws -> [UInt8]
  func sha384(_ data: [UInt8]) async throws -> [UInt8]

  /// Hashes `message` with `hash` and checks the ECDSA signature of that hash.
  ///
  /// The implementation must reject a public key that is not a point on the curve, by throwing or
  /// by returning `false`.
  ///
  /// - Parameters:
  ///   - signature: `r` and `s` joined, each `curve.coordinateByteCount` bytes long.
  ///   - publicKey: An uncompressed point: 4, then the two coordinates.
  func isValidSignature(
    _ signature: [UInt8],
    for message: [UInt8],
    publicKey: [UInt8],
    curve: AppAttestCurve,
    hash: AppAttestHash
  ) async throws -> Bool
}

public enum AppAttestCurve: Sendable, Hashable {
  case p256
  case p384

  public var coordinateByteCount: Int {
    switch self {
    case .p256: 32
    case .p384: 48
    }
  }
}

public enum AppAttestHash: Sendable, Hashable {
  case sha256
  case sha384
}

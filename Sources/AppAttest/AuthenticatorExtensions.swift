/// The App Attest authenticator extensions that iOS 27 and later append to authenticator data.
///
/// https://developer.apple.com/documentation/devicecheck/attestation-object-validation-guide
public struct AuthenticatorExtensions: Sendable, Hashable {
  /// The `apple_validation_category_01` extension: how the OS validated the running app.
  public let validationCategory: ValidationCategory
  /// The `apple_bundle_version_01` extension: the bundle version of the running app.
  public let bundleVersion: String?
}

extension AuthenticatorExtensions {
  init(_ data: ArraySlice<UInt8>, environment: AppAttestEnvironment) throws {
    let map = try CBOR.decode(data).map(.extensions)
    try require(map.hasOnlyTextKeys, .extensions)
    let bytes = try map["apple_validation_category_01"].bytes(.extensions)
    try require(bytes.count == 4, .extensions)
    // Little endian, unlike the integers in the authenticator data.
    validationCategory = ValidationCategory(
      rawValue: bytes.reversed().reduce(0) { $0 << 8 | UInt32($1) }
    )
    try require(environment.allows(validationCategory), .validationCategory)
    if case .text(let version) = map["apple_bundle_version_01"] {
      bundleVersion = String(decoding: version, as: UTF8.self)
    } else {
      bundleVersion = nil
    }
  }
}

/// The fields that attestations and assertions share, and the bytes that follow them.
struct AuthenticatorData {
  let counter: UInt32
  let rest: ArraySlice<UInt8>

  // The flags of Apple's sample and of real devices disagree with the contents: the sample carries
  // extensions with `ED` clear, and iOS 27 sets `AT` on assertions. The caller therefore names the
  // flags it accepts and decides the layout by operation.
  init(_ data: ArraySlice<UInt8>, relyingPartyID: [UInt8], flags: [UInt8]) throws {
    try require(data.count >= 37 && data.count <= 4096, .authenticatorDataSize)
    var data = data
    try require(data.removePrefix(32).elementsEqual(relyingPartyID), .relyingPartyID)
    try require(flags.contains(data.removeFirst()), .flags)
    counter = data.removePrefix(4).reduce(0) { $0 << 8 | UInt32($1) }
    rest = data
  }
}

struct AttestedCredential {
  let id: ArraySlice<UInt8>
  let publicKey: [UInt8]
  let extensions: AuthenticatorExtensions

  init(_ data: AuthenticatorData, environment: AppAttestEnvironment) throws {
    try require(data.counter == 0, .counter)
    var rest = data.rest
    try require(rest.count >= 50, .authenticatorDataSize)
    try require(rest.removePrefix(16).elementsEqual(environment.aaguid), .aaguid)
    try require(rest.removePrefix(2).elementsEqual([0, 32]), .credentialID)
    id = rest.removePrefix(32)

    let (key, extensionData) = try CBOR.decodeFirst(rest)
    let map = try key.map(.coseKey)
    try require(
      map.count == 5
        && map[1]?.integer == 2  // Key type: EC2
        && map[3]?.integer == -7  // Algorithm: ES256
        && map[-1]?.integer == 1,  // Curve: P-256
      .coseKey
    )
    let x = try map[-2].bytes(.coseKey)
    let y = try map[-3].bytes(.coseKey)
    try require(x.count == 32 && y.count == 32, .coseKey)
    publicKey = [4] + x + y
    extensions = try AuthenticatorExtensions(extensionData, environment: environment)
  }
}

extension ArraySlice {
  /// Removes and returns the first `count` elements. The caller has checked that they exist.
  fileprivate mutating func removePrefix(_ count: Int) -> ArraySlice {
    let result = prefix(count)
    removeFirst(count)
    return result
  }
}

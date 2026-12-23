import SwiftASN1

/// Converts the DER form that certificates and App Attest use to `r` and `s` joined.
func rawECDSASignature(der: ArraySlice<UInt8>, curve: AppAttestCurve) throws -> [UInt8] {
  try DER.sequence(DER.parse(der), identifier: .sequence) { nodes in
    var raw: [UInt8] = []
    for _ in 0..<2 {
      // Unsigned, so this rejects negative numbers and removes the leading zero.
      let number = try ArraySlice<UInt8>(derEncoded: &nodes)
      let padding = curve.coordinateByteCount - number.count
      try require(padding >= 0, .signatureFormat)
      raw += [UInt8](repeating: 0, count: padding) + number
    }
    return raw
  }
}

extension ASN1NodeCollection.Iterator {
  mutating func required() throws -> ASN1Node {
    guard let node = next() else { throw ASN1Error.invalidASN1Object(reason: "Missing node") }
    return node
  }
}

extension ASN1ObjectIdentifier {
  static let ecdsaWithSHA256: Self = [1, 2, 840, 10045, 4, 3, 2]
  static let ecdsaWithSHA384: Self = [1, 2, 840, 10045, 4, 3, 3]
}

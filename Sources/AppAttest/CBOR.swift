/// The part of CBOR that App Attest uses, decoded strictly: definite lengths, shortest integers and
/// lengths, valid UTF-8 and unique keys. Tags, `undefined`, NaN and infinity are errors.
enum CBOR {
  case integer(Int64)
  case bytes(ArraySlice<UInt8>)
  /// UTF-8. Comparing `String` would treat different code points as equal.
  case text(ArraySlice<UInt8>)
  case array([CBOR])
  case map(CBORMap)
  /// A Boolean, null or a finite floating-point number. App Attest uses none of them.
  case other

  static func decode(_ data: ArraySlice<UInt8>) throws -> CBOR {
    let (value, rest) = try decodeFirst(data)
    try require(rest.isEmpty, .cbor)
    return value
  }

  static func decodeFirst(_ data: ArraySlice<UInt8>) throws -> (CBOR, ArraySlice<UInt8>) {
    var reader = CBORReader(rest: data)
    let value = try reader.item(depth: 0)
    return (value, reader.rest)
  }
}

struct CBORMap {
  enum Key {
    case integer(Int64)
    case text(ArraySlice<UInt8>)

    static func == (a: Key, b: Key) -> Bool {
      switch (a, b) {
      case (.integer(let a), .integer(let b)): a == b
      case (.text(let a), .text(let b)): a == b
      default: false
      }
    }
  }

  fileprivate(set) var entries: [(key: Key, value: CBOR)] = []

  var count: Int { entries.count }

  var hasOnlyTextKeys: Bool {
    entries.allSatisfy { if case .text = $0.key { true } else { false } }
  }

  subscript(_ key: Int64) -> CBOR? {
    entries.first { $0.key == .integer(key) }?.value
  }

  subscript(_ key: String) -> CBOR? {
    let key = Key.text(Array(key.utf8)[...])
    return entries.first { $0.key == key }?.value
  }
}

extension CBOR {
  var integer: Int64? {
    if case .integer(let value) = self { value } else { nil }
  }

  func map(_ rejection: Rejection) throws -> CBORMap {
    guard case .map(let map) = self else { throw rejection }
    return map
  }
}

extension CBOR? {
  func bytes(_ rejection: Rejection) throws -> ArraySlice<UInt8> {
    guard case .bytes(let bytes) = self else { throw rejection }
    return bytes
  }
}

private struct CBORReader {
  // Input is untrusted, so bound the recursion and the quadratic search for duplicate keys. App
  // Attest needs 3 levels and 5 entries.
  static let maximumDepth = 16
  static let maximumMapCount = 64

  var rest: ArraySlice<UInt8>

  mutating func item(depth: Int) throws -> CBOR {
    try require(depth < Self.maximumDepth, .cbor)
    guard let first = rest.popFirst() else { throw Rejection.cbor }
    let info = first & 0x1f
    switch first >> 5 {
    case 0:
      return .integer(try integer(info) { $0 })
    case 1:
      return .integer(try integer(info) { -1 - $0 })
    case 2:
      return .bytes(try take(argument(info)))
    case 3:
      let text = try take(argument(info))
      try require(String(validating: text, as: UTF8.self) != nil, .cbor)
      return .text(text)
    case 4:
      let count = try argument(info)
      // An item takes at least one byte, so this bounds the array by the input.
      try require(count <= UInt64(rest.count), .cbor)
      var items: [CBOR] = []
      for _ in 0..<count { items.append(try item(depth: depth + 1)) }
      return .array(items)
    case 5:
      let count = try argument(info)
      try require(count <= UInt64(Self.maximumMapCount), .cbor)
      var map = CBORMap()
      for _ in 0..<count {
        let key = try key(item(depth: depth + 1))
        try require(!map.entries.contains { $0.key == key }, .cbor)
        map.entries.append((key, try item(depth: depth + 1)))
      }
      return .map(map)
    case 7:
      return try simple(info)
    default:
      throw Rejection.cbor
    }
  }

  private func key(_ item: CBOR) throws -> CBORMap.Key {
    switch item {
    case .integer(let value): .integer(value)
    case .text(let value): .text(value)
    default: throw Rejection.cbor
    }
  }

  private mutating func simple(_ info: UInt8) throws -> CBOR {
    let exponent: UInt64
    switch info {
    case 20...22: return .other
    case 25: exponent = 0x7c00
    case 26: exponent = 0x7f80_0000
    case 27: exponent = 0x7ff0_0000_0000_0000
    default: throw Rejection.cbor
    }
    // Only NaN and infinity set the whole exponent.
    try require(try unsigned(byteCount: 1 << (info - 24)) & exponent != exponent, .cbor)
    return .other
  }

  /// Allows only what JavaScript represents exactly, so that verifiers in both languages agree.
  private mutating func integer(_ info: UInt8, _ sign: (Int64) -> Int64) throws -> Int64 {
    guard let magnitude = Int64(exactly: try argument(info)) else { throw Rejection.cbor }
    let value = sign(magnitude)
    try require(value.magnitude < 1 << 53, .cbor)
    return value
  }

  private mutating func argument(_ info: UInt8) throws -> UInt64 {
    if info < 24 { return UInt64(info) }
    try require(info <= 27, .cbor)
    let value = try unsigned(byteCount: 1 << (info - 24))
    let minimum: UInt64 =
      switch info {
      case 24: 24
      case 25: 1 << 8
      case 26: 1 << 16
      default: 1 << 32
      }
    try require(value >= minimum, .cbor)
    return value
  }

  private mutating func unsigned(byteCount: UInt64) throws -> UInt64 {
    try take(byteCount).reduce(0) { $0 << 8 | UInt64($1) }
  }

  private mutating func take(_ count: UInt64) throws -> ArraySlice<UInt8> {
    guard let count = Int(exactly: count), count <= rest.count else { throw Rejection.cbor }
    let result = rest.prefix(count)
    rest.removeFirst(count)
    return result
  }
}

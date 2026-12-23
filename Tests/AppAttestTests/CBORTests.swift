import Testing

@testable import AppAttest

@Suite struct CBORTests {
  @Test(
    arguments: [
      ([0x00], 0), ([0x17], 23), ([0x18, 24], 24), ([0x19, 1, 0], 256),
      ([0x1a, 0, 1, 0, 0], 65536), ([0x1b, 0, 0, 0, 1, 0, 0, 0, 0], 1 << 32),
      ([0x20], -1), ([0x38, 24], -25),
      ([0x1b, 0, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 9_007_199_254_740_991),
      ([0x3b, 0, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe], -9_007_199_254_740_991),
    ] as [([UInt8], Int64)]
  )
  func decodesIntegers(_ bytes: [UInt8], _ value: Int64) throws {
    #expect(try CBOR.decode(bytes[...]).integer == value)
  }

  @Test(
    arguments: [
      [0xf4], [0xf5], [0xf6], [0xf9, 0x3c, 0x00], [0xfa, 0x3f, 0x80, 0, 0],
      [0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0], [0x40], [0x60], [0x80], [0xa0],
      [0x63, 0xe3, 0x81, 0x82],
    ] as [[UInt8]]
  )
  func decodesOtherValues(_ bytes: [UInt8]) throws {
    _ = try CBOR.decode(bytes[...])
  }

  @Test func returnsTheRest() throws {
    let (value, rest) = try CBOR.decodeFirst([0x82, 1, 2, 0xff, 3])
    guard case .array(let items) = value else { throw Rejection.cbor }
    #expect(items.map(\.integer) == [1, 2])
    #expect(rest == [0xff, 3])
  }

  @Test(
    arguments: [
      // Truncated
      [], [0x18], [0x19, 1], [0x41], [0x61], [0x81], [0xa1], [0xa1, 1], [0xf9, 0],
      // Longer than necessary
      [0x18, 23], [0x19, 0, 255], [0x1a, 0, 0, 255, 255], [0x1b, 0, 0, 0, 0, 255, 255, 255, 255],
      [0x38, 23], [0x58, 1, 0], [0x78, 1, 0x61], [0x98, 1, 0], [0xb8, 1, 0, 0],
      // Beyond the safe integers
      [0x1b, 0, 0x20, 0, 0, 0, 0, 0, 0], [0x3b, 0, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
      [0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
      // -1 - n is `Int64.min`, whose absolute value overflows.
      [0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
      // Lengths beyond the input
      [0x5a, 0xff, 0xff, 0xff, 0xff], [0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
      [0x9b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
      [0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
      // Indefinite lengths
      [0x5f, 0x41, 0, 0xff], [0x7f, 0x61, 0x61, 0xff], [0x9f, 0xff], [0xbf, 0xff], [0xff],
      [0x81, 0xff],
      // Reserved values, tags and simple values
      [0x1c], [0x1c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0], [0x1f], [0x3f], [0xc0, 0],
      [0xd8, 24, 0], [0xe0], [0xf7], [0xf8, 32], [0xfc],
      // NaN and infinity
      [0xf9, 0x7e, 0], [0xf9, 0x7c, 0], [0xf9, 0xfc, 0], [0xfa, 0x7f, 0x80, 0, 0],
      [0xfb, 0x7f, 0xf8, 0, 0, 0, 0, 0, 0], [0xfb, 0xff, 0xf0, 0, 0, 0, 0, 0, 0],
      // UTF-8: a lone byte, an overlong form, a surrogate, beyond U+10FFFF
      [0x61, 0xff], [0x62, 0xc0, 0x80], [0x63, 0xed, 0xa0, 0x80], [0x64, 0xf4, 0x90, 0x80, 0x80],
      // Duplicate keys, also inside other values
      [0xa2, 1, 0, 1, 0], [0xa2, 0x61, 0x61, 0, 0x61, 0x61, 0], [0x81, 0xa2, 0x20, 0, 0x20, 0],
      // Keys other than integers and text
      [0xa1, 0x41, 0, 0], [0xa1, 0x80, 0], [0xa1, 0xf5, 0],
      // Data after the value
      [0, 0],
    ] as [[UInt8]]
  )
  func rejects(_ bytes: [UInt8]) {
    #expect(throws: Rejection.cbor) { try CBOR.decode(bytes[...]) }
  }

  /// `String` calls these equal, but they are different keys.
  @Test func comparesTextByItsBytes() throws {
    let map = try CBOR.decode([0xa2, 0x62, 0xc3, 0xa9, 1, 0x63, 0x65, 0xcc, 0x81, 2]).map(.cbor)
    #expect(map["\u{e9}"]?.integer == 1)
    #expect(map["e\u{301}"]?.integer == 2)
  }

  @Test func boundsNestingAndMaps() throws {
    func nested(_ depth: Int) -> [UInt8] { [UInt8](repeating: 0x81, count: depth) + [0] }
    _ = try CBOR.decode(nested(15)[...])
    #expect(throws: Rejection.cbor) { try CBOR.decode(nested(16)[...]) }
    #expect(throws: Rejection.cbor) { try CBOR.decode(nested(60000)[...]) }

    func map(_ count: Int) -> [UInt8] {
      CBORItem.map((0..<count).map { (CBORItem.integer($0), CBORItem.integer(0)) })
    }
    _ = try CBOR.decode(map(64)[...])
    #expect(throws: Rejection.cbor) { try CBOR.decode(map(65)[...]) }
  }
}

@Suite struct TimestampTests {
  @Test(
    arguments: [
      ("19700101000000Z", 0), ("20000229235959Z", 951_868_799_000),
      ("20240229000000Z", 1_709_164_800_000), ("20260601000000Z", 1_780_272_000_000),
      ("00000101000000Z", -62_167_219_200_000), ("99991231235959Z", 253_402_300_799_000),
      ("19000301000000Z", -2_203_891_200_000),
    ] as [(String, Int64)]
  )
  func readsGeneralizedTime(_ text: String, _ value: Int64) throws {
    #expect(try Timestamp.generalizedTime(Array(text.utf8)[...]) == value)
  }

  @Test func readsCenturyOfUTCTime() throws {
    #expect(
      try Timestamp.utcTime(Array("491231235959Z".utf8)[...])
        == Timestamp.generalizedTime(Array("20491231235959Z".utf8)[...])
    )
    #expect(
      try Timestamp.utcTime(Array("500101000000Z".utf8)[...])
        == Timestamp.generalizedTime(Array("19500101000000Z".utf8)[...])
    )
  }

  @Test(arguments: [
    "20260001000000Z", "20261301000000Z", "20260100000000Z", "20260431000000Z",
    "20230229000000Z", "19000229000000Z", "20260101240000Z", "20260101006000Z",
    "20260101000060Z", "2026010100000Z", "20260101000000", "2026-1010000000Z", "",
  ])
  func rejects(_ text: String) {
    #expect(throws: Rejection.time) { try Timestamp.generalizedTime(Array(text.utf8)[...]) }
  }
}
